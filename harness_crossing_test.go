//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The same synthetic, already verified incarnation throughout one test.
type testHarnessCrossingRole struct {
	*testHarnessBashContainer
	view *harnessCrossingView
}

// Tests can simulate a revoked reading without starting a host.
func (self *testHarnessCrossingRole) crossingView(ctx context.Context) (*harnessCrossingView, error) {
	return self.view, ctx.Err()
}

// A measured role's native run. No network, shell or personal data.
func newTestHarnessCrossing(t *testing.T) (*HarnessRun, *testHarnessCrossingRole, *HarnessCall) {
	t.Helper()
	view := &harnessCrossingView{owner: &Sidecar{}, guest: NewId(), sponsor: NewId(), mode: EnclaveEgressNone,
		pin: &bridge.AuthPin{}, enclave: &protocol.EnclaveFields{EnclaveId: NewId().Bytes(), Name: "studio", Provider: "ur", Shape: "cpu-1", Incarnation: 2}}
	role := &testHarnessCrossingRole{testHarnessBashContainer: newTestHarnessBashContainer(), view: view}
	harness := &Harness{container: role, settings: DefaultHarnessSettings(), clock: RealClock{}, log: NewNoopLogger()}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run, err := NewHarnessRun(t.Context(), &HarnessRunArgs{harness: harness, RunId: NewId(), AgentId: NewId(), Runs: runs})
	if err != nil {
		t.Fatal(err)
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: run, AgentName: "agent", Profile: HarnessProfileEnclave, ToolName: "read", ToolCallId: "tool-4"})
	call.agent = &harnessAgent{harness: harness, run: run, id: run.AgentId(), profile: HarnessProfileEnclave}
	dispatch := sha256.Sum256([]byte("secret test instruction"))
	call.dispatchHash = dispatch[:]
	return run, role, call
}

// The role of an enclave whose view is asked for as the call is stopped.
type testHarnessStoppedRole struct {
	*testHarnessCrossingRole
	stop func()
}

// Stops the role before it is shown.
func (self *testHarnessStoppedRole) crossingView(ctx context.Context) (*harnessCrossingView, error) {
	self.stop()
	return self.testHarnessCrossingRole.crossingView(ctx)
}

// DUE-21. A private run's command that is stopped while the enclave's view is read was refused by nobody. It still does not
// cross, and its error says that it was stopped, by which one that gave its room to the first pass is queued again.
func TestHarnessPrivateCrossingSaysItWasStopped(t *testing.T) {
	run, role, call := newTestHarnessCrossing(t)
	if err := run.Mark(t.Context(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	role.view.mode = EnclaveEgressAuto
	if err := run.Taint(harnessCallContext(t.Context(), call), harnessContainerTaint); !errors.Is(err, ErrConnectionPrivateContainer) || errors.Is(err, context.Canceled) {
		t.Fatalf("a crossing nobody agreed to: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run.harness.container = &testHarnessStoppedRole{testHarnessCrossingRole: role, stop: cancel}
	if err := run.Taint(harnessCallContext(ctx, call), harnessContainerTaint); !errors.Is(err, ErrConnectionPrivateContainer) || !errors.Is(err, context.Canceled) {
		t.Fatalf("a crossing that was stopped: %v", err)
	}
}

// A refused call cannot lose either mark, issue a command or establish
// a standing permission. The next call rechecks the current reach.
func TestHarnessPrivateCrossingReachAndMarks(t *testing.T) {
	ctx := t.Context()
	run, role, _ := newTestHarnessCrossing(t)
	if err := run.Mark(ctx, HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	role.view.mode = EnclaveEgressAuto
	if err := run.Taint(ctx, harnessContainerTaint); !errors.Is(err, ErrConnectionPrivateContainer) {
		t.Fatal("crossing without call", err)
	}
	if !slices.Contains(run.TaintReasons(), harnessContainerTaint) {
		t.Fatal("missing durable taint")
	}
	if marks, err := run.Marks(); err != nil || marks&HarnessMarkPrivate == 0 {
		t.Fatal("lost private mark")
	}
	role.view.mode = EnclaveEgressNone
	role.view.dials = true
	if err := run.Mark(ctx, HarnessMarkPrivate); !errors.Is(err, ErrConnectionPrivateContainer) {
		t.Fatal("dial treated as none", err)
	}
	role.view.dials = false
	if err := run.Mark(ctx, HarnessMarkPrivate); err != nil {
		t.Fatal("isolated private read", err)
	}
	if err := run.Taint(ctx, harnessContainerTaint); err != nil {
		t.Fatal("isolated container read", err)
	}
	role.view = nil
	if err := run.Mark(ctx, HarnessMarkPrivate); !errors.Is(err, ErrConnectionPrivateContainer) {
		t.Fatal("missing evidence", err)
	}
	if err := run.Taint(ctx, harnessContainerTaint); !errors.Is(err, ErrConnectionPrivateContainer) {
		t.Fatal("revoked role", err)
	}
	if execs, _ := role.started(); len(execs) != 0 {
		t.Fatal("started a command")
	}
}

// Holds the crossings that read its evidence until the test lets them go.
type testHarnessHeldCrossingRole struct {
	*testHarnessCrossingRole
	open chan struct{}
}

// Waits until the crossings are let go.
func (self *testHarnessHeldCrossingRole) crossingView(ctx context.Context) (*harnessCrossingView, error) {
	<-self.open
	return self.testHarnessCrossingRole.crossingView(ctx)
}

// PAR-5. A response's commands start together, so one that comes while another
// takes its mark waits for its turn and is refused only for its own crossing.
func TestHarnessPrivateCrossingTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		run, role, _ := newTestHarnessCrossing(t)
		if err := run.Mark(ctx, HarnessMarkPrivate); err != nil {
			t.Fatal(err)
		}
		held := &testHarnessHeldCrossingRole{testHarnessCrossingRole: role, open: make(chan struct{})}
		run.harness.container = held
		const callCount = 9
		ends := make(chan error, callCount)
		for range callCount {
			go func() { ends <- run.Taint(ctx, harnessContainerTaint) }()
			// the first has the turn before the next comes
			synctest.Wait()
		}
		// one more, whose own call ends before its turn comes
		stopped, stop := context.WithCancel(ctx)
		gone := make(chan error, 1)
		go func() { gone <- run.Mark(stopped, HarnessMarkPrivate) }()
		synctest.Wait()
		if len(ends) != 0 || len(gone) != 0 {
			t.Fatalf("%d calls ended while one held the turn", len(ends)+len(gone))
		}
		stop()
		if err := <-gone; !errors.Is(err, context.Canceled) {
			t.Fatalf("the stopped call ended with %v", err)
		}
		close(held.open)
		for range callCount {
			if err := <-ends; err != nil {
				t.Fatalf("a call was refused for another's turn: %v", err)
			}
		}
		// each still answers for itself
		role.view = nil
		if err := run.Taint(ctx, harnessContainerTaint); !errors.Is(err, ErrConnectionPrivateContainer) {
			t.Fatalf("a crossing with no evidence passed: %v", err)
		}
	})
}

// Build verified-shaped record nodes entirely on this test's synthetic data.
func testHarnessCrossingWork(t *testing.T, run *HarnessRun, guest Id) *sessionContinueWork {
	t.Helper()
	plan := &SessionContinuePlan{Live: true, RunId: run.Id(), AgentId: run.AgentId(), WriterSidecarId: guest}
	work := &sessionContinueWork{plan: plan}
	add := func(message *HarnessPiMessage) {
		entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", time.Unix(1, 0), message)
		item, err := entry.Json()
		if err != nil {
			t.Fatal(err)
		}
		plan.NodeCount++
		plan.EntryId, plan.NodeId = NewId(), NewId()
		read := &SessionReadNode{EntryId: plan.EntryId, Source: RecordSourceObserved, WriterSidecarId: guest,
			Body: &protocol.SessionEntryBody{NodeId: plan.NodeId.Bytes(), Item: item}}
		node := &sessionContinueNode{runId: run.Id(), entry: entry, read: read, itemNode: read}
		work.context = append(work.context, node)
		work.tip = node
	}
	add(NewHarnessPiUserMessage("synthetic private message", nil, 1))
	for _, tool := range []struct {
		name   string
		detail string
	}{
		{name: WebFetchToolName, detail: "{}"},
		{name: ServiceToolCall, detail: "{}"},
		{name: CalendarToolList, detail: `{"kind":"calendar_list","events":[{"id":"a"},{"id":"b"}]}`},
		{name: HarnessToolMailRead, detail: `{"mail_reference":{"repo_id":"0123456789abcdef0123456789abcdef","message_ids":["message"],"text_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}`},
	} {
		add(NewHarnessPiToolResultMessage(tool.name, tool.name, nil, json.RawMessage(tool.detail), false, 2))
	}
	plan.FlaggedCount = 1
	work.context[1].read.Flagged = true
	plan.UntrustedCount = 1
	work.context[2].untrusted = true
	return work
}

// Reordered nodes and a stale or unverifiable context cannot be confused
// with the latest context even when the displayed counts are identical.
func TestHarnessPrivateCrossingDigestAndCounts(t *testing.T) {
	run, role, _ := newTestHarnessCrossing(t)
	work := testHarnessCrossingWork(t, run, role.view.guest)
	fields, digest, err := harnessCrossingContext(work)
	if err != nil || fields.Nodes != 5 || fields.Flagged != 1 || fields.Untrusted != 1 || fields.MailMessages != 1 ||
		fields.CalendarEvents != 2 || fields.FetchedPages != 1 || fields.ServiceResults != 1 || fields.Act != 2 {
		t.Fatal("wrong counts", fields, err)
	}
	var list []byte
	for _, node := range work.context {
		list = append(list, node.read.Body.NodeId...)
	}
	want := sha256.Sum256(list)
	if !bytes.Equal(want[:], digest) {
		t.Fatal("wrong node digest")
	}
	work.context[1], work.context[2] = work.context[2], work.context[1]
	same, reordered, err := harnessCrossingContext(work)
	if err != nil || !proto.Equal(same, fields) || bytes.Equal(digest, reordered) {
		t.Fatal("reordered context", err)
	}
	for _, corrupt := range []func(*sessionContinueWork){
		func(w *sessionContinueWork) { w.plan.Cut = true },
		func(w *sessionContinueWork) { w.plan.Live = false },
		func(w *sessionContinueWork) { w.plan.EntryId = NewId() },
		func(w *sessionContinueWork) { w.context[0].read.Source = 0 },
		func(w *sessionContinueWork) { w.plan.FlaggedCount = 0 },
		func(w *sessionContinueWork) { w.tip.itemNode.Body.Item = nil },
		func(w *sessionContinueWork) { w.tip.itemNode.Body.Parts = []*protocol.SessionPart{{Omitted: true}} },
		func(w *sessionContinueWork) { w.context[1].read.Body.NodeId = w.context[2].read.Body.NodeId },
		func(w *sessionContinueWork) { w.context[2] = nil },
	} {
		broken := testHarnessCrossingWork(t, run, role.view.guest)
		corrupt(broken)
		if _, _, err := harnessCrossingContext(broken); !errors.Is(err, ErrConnectionPrivateContainer) {
			t.Fatal("missing evidence", err)
		}
	}
	count := uint32(math.MaxUint32)
	if harnessCrossingCount(&count, 1) {
		t.Fatal("count overflow")
	}
}

// A calendar write that waits for its person holds no result yet. It counts the events its call named, so a run that
// parked one can still ask for a crossing, and a parked answer no call of the context made is refused.
func TestHarnessPrivateCrossingCountsAParkedCalendarWrite(t *testing.T) {
	run, role, _ := newTestHarnessCrossing(t)
	for name, arguments := range map[string]string{
		CalendarToolAdd:    `{"events":[{"title":"a"},{"title":"b"}]}`,
		CalendarToolUpdate: `{"changes":[{"uid":"a"},{"uid":"b"}]}`,
		CalendarToolDelete: `{"items":[{"uid":"a"},{"uid":"b"}]}`,
	} {
		parked, err := json.Marshal(&HarnessParkedCall{Id: NewId(), RunId: run.Id(), AgentId: run.AgentId(), CallId: "write", ToolName: name, ApprovalId: NewId()})
		if err != nil {
			t.Fatal(err)
		}
		work := testHarnessCrossingWork(t, run, role.view.guest)
		message := NewHarnessPiToolResultMessage("write", name, nil, parked, false, 2)
		asked := map[string]*HarnessPiToolCall{"write": {Id: "write", Name: name, Arguments: json.RawMessage(arguments)}}
		fields := &protocol.ContextFields{}
		if !harnessCrossingResult(fields, work.tip, message, asked) || fields.CalendarEvents != 2 {
			t.Errorf("a parked %s of two events counted %d", name, fields.CalendarEvents)
		}
		if harnessCrossingResult(&protocol.ContextFields{}, work.tip, message, nil) {
			t.Errorf("a parked %s no call asked for was counted", name)
		}
		asked["write"].Arguments = json.RawMessage(`{}`)
		if harnessCrossingResult(&protocol.ContextFields{}, work.tip, message, asked) {
			t.Errorf("a parked %s that names no event was counted", name)
		}
	}
}

// The notes the Harness writes of its own keep no crossing from its person. What may hold an earlier result does.
func TestHarnessPrivateCrossingCountsTheHarnessNotes(t *testing.T) {
	run, role, _ := newTestHarnessCrossing(t)
	holding := func(entry *HarnessPiEntry) (*protocol.ContextFields, error) {
		work := testHarnessCrossingWork(t, run, role.view.guest)
		plan, tip := work.plan, work.tip
		item, err := entry.Json()
		if err != nil {
			t.Fatal(err)
		}
		read := &SessionReadNode{EntryId: NewId(), Source: RecordSourceObserved, WriterSidecarId: role.view.guest,
			Body: &protocol.SessionEntryBody{NodeId: NewId().Bytes(), Item: item}}
		plan.NodeCount++
		// before the run's last message, which stays the tip
		work.context = append(slices.Clone(work.context[:len(work.context)-1]), &sessionContinueNode{runId: run.Id(), entry: entry, read: read, itemNode: read}, tip)
		fields, _, err := harnessCrossingContext(work)
		return fields, err
	}
	with := func(customType string) (*protocol.ContextFields, error) {
		return holding(NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), "", time.Unix(1, 0), customType, "synthetic note", false))
	}
	id, at := NewHarnessPiEntryId(), time.Unix(1, 0)
	for _, entry := range []*HarnessPiEntry{
		NewHarnessPiModelChangeEntry(id, "", at, &HarnessPiModelChange{Provider: "local", ModelId: "synthetic"}),
		NewHarnessPiThinkingLevelChangeEntry(id, "", at, "high"),
		NewHarnessPiUsageEntry(id, "", at, "synthetic", "local", "synthetic", &HarnessPiUsage{}),
	} {
		if fields, err := holding(entry); err != nil || fields.Nodes != 6 || fields.CalendarEvents != 2 || fields.MailMessages != 1 {
			t.Errorf("a context with a %s counted %+v, %v", entry.Type(), fields, err)
		}
	}
	for _, entry := range []*HarnessPiEntry{
		NewHarnessPiCustomEntry(id, "", at, harnessContextEditCustomType, nil),
		NewHarnessPiLinkEntry(id, "", at, &HarnessPiLink{To: "child", AgentId: NewId(), RunId: NewId()}),
	} {
		if fields, err := holding(entry); !errors.Is(err, ErrConnectionPrivateContainer) || fields != nil ||
			!strings.Contains(err.Error(), string(entry.Type())) {
			t.Errorf("a context with a %s counted %+v, %v", entry.Type(), fields, err)
		}
	}
	for _, customType := range []string{harnessOpeningCustomType, harnessSituationCustomType, harnessGraphReminderCustomType, harnessBatchReminderCustomType,
		harnessDeadlineCustomType, harnessGuardCustomType} {
		if fields, err := with(customType); err != nil || fields.Nodes != 6 || fields.CalendarEvents != 2 || fields.MailMessages != 1 {
			t.Errorf("a context with a note %s counted %+v, %v", customType, fields, err)
		}
	}
	for _, customType := range []string{harnessCompactionSummaryCustomType, harnessThreadsCheckType, "ur-harness-program-problems", "ur-synthetic"} {
		if fields, err := with(customType); !errors.Is(err, ErrConnectionPrivateContainer) || fields != nil ||
			!strings.Contains(err.Error(), customType) {
			t.Errorf("a context with a %s counted %+v, %v", customType, fields, err)
		}
	}
	if fields, err := with("Dana's own"); !errors.Is(err, ErrConnectionPrivateContainer) || fields != nil || strings.Contains(err.Error(), "Dana") {
		t.Errorf("a context with another's note counted %+v, %v", fields, err)
	}
}

// Model a previously verified spend. The approvals gate still owns all
// signature and request validation before supplying this private context.
func testHarnessPrivateSpend(t *testing.T, view *harnessCrossingView, action *StoredCanonicalAction, channel protocol.ApprovalChannel) context.Context {
	t.Helper()
	id := NewId()
	payload := sha256.Sum256(action.Bytes)
	body, err := proto.Marshal(&protocol.ApprovalDecision{ApprovalId: id.Bytes(), ApproverMemberId: view.sponsor.Bytes(),
		RequesterSidecarId: view.guest.Bytes(), PayloadSha256: payload[:], Channel: uint32(channel), Uses: 1,
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := proto.Marshal(&bridge.Signed{Body: body})
	if err != nil {
		t.Fatal(err)
	}
	return withApprovalSpend(t.Context(), &ApprovalSpend{ApprovalId: id, Action: action.Bytes, Decisions: [][]byte{stored}})
}

// Only a fresh bound approval can unlock the exact call, once. No part
// of the private message or the dispatched arguments enters the record.
func TestHarnessPrivateCrossingExactSpend(t *testing.T) {
	run, role, call := newTestHarnessCrossing(t)
	view := role.view
	view.mode = EnclaveEgressAuto
	if err := run.Taint(t.Context(), harnessContainerTaint); err != nil {
		t.Fatal(err)
	}
	if err := run.Mark(t.Context(), HarnessMarkPrivate); !errors.Is(err, ErrConnectionPrivateContainer) {
		t.Fatal("opposite direction", err)
	}
	fields, digest, err := harnessCrossingContext(testHarnessCrossingWork(t, run, view.guest))
	if err != nil {
		t.Fatal(err)
	}
	action, err := run.crossingCard(call, view, false, fields, digest)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(action.Bytes, []byte("secret test instruction")) || bytes.Contains(action.Bytes, []byte("synthetic private message")) {
		t.Fatal("private bytes on card")
	}
	current := *view
	effect := &harnessCrossingEffect{action: action, view: view, fresh: func(ctx context.Context) (*harnessCrossingView, *StoredCanonicalAction, error) {
		next, err := run.crossingCard(call, &current, false, fields, digest)
		return &current, next, err
	}}
	key := make([]byte, sha256.Size)
	for _, channel := range []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS,
		protocol.ApprovalChannel_APPROVAL_CHANNEL_STANDING, protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO} {
		if _, err := effect.Run(testHarnessPrivateSpend(t, view, action, channel), key); !errors.Is(err, ErrSidecarEffectNotDone) {
			t.Fatal(channel, err)
		}
	}
	approved := testHarnessPrivateSpend(t, view, action, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE)
	call.dispatchHash[0] ^= 1
	if _, err := effect.Run(approved, key); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatal("changed dispatch", err)
	}
	call.dispatchHash[0] ^= 1
	current.dials = true
	if _, err := effect.Run(approved, key); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatal("changed reach", err)
	}
	current.dials = false
	if _, err := effect.Run(approved, key); err != nil {
		t.Fatal(err)
	}
	if _, err := effect.Run(approved, key); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatal("replay", err)
	}
}

// How many entries the crossing of agent's turn is planned from, for the tests of a whole Harness over its record
// (session_continue_crossing_test.go).
func HarnessCrossingPlanForTest(ctx context.Context, agent HarnessAgent, record *SidecarRecord, reader *SessionContinue) (int, error) {
	own := agent.(*harnessAgent)
	work, err := own.run.planCrossing(ctx, own, record, reader)
	if err != nil {
		return 0, err
	}
	return len(work.path), nil
}

// Keeps a reader's targets of text in agent's record, for the same tests: state of the run beside its agent's path, which
// no model reads.
func HarnessRememberReaderTargetsForTest(ctx context.Context, agent HarnessAgent, text string) error {
	return agent.(*harnessAgent).rememberReaderTargets(ctx, []string{text})
}
