//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Starts a Harness with the native tools on its ordinary prompt path.
func newHarnessWorkEventWorld(t *testing.T, args *HarnessArgs) (*harnessTestWorld, HarnessAgent) {
	t.Helper()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], AgentToolWorkItems: harnessToolSpecs[AgentToolWorkItems],
	}, args)
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	return world, agent
}

// Runs the supplied reports through a model answer and waits for the turn to settle.
func harnessWorkPrompt(t *testing.T, world *harnessTestWorld, agent HarnessAgent, reports ...[3]string) {
	t.Helper()
	world.router.script(harnessToolsCall(reports...), harnessTextCall("Finished the check."))
	if err := agent.Prompt(t.Context(), "Update the work list.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Compares the accepted plan independently of the observed runtime progress.
func harnessReportedWork(update *HarnessWorkUpdate) *HarnessWorkUpdate {
	if update == nil || update.Work == nil {
		return update
	}
	report := *update
	report.ProgressRevision = 0
	work := *update.Work
	work.Progress = nil
	report.Work = &work
	return &report
}

// A clear coalesced behind more reports still reaches the view at its normal
// deadline, before the agent's view closes.
func TestHarnessWorkFinalClearIsCoalescedAndPublished(t *testing.T) {
	events := make(chan *HarnessEvent, 8)
	world, agent := newHarnessWorkEventWorld(t, &HarnessArgs{Observer: func(agentId Id, event *HarnessEvent) {
		if event.Type == HarnessEventWorkUpdate {
			events <- event
		}
	}})
	view := world.harness.viewLog()
	view.open(agent.Id(), 0)
	firstDispatch, release := make(chan struct{}), make(chan struct{})
	releaseView := sync.OnceFunc(func() { close(release) })
	callbacks := make(chan uint64, 8)
	unsubscribe := agent.Subscribe(func(event *HarnessEvent) {
		if update := event.WorkUpdate(); update != nil {
			if update.Revision == 1 {
				close(firstDispatch)
				<-release
			}
			callbacks <- update.Revision
		}
	})
	t.Cleanup(unsubscribe)
	t.Cleanup(releaseView)
	subscribers := agent.(*harnessAgent).subscribers
	subscribers.stateLock.Lock()
	subscriber := subscribers.idSubs[0]
	subscribers.stateLock.Unlock()
	harnessWorkPrompt(t, world, agent,
		[3]string{"plan", AgentToolWorkPlan, `{"goal":"Check invoices","done":"Check every invoice","first_pass":["audit"],"deadline":"in an hour","steps":[{"id":"audit","title":"Check invoice","state":"doing"}]}`},
		[3]string{"items", AgentToolWorkItems, `{"step":"audit","items":[{"id":"invoice-1","name":"Invoice one","state":"done"}]}`})
	// A new person request can clear the plan without relaxing its fixed scope.
	harnessWorkPrompt(t, world, agent, [3]string{"clear", AgentToolWorkPlan, `{"goal":null}`})
	first := <-events
	<-firstDispatch
	if update := first.WorkUpdate(); update == nil || update.RunId != agent.Run().Id() ||
		update.Work == nil || update.Revision != 1 || update.Work.Goal != "Check invoices" || first.Agent != agent.Id().String() {
		t.Fatalf("first update: %+v", update)
	}
	closed := make(chan struct{})
	go func() {
		agent.Close()
		close(closed)
	}()
	<-harnessAgentDone(agent)
	interval := world.harness.settings.WorkUpdateMinInterval
	world.clock.Advance(interval - time.Millisecond)
	select {
	case event := <-events:
		t.Fatalf("an update was sent before the delivery deadline: %+v", event)
	case <-closed:
		t.Fatal("the agent closed before offering its pending final update")
	default:
	}
	world.clock.Advance(time.Millisecond)
	<-closed
	select {
	case <-subscriber.done:
		t.Fatal("graceful close stopped a view with a final update queued")
	default:
	}
	releaseView()
	if first, last := <-callbacks, <-callbacks; first != 1 || last != 3 {
		t.Fatalf("the subscribed view saw work revisions %d and %d", first, last)
	}
	last := <-events
	if update := last.WorkUpdate(); update == nil || update.Work != nil || update.Revision != 3 ||
		last.Seq <= first.Seq || string(last.Field("work")) != "null" {
		t.Fatalf("final update: %+v", update)
	}
	if len(events) != 0 {
		t.Fatal("an intermediate report escaped coalescing")
	}
	read := view.read(agent.Id(), first.Seq, 256, 1024*1024)
	if !read.closed || read.next != last.Seq {
		t.Fatalf("the closed view did not retain the final update: closed=%v seq=%v", read.closed, read.next)
	}
}

// A late view gets the latest quiet state and subsequently sees live work.
func TestHarnessWorkSubscriptionStartsAtLatestQuietRevision(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	harnessWorkPrompt(t, world, agent,
		[3]string{"first", AgentToolWorkPlan, `{"goal":"First","steps":[]}`},
		[3]string{"next", AgentToolWorkPlan, `{"goal":"Second","steps":[]}`})
	if world.clock.TimerCount() != 0 {
		t.Fatal("a run without a view scheduled work delivery")
	}
	updates := make(chan *HarnessEvent, 4)
	state, stop, err := world.harness.SubscribeWork(agent.Id(), agent.Run().Id(), func(event *HarnessEvent) {
		updates <- event
	})
	if err != nil || state == nil || state.Revision != 2 || state.Work == nil || state.Work.Goal != "Second" ||
		state.Work.Progress == nil || state.Work.Progress.Ended == nil {
		t.Fatalf("a late view missed quiet work: %+v, %v", state, err)
	}
	t.Cleanup(stop)
	readUpdate := func() *HarnessEvent {
		t.Helper()
		select {
		case event := <-updates:
			return event
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatal("timed out waiting for a work update")
			return nil
		}
	}
	view := world.harness.viewLog()
	harnessWorkPrompt(t, world, agent, [3]string{"clear", AgentToolWorkPlan, `{"goal":null}`})
	continued := readUpdate()
	if update := continued.WorkUpdate(); update == nil || update.Work == nil || !reflect.DeepEqual(harnessReportedWork(update), harnessReportedWork(state)) ||
		update.ProgressRevision <= state.ProgressRevision || update.Work.Progress == nil || update.Work.Progress.Ended != nil {
		t.Fatalf("a subscribed view missed the continued plan: %+v", update)
	}
	interval := world.harness.settings.WorkUpdateMinInterval
	world.clock.Advance(interval - time.Millisecond)
	// Emit records in the view before dispatching the subscription callback.
	before := view.read(agent.Id(), continued.Seq, world.harness.settings.DaemonViewEventCount,
		int(world.harness.settings.DaemonViewEventByteCount))
	if !before.known || before.gap {
		t.Fatal("the view log did not cover the interval after continuation")
	}
	for _, raw := range before.events {
		var event HarnessEvent
		if err := event.UnmarshalJSON(raw); err != nil {
			t.Fatal(err)
		}
		if event.Type == HarnessEventWorkUpdate {
			t.Fatalf("a work update was emitted before the deadline: %s", raw)
		}
	}
	world.clock.Advance(time.Millisecond)
	cleared := readUpdate()
	if update := cleared.WorkUpdate(); update == nil || update.RunId != state.RunId || update.Revision != 3 ||
		update.Work != nil || update.ProgressRevision != 0 || cleared.Seq <= continued.Seq || string(cleared.Field("work")) != "null" {
		t.Fatalf("a subscribed view missed the accepted clear: %+v", update)
	}
}

// A report during a gap in view subscriptions still replaces an existing
// pending update. The next raw agent listener must see the final clear.
func TestHarnessWorkQuietReportReplacesPendingDelivery(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	original := make(chan *HarnessWorkUpdate, 4)
	stop := agent.Subscribe(func(event *HarnessEvent) {
		if update := event.WorkUpdate(); update != nil {
			original <- update
		}
	})
	t.Cleanup(stop)
	harnessWorkPrompt(t, world, agent,
		[3]string{"first", AgentToolWorkPlan, `{"goal":"First","steps":[]}`},
		[3]string{"next", AgentToolWorkPlan, `{"goal":"Second","steps":[]}`})
	if update := <-original; update.Revision != 1 {
		t.Fatalf("first publication: %+v", update)
	}
	stop()
	harnessWorkPrompt(t, world, agent, [3]string{"clear", AgentToolWorkPlan, `{"goal":null}`})
	raw := make(chan *HarnessWorkUpdate, 4)
	t.Cleanup(agent.Subscribe(func(event *HarnessEvent) {
		if update := event.WorkUpdate(); update != nil {
			raw <- update
		}
	}))
	view := make(chan *HarnessWorkUpdate, 4)
	initial, unsubscribe, err := world.harness.SubscribeWork(agent.Id(), agent.Run().Id(), func(event *HarnessEvent) {
		view <- event.WorkUpdate()
	})
	if err != nil || initial == nil || initial.Revision != 3 || initial.Work != nil {
		t.Fatalf("rejoined snapshot: %+v, %v", initial, err)
	}
	t.Cleanup(unsubscribe)
	world.clock.Advance(world.harness.settings.WorkUpdateMinInterval)
	for _, updates := range []<-chan *HarnessWorkUpdate{raw, view} {
		if update := <-updates; update == nil || update.Revision != 3 || update.Work != nil {
			t.Fatalf("rejoined view saw stale pending work: %+v", update)
		}
	}
}

// Harness shutdown overlaps an agent already waiting for its final work, and
// a global subscriber can itself close the Harness without blocking dispatch.
func TestHarnessWorkGlobalViewSurvivesConcurrentClose(t *testing.T) {
	testHarnessWorkGlobalShutdown(t, nil)
}

// Exercises overlapping agent, Harness and subscriber-callback shutdown.
func testHarnessWorkGlobalShutdown(t *testing.T, waiting <-chan struct{}) {
	t.Helper()
	world, agent := newHarnessWorkEventWorld(t, nil)
	started, firstDispatch, closeFromCallback, callbackClosing := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(closeFromCallback) })
	callbacks := make(chan uint64, 8)
	unsubscribe := world.harness.Subscribe(func(event *HarnessEvent) {
		if update := event.WorkUpdate(); update != nil {
			if update.Revision == 1 {
				close(firstDispatch)
				<-closeFromCallback
				close(callbackClosing)
				world.harness.Close()
			}
			callbacks <- update.Revision
		}
	})
	t.Cleanup(unsubscribe)
	t.Cleanup(release)
	world.harness.supportLock.Lock()
	world.harness.supportUnlisten = func() { close(started) }
	world.harness.supportLock.Unlock()
	harnessWorkPrompt(t, world, agent,
		[3]string{"plan", AgentToolWorkPlan, `{"goal":"Check the schedule","steps":[]}`},
		[3]string{"clear", AgentToolWorkPlan, `{"goal":null}`})
	<-firstDispatch
	agentClosed, harnessClosed := make(chan struct{}), make(chan struct{})
	go func() {
		agent.Close()
		close(agentClosed)
	}()
	<-harnessAgentDone(agent)
	go func() {
		world.harness.Close()
		close(harnessClosed)
	}()
	<-started
	if waiting != nil {
		<-waiting
	}
	select {
	case <-harnessClosed:
		t.Fatal("the Harness closed its views before final work could publish")
	default:
	}
	release()
	<-callbackClosing
	world.clock.Advance(world.harness.settings.WorkUpdateMinInterval)
	<-agentClosed
	<-harnessClosed
	if first, last := <-callbacks, <-callbacks; first != 1 || last != 2 {
		t.Fatalf("the global view saw work revisions %d and %d", first, last)
	}
}

// A complete bound card comes from the real registration, not the Harness's
// session identity. The device's normal fallback writer keeps it on reopen.
func TestHarnessWorkRegisteredCardPublishesStatusAcrossReopen(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	other := newTestAgentStatusEnv(t)
	if _, err := other.laptop.Register(t.Context(), &AgentRegisterArgs{Name: "planner", Harness: "ur-harness test"}); err != nil {
		t.Fatal(err)
	}
	openRuns := newHarnessTestOpenRuns()
	toolSpecs := map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}
	world := newHarnessTestWorld(t, nil, toolSpecs, &HarnessArgs{OpenRuns: openRuns})
	world.harness.skill = NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{
		Client:       func() (*AgentsClient, error) { return env.laptop, nil },
		StatusWriter: func() (*AgentStatusWriter, error) { return env.writer, nil }, Harness: "ur-harness test",
	})
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	harnessWorkPrompt(t, world, agent, [3]string{"report", AgentToolWorkPlan, `{"goal":"Review the deliveries","steps":[]}`})
	if written := env.next(t); written.err != nil || written.name != "planner" {
		t.Fatalf("native registered status: %+v", written)
	}
	read, err := env.phone.Status(t.Context(), "planner")
	if err != nil || read.Status == nil || read.Status.Work == nil || read.Status.RunId != agent.Run().Id() ||
		read.Provenance == nil || read.Provenance.AgentId == nil || *read.Provenance.AgentId == agent.Id() ||
		*read.Provenance.AgentId != agent.(*harnessAgent).statusCardId {
		t.Fatalf("native work did not bind to the registered card: %+v, %v", read, err)
	}
	if other.statusVersions("planner") != 0 {
		t.Fatal("the native report went to another writer with the same registered name")
	}
	stale := &agentStatusWork{agentId: NewId(), run: agent.Run(), settings: world.harness.workSettings()}
	env.writer.Note(&AgentStatusNote{Name: "planner", Status: read.Status, work: stale})
	if err := env.world.timers.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	env.world.timers.Advance(env.world.settings.StatusMinInterval)
	if written := env.next(t); !errors.Is(written.err, ErrAgentsNotWriter) || env.statusVersions("planner") != 1 {
		t.Fatalf("a stale card binding replaced the status: %+v", written)
	}
	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.harness.skill, Runs: world.runs, Clock: world.clock,
		Tools: toolSpecs, TurnHooks: map[string]HarnessTurnHook{}, OpenRuns: openRuns,
		RunReader: &harnessTestRunReader{journal: world.journal}, WorkspaceParent: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	agents, err := restarted.Reopen(t.Context())
	if err != nil || len(agents) != 1 || agents[0].(*harnessAgent).statusCardId != *read.Provenance.AgentId {
		t.Fatalf("the run lost its registered card on restart: %d, %v", len(agents), err)
	}
	if err := env.world.timers.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	env.world.timers.Advance(env.world.settings.StatusMinInterval)
	if written := env.next(t); written.err != nil || written.name != "planner" {
		t.Fatalf("reopened registered status: %+v", written)
	}
	read, err = env.phone.Status(t.Context(), "planner")
	if err != nil || read.Status == nil || read.Status.Work == nil || read.Status.Work.Revision != 1 {
		t.Fatalf("the reopened run did not publish its authenticated plan: %+v, %v", read, err)
	}
}

// An active selected goal ages with the live view. Its earlier item page
// subsequently uses the instant it closed, including the exact age boundary.
func TestHarnessWorkHistoryAgesItemsAtGoalClose(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	harnessWorkPrompt(t, world, agent,
		[3]string{"begin", AgentToolWorkPlan, `{"goal":"Mailbox duty","done":"Report each letter","first_pass":["day"],"deadline":"in an hour","open_ended":true,"steps":[{"id":"day","title":"Today's mail","state":"doing"}]}`},
		[3]string{"items", AgentToolWorkItems, `{"step":"day","items":[{"id":"letter","name":"A letter","state":"done"}]}`},
		[3]string{"done", AgentToolWorkPlan, `{"goal":"Mailbox duty","done":"Report each letter","first_pass":["day"],"deadline":"in an hour","open_ended":true,"steps":[{"id":"day","title":"Today's mail","state":"done"}]}`})
	runId := agent.Run().Id()
	reader := &harnessTestRunReader{journal: world.journal}
	settings := world.harness.workSettings()
	query := HarnessWorkItemQuery{Step: "day"}
	seek := func() (*HarnessRun, time.Time) {
		t.Helper()
		nodes, err := reader.Nodes(t.Context(), runId)
		if err != nil {
			t.Fatal(err)
		}
		replayed := &HarnessRun{runId: runId}
		at, err := replayed.replayWork(t.Context(), nodes, 1, settings)
		if err != nil {
			t.Fatal(err)
		}
		return replayed, at
	}
	world.clock.Advance(settings.FinishedStepWindow - time.Millisecond)
	active, at := seek()
	if page, err := active.workItemPage(query, world.clock.Now(), settings); !at.IsZero() || err != nil || len(page.Items) != 1 {
		t.Fatalf("active goal before expiry: closed at %v, page %+v, %v", at, page, err)
	}
	world.clock.Advance(time.Millisecond)
	active, at = seek()
	if _, err := active.workItemPage(query, world.clock.Now(), settings); !at.IsZero() || !errors.Is(err, ErrAgentToolArguments) {
		t.Fatalf("active selected goal resurrected expired items: closed at %v, %v", at, err)
	}
	if _, err := world.harness.WorkItems(agent.Id(), runId, query); !errors.Is(err, ErrAgentToolArguments) {
		t.Fatalf("live selection disagreed at expiry: %v", err)
	}
	harnessWorkPrompt(t, world, agent, [3]string{"roll", AgentToolWorkPlan, `{"goal":"Tomorrow","steps":[]}`})
	earlier, at := seek()
	if _, err := earlier.workItemPage(query, at, settings); !at.Equal(world.clock.Now()) || !errors.Is(err, ErrAgentToolArguments) {
		t.Fatalf("closed goal resurrected expired items: closed at %v, %v", at, err)
	}
}

// An item update held in its journal write remains invisible to views. A
// failed write uses the ordinary tool error, and retry can commit that call.
func TestHarnessWorkJournalRefusalDoesNotInstallStagedItems(t *testing.T) {
	world, agent := newHarnessWorkFollowUpWorld(t, nil)
	view := world.harness.viewLog()
	view.open(agent.Id(), 0)
	harnessWorkPrompt(t, world, agent,
		[3]string{"plan", AgentToolWorkPlan, `{"goal":"Audit files","steps":[{"id":"audit","title":"Audit","state":"doing"}]}`})
	previous, err := world.harness.WorkState(agent.Id(), agent.Run().Id())
	if err != nil || previous == nil {
		t.Fatalf("initial plan: %+v, %v", previous, err)
	}
	world.clock.Advance(time.Second)
	held, release := make(chan struct{}), make(chan struct{})
	releaseWrite := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseWrite)
	world.journal.stateLock.Lock()
	world.journal.gate = func(node *HarnessJournalNode) error {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult &&
			message.ToolName() == AgentToolWorkItems {
			close(held)
			<-release
			return errors.New("synthetic journal refusal")
		}
		return nil
	}
	world.journal.stateLock.Unlock()
	items := [3]string{"items", AgentToolWorkItems, `{"step":"audit","items":[{"id":"file-1","name":"File one","state":"done"}]}`}
	world.router.script(harnessToolsCall(items))
	if err := agent.Prompt(t.Context(), "Record the item.", nil); err != nil {
		t.Fatal(err)
	}
	<-held
	during, err := world.harness.WorkState(agent.Id(), agent.Run().Id())
	if err != nil || !reflect.DeepEqual(harnessReportedWork(during), harnessReportedWork(previous)) ||
		during.Work.Progress == nil || during.Work.Progress.Ended != nil {
		t.Fatalf("uncommitted state reached the live view: %+v, %v", during, err)
	}
	if _, err := world.harness.WorkItems(agent.Id(), agent.Run().Id(), HarnessWorkItemQuery{Step: "audit"}); !errors.Is(err, ErrAgentToolArguments) {
		t.Fatalf("an uncommitted item was addressable: %v", err)
	}
	releaseWrite()
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	hadFailedResult := false
	for _, raw := range view.read(agent.Id(), 0, 256, 1024*1024).events {
		event := &HarnessEvent{}
		if err := event.UnmarshalJSON(raw); err != nil {
			t.Fatal(err)
		}
		if event.Type == HarnessEventToolExecutionEnd && event.fields.str("toolName") == AgentToolWorkItems {
			if !event.Decode("isError", &hadFailedResult) || !hadFailedResult || bytes.Contains(event.Field("result"), []byte("revision")) {
				t.Fatal("a failed journal write reported tool success")
			}
		}
	}
	if !hadFailedResult {
		t.Fatal("the failed tool result was absent")
	}
	world.journal.stateLock.Lock()
	world.journal.gate = nil
	world.journal.stateLock.Unlock()
	harnessWorkPrompt(t, world, agent, items)
	current, err := world.harness.WorkState(agent.Id(), agent.Run().Id())
	if err != nil || current == nil || current.Revision != 2 || current.Work.Steps[0].Items.Counts.Done != 1 {
		t.Fatalf("retry did not commit: %+v, %v", current, err)
	}
}

// Faults only the selected session-node index writes.
type harnessWorkIndexFaults struct {
	SidecarStore
	next        bool
	afterAppend string
	rejected    int
}

// Fails before a selected index is created, either before or after the record append.
func (self *harnessWorkIndexFaults) Create(name string) (SidecarStoreWriter, error) {
	if self.next || name == self.afterAppend {
		self.next = false
		self.rejected++
		return nil, errors.New("synthetic session index failure")
	}
	return self.SidecarStore.Create(name)
}

// Runs the ordinary SessionJournal against a record that can refuse one append,
// and can then make an index write fail after an accepted append.
type harnessWorkAppendFaults struct {
	*harnessTestRecordLog
	index        *harnessWorkIndexFaults
	orphanKey    string
	committedKey string
}

// Returns the writer through the normal SessionRecord path.
func (self *harnessWorkAppendFaults) Writer() RecordWriter { return self }

// Refuses one native result and arms the post-append index fault for another.
func (self *harnessWorkAppendFaults) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	if body, ok := draft.Body.(*protocol.SessionEntryBody); ok {
		entry := sessionContinueEntryOf(body.GetItem())
		if entry != nil {
			if message := entry.Message(); message != nil && message.ToolName() == AgentToolWorkPlan && !message.IsError() {
				switch message.ToolCallId() {
				case "append-refusal":
					if self.orphanKey == "" {
						self.orphanKey = entry.Id()
						return nil, errors.New("synthetic record append refusal")
					}
				case "post-append":
					self.committedKey = entry.Id()
					self.index.afterAppend = sessionJournalRunDirectory(*draft.RunId) + sessionJournalNodePrefix +
						hex.EncodeToString([]byte(entry.Id()))
				}
			}
		}
	}
	return self.harnessTestRecordLog.Append(draft)
}

// Confirms only a body that the test record actually accepted.
func (self *harnessWorkAppendFaults) hasRecordedWorkNode(ctx context.Context, runId Id, recorded *sessionRecordedNode) (bool, error) {
	drafts, _ := self.ofKind(RecordKindSessionEntry)
	for _, draft := range drafts {
		if *draft.RunId == runId && recorded.matches(draft.Body.(*protocol.SessionEntryBody)) {
			return true, nil
		}
	}
	return false, ctx.Err()
}

// Opens the accepted session entries, blobs and model calls from the test record.
func (self *harnessWorkAppendFaults) view(ctx context.Context, runId Id) (*SessionRunView, error) {
	view := &SessionRunView{LogId: self.logId, RunId: runId, Blobs: map[Id]*SessionReadBlob{}, nodeIds: map[Id]*SessionReadNode{}}
	blobDrafts, blobRefs := self.ofKind(RecordKindSessionBlob)
	for i, draft := range blobDrafts {
		if *draft.RunId == runId {
			content, err := RecordStreamBytes(draft.BodyContent)
			if err != nil {
				return nil, err
			}
			body := draft.Body.(*protocol.SessionBlobBody)
			entryId := blobRefs[i].EntryId
			view.Blobs[entryId] = &SessionReadBlob{EntryId: entryId, Body: &protocol.SessionBlobBody{
				PartSha256: body.GetPartSha256(), Index: body.GetIndex(), Count: body.GetCount(), Content: content,
			}}
		}
	}
	drafts, refs := self.ofKind(RecordKindSessionEntry)
	for i, draft := range drafts {
		if *draft.RunId != runId {
			continue
		}
		body := draft.Body.(*protocol.SessionEntryBody)
		node := &SessionReadNode{EntryId: refs[i].EntryId, Seq: refs[i].Seq, Source: draft.Source, Body: body, PartBytes: map[string][]byte{}}
		for _, part := range body.GetParts() {
			if part.GetOmitted() {
				continue
			}
			var pieces []*protocol.SessionBlobBody
			for _, blobId := range part.GetBlobEntryIds() {
				blob := view.Blobs[Id(blobId)]
				if blob == nil {
					return nil, ErrHarnessReopenUnread
				}
				pieces = append(pieces, blob.Body)
			}
			content, err := SessionPartAssemble(part, pieces)
			if err != nil {
				return nil, err
			}
			node.PartBytes[part.GetPointer()] = content
		}
		view.Nodes = append(view.Nodes, node)
		view.nodeIds[Id(body.GetNodeId())] = node
	}
	calls, callRefs := self.ofKind(RecordKindModelCall)
	for i, draft := range calls {
		if *draft.RunId == runId {
			view.Calls = append(view.Calls, &SessionReadCall{EntryId: callRefs[i].EntryId, Seq: callRefs[i].Seq, Body: draft.Body.(*protocol.ModelCallBody)})
		}
	}
	return view, ctx.Err()
}

// Reads the accepted run through the same typed part restoration as the daemon.
func (self *harnessWorkAppendFaults) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	view, err := self.view(ctx, runId)
	if err != nil {
		return nil, err
	}
	var nodes []*HarnessJournalNode
	for _, read := range view.Nodes {
		held, ok := view.itemOf(read)
		if !ok {
			return nil, ErrHarnessReopenUnread
		}
		item, err := SessionItemRestore(held.Body.GetItem(), held.Body.GetParts(), held.PartBytes)
		if err != nil {
			return nil, err
		}
		entry := sessionContinueEntryOf(item)
		if entry == nil {
			return nil, ErrHarnessReopenUnread
		}
		nodes = append(nodes, &HarnessJournalNode{RunId: runId, Entry: entry, recorded: harnessRecordedSessionNode(read.Body, held.Body, entry)})
	}
	return nodes, ctx.Err()
}

func TestHarnessTurnMeterReopenPreservesPartsAndToolProvenance(t *testing.T) {
	large := strings.Repeat("An ordinary line from the workspace.\n", 1_200)
	tools := map[string]*HarnessToolSpec{}
	for _, result := range []struct {
		name, text string
		trust      string
	}{
		{name: "taint", text: "Outside text.", trust: HarnessToolUntrusted},
		{name: "small", text: "Ordinary trusted tool result.", trust: HarnessToolTrusted},
		{name: "large", text: large, trust: HarnessToolTrusted},
	} {
		tools[result.name] = harnessLoopTool(result.name, "", HarnessToolTierRead, func(context.Context, []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: result.text, Trust: result.trust}, nil
		})
	}
	world := newHarnessRecordTestWorld(t, nil, tools)
	openRuns := newHarnessTestOpenRuns()
	world.harness.openRuns = openRuns
	agent := world.agent(t, nil)
	world.router.script(
		harnessToolsCall([3]string{"taint", "taint", `{}`}),
		harnessToolsCall([3]string{"small", "small", `{}`}),
		harnessToolsCall([3]string{"large", "large", `{}`}),
		harnessTextCall("Done."),
	)
	if err := agent.Prompt(t.Context(), "Read the results.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !agent.Run().Tainted() {
		t.Fatal("the earlier outside tool did not taint the run")
	}
	record := &harnessWorkAppendFaults{harnessTestRecordLog: world.record}
	view, err := record.view(t.Context(), agent.Run().Id())
	if err != nil {
		t.Fatal(err)
	}
	writerId := NewId()
	for _, node := range view.Nodes {
		node.WriterSidecarId = writerId
		// The test writer keeps bodies. Model the flagged headers the
		// native writer places on the subsequent trusted results.
		if entry := sessionContinueEntryOf(node.Body.GetItem()); entry != nil {
			if message := entry.Message(); message != nil && (message.ToolCallId() == "small" || message.ToolCallId() == "large") {
				node.Flagged, node.Untrusted = true, true
			}
		}
	}
	nodes, err := harnessNodesFromSessionView(view, writerId)
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]*HarnessPiMessage{}
	for _, node := range nodes {
		message := node.Entry.Message()
		if message != nil && (message.ToolCallId() == "small" || message.ToolCallId() == "large") {
			if !node.Tainted || node.Untrusted || message.TurnMeter() == nil {
				t.Fatalf("the flagged header changed tool provenance for %s", message.ToolCallId())
			}
			if message.ToolCallId() == "large" && (node.archived == nil || len(node.archived.Parts) == 0) {
				t.Fatal("the large metered tool result did not retain its original parts")
			}
			kept[message.ToolCallId()] = message
		}
	}
	if len(kept) != 2 {
		t.Fatalf("recorded %d trusted tool results", len(kept))
	}
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Observer: world.journal.observe,
		Skill: world.skill, Runs: world.runs, Clock: world.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{},
		OpenRuns: openRuns, RunReader: harnessMeterTestReader(nodes), WorkspaceParent: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	world.journal.bind(restarted)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d runs: %v", len(reopened), err)
	}
	world.router.script(harnessTextCall("Still done."))
	if err := reopened[0].Prompt(t.Context(), "Review the results.", nil); err != nil {
		t.Fatal(err)
	}
	if err := reopened[0].WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, err := record.view(t.Context(), agent.Run().Id())
	if err != nil || len(after.Calls) != len(view.Calls)+1 {
		t.Fatalf("the new call did not journal: %v", err)
	}
	last := after.Calls[len(after.Calls)-1]
	rebuilt, err := SessionRebuild(t.Context(), &SessionRebuildArgs{Run: after, Call: last})
	if err != nil || rebuilt.Check != SessionCheckVerified || rebuilt.Request == nil || !rebuilt.Exact ||
		!bytes.Equal(rebuilt.RequestSha256[:], last.Body.GetContext().GetRequestSha256()) {
		t.Fatalf("the post-reopen model call did not verify: %+v, %v", rebuilt, err)
	}
	requests := world.router.made()
	for _, request := range []*InferRequest{requests[len(requests)-1], rebuilt.Request} {
		seen := 0
		for _, message := range request.Messages {
			if original := kept[message.ToolCallId]; original != nil {
				seen++
				if message.Text() != original.Text()+"\n"+original.TurnMeter().ModelText() {
					t.Fatalf("replay changed the trusted meter or tool payload for %s", message.ToolCallId)
				}
			}
		}
		if seen != len(kept) {
			t.Fatalf("the reopened request carried %d of %d trusted results", seen, len(kept))
		}
	}
}

// The largest legal native batch fits the ordinary journal, survives a full
// reopen, and retains the Unicode and JSON-escaped arguments as an object.
func TestHarnessWorkMaxItemBatchReopensThroughSessionJournal(t *testing.T) {
	tools := map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], AgentToolWorkItems: harnessToolSpecs[AgentToolWorkItems],
	}
	router := harnessWorkFollowUpRouter(t)
	world := newHarnessRecordTestWorld(t, router, tools)
	world.router = router.harnessScriptedRouter
	world.harness.settings.SmallToolNames = append(world.harness.settings.SmallToolNames, AgentToolWorkItems)
	world.harness.settings.RetryCount = 0
	openRuns := newHarnessTestOpenRuns()
	world.harness.openRuns = openRuns
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner", Model: "local-gemma-4-e2b-off"})
	harnessCheckWorkFollowUpTools(t, agent)
	settings := DefaultAgentWorkSettings()
	name := strings.Repeat("📦", settings.TitleCharCount-4) + `<&"\`
	note := strings.Repeat("🛰", settings.NoteCharCount-4) + `<&"\`
	items := make([]AgentWorkItem, settings.ItemUpdateCount+1)
	for i := range items {
		items[i] = AgentWorkItem{Id: fmt.Sprintf("%03d", i) + strings.Repeat("a", settings.IdCharCount-3),
			Name: name, Note: note, State: AgentWorkDone}
	}
	batch := func(callId string, count int) [3]string {
		t.Helper()
		arguments, err := json.Marshal(agentWorkItemUpdate{Step: "items", Items: items[:count]})
		if err != nil {
			t.Fatal(err)
		}
		// The model can spell a non-BMP character as two JSON escapes.
		escaped := strings.NewReplacer("📦", `\ud83d\udce6`, "🛰", `\ud83d\udef0`).Replace(string(arguments))
		return [3]string{callId, AgentToolWorkItems, escaped}
	}
	plan := harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{"goal":"Pack the list","steps":[{"id":"items","title":"Items","state":"doing"}]}`})
	legacyText := strings.Repeat("The initial plan includes ordinary model text.\n", 420)
	plan.events = append([]*InferEvent{{Kind: InferEventStart}, {Kind: InferEventText, Text: legacyText}}, plan.events[1:]...)
	world.router.script(plan, harnessTextCall("The list is ready for items."))
	if err := agent.Prompt(t.Context(), "Plan the work.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	harnessWorkPrompt(t, world.harnessTestWorld, agent, batch("at-limit", settings.ItemUpdateCount))
	if count := len(world.router.made()); count != 4 {
		t.Fatalf("the mixed plan and legal batch used %d model requests, want 4", count)
	}
	assertWork := func(harness *Harness) {
		t.Helper()
		state, err := harness.WorkState(agent.Id(), agent.Run().Id())
		if err != nil || state == nil || state.Revision != 2 || state.Work == nil || state.Work.Goal != "Pack the list" {
			t.Fatalf("work report: %+v, %v", state, err)
		}
		query := HarnessWorkItemQuery{Step: "items", State: AgentWorkDone}
		for start := 0; start < settings.ItemUpdateCount; {
			page, err := harness.WorkItems(agent.Id(), agent.Run().Id(), query)
			if err != nil || len(page.Items) == 0 || page.Summary == nil || page.Summary.Total != settings.ItemUpdateCount ||
				page.Summary.Known != settings.ItemUpdateCount || page.Summary.Counts.Done != settings.ItemUpdateCount {
				t.Fatalf("batch page starting at %d: %+v, %v", start, page, err)
			}
			if end := start + len(page.Items); end > settings.ItemUpdateCount || !reflect.DeepEqual(page.Items, items[start:end]) {
				t.Fatalf("batch page changed items %d to %d", start, end)
			}
			start += len(page.Items)
			if (page.Cursor == "") != (start == settings.ItemUpdateCount) {
				t.Fatalf("unexpected cursor after item %d: %q", start, page.Cursor)
			}
			query.Cursor = page.Cursor
		}
	}
	assertWork(world.harness)
	harnessWorkPrompt(t, world.harnessTestWorld, agent, batch("over-limit", settings.ItemUpdateCount+1))
	if count := len(world.router.made()); count != 6 {
		t.Fatalf("the refused batch brought model requests to %d, want 6", count)
	}
	assertWork(world.harness)

	reader := &harnessWorkAppendFaults{harnessTestRecordLog: world.record}
	nodes, err := reader.Nodes(t.Context(), agent.Run().Id())
	if err != nil {
		t.Fatal(err)
	}
	var rejected bool
	for _, node := range nodes {
		if result := node.Entry.Message(); result != nil && result.ToolCallId() == "over-limit" {
			rejected = result.IsError()
		}
	}
	if !rejected {
		t.Fatal("the over-limit batch did not produce a refused tool result")
	}
	restarted, err := NewHarness(&HarnessArgs{Settings: world.harness.settings, Router: router, Journal: world.journal,
		Observer: world.journal.observe, Skill: world.skill,
		Runs: world.runs, Clock: world.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{},
		OpenRuns: openRuns, RunReader: reader, WorkspaceParent: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	world.journal.bind(restarted)
	agents, err := restarted.Reopen(t.Context())
	if err != nil || len(agents) != 1 || agents[0].Id() != agent.Id() {
		t.Fatalf("reopened agents: %d, %v", len(agents), err)
	}
	assertWork(restarted)

	beforeFollowUp, err := reader.view(t.Context(), agent.Run().Id())
	if err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessTextCall("Finished the reopened check."))
	if err := agents[0].Prompt(t.Context(), "Use the existing work list.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agents[0].WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	archived, err := reader.view(t.Context(), agent.Run().Id())
	if err != nil || len(archived.Calls) != len(beforeFollowUp.Calls)+1 {
		t.Fatalf("the first reopened model call was not recorded: %v", err)
	}
	last := archived.Calls[len(archived.Calls)-1]
	rebuilt, err := SessionRebuild(t.Context(), &SessionRebuildArgs{Run: archived, Call: last})
	if err != nil || rebuilt.Check != SessionCheckVerified || !bytes.Equal(rebuilt.RequestSha256[:], last.Body.GetContext().GetRequestSha256()) {
		t.Fatalf("post-reopen request hash did not match the archive: %+v, %v", rebuilt, err)
	}
	var hadWorkPart, hadLegacyText bool
	for _, step := range rebuilt.Path {
		if node, ok := archived.Node(step.NodeId); ok {
			for _, part := range node.Body.GetParts() {
				hadWorkPart = hadWorkPart || part.GetMediaType() == sessionWorkPartMediaType
				hadLegacyText = hadLegacyText || (part.GetMediaType() == sessionPartMediaType &&
					bytes.Equal(node.PartBytes[part.GetPointer()], []byte(legacyText)))
			}
		}
	}
	if !hadWorkPart || !hadLegacyText {
		t.Fatalf("the rebuilt request did not use both recorded representations: work %t, text %t", hadWorkPart, hadLegacyText)
	}
}

// A later large work call can fit the journal when 64 smaller candidates
// precede it. Processing the smaller candidates first spends all the part slots.
func TestHarnessWorkJournalPrefersLargerWorkArguments(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	count := DefaultRecordBodySettings().SessionPartCount
	blocks := make([]*HarnessPiBlock, 0, count+1)
	block := func(id string, items []AgentWorkItem) *HarnessPiBlock {
		t.Helper()
		arguments, err := json.Marshal(agentWorkItemUpdate{Step: "items", Items: items})
		if err != nil {
			t.Fatal(err)
		}
		return NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: id, Name: AgentToolWorkItems, Arguments: arguments})
	}
	small := []AgentWorkItem{{Id: "one", Name: "One item", State: AgentWorkDone, Note: strings.Repeat("a", 100)}}
	for i := range count {
		blocks = append(blocks, block(fmt.Sprintf("small-%d", i), small))
	}
	large := make([]AgentWorkItem, 105)
	for i := range large {
		large[i] = AgentWorkItem{Id: fmt.Sprintf("large-%d", i), Name: "Additional item", State: AgentWorkDone, Note: strings.Repeat("b", 180)}
	}
	blocks = append(blocks, block("large", large))
	journal := func(content []*HarnessPiBlock) (*SessionJournaled, []byte) {
		t.Helper()
		message := NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: content, StopReason: HarnessPiStopToolUse})
		run, node, err := SessionNodeOfHarness(&HarnessJournalNode{RunId: NewId(), AgentId: NewId(),
			Entry: NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", world.clock.Now(), message)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		journaled, err := world.sessions.Journal(t.Context(), run, node)
		if err != nil || len(journaled) != 1 || len(journaled[0].Parts) == 0 {
			t.Fatalf("the assistant's work did not journal: %v", err)
		}
		return journaled[0], node.Item
	}
	journaled, _ := journal(blocks)
	largePointer := fmt.Sprintf("/message/content/%d/arguments", count)
	if part := journaled.Parts[0]; part.GetPointer() != largePointer || part.GetMediaType() != sessionWorkPartMediaType {
		t.Fatalf("the cut began with a smaller argument at %s", part.GetPointer())
	}

	text := NewHarnessPiTextBlock(strings.Repeat("Ordinary \"quoted\" model text with a line break.\n", 1000))
	const legacyCalls = 60
	legacy, item := journal(append(append([]*HarnessPiBlock{}, blocks[:legacyCalls]...), text))
	value, err := sessionItemDecode(item)
	if err != nil {
		t.Fatal(err)
	}
	legacyItem, legacyCuts, err := sessionCutParts(value, DefaultRecordBodySettings(), func(uint64) bool { return true })
	if err != nil || !bytes.Equal(legacy.Item, legacyItem) || len(legacy.Parts) != 1 || len(legacyCuts) != 1 {
		t.Fatalf("a legacy-sized mixed item changed its archived bytes or part count: %v", err)
	}
	if part := legacy.Parts[0]; part.GetMediaType() != sessionPartMediaType || part.GetPointer() != fmt.Sprintf("/message/content/%d/text", legacyCalls) ||
		*SessionPartRefOf(part) != *SessionPartRefOf(legacyCuts[0].part) {
		t.Fatal("the legacy cut changed its text reference")
	}

	mixed, _ := journal(append(blocks, text))
	textPointer := fmt.Sprintf("/message/content/%d/text", count+1)
	if len(mixed.Parts) < 2 || mixed.Parts[0].GetPointer() != textPointer || mixed.Parts[0].GetMediaType() != sessionPartMediaType ||
		mixed.Parts[1].GetPointer() != largePointer || mixed.Parts[1].GetMediaType() != sessionWorkPartMediaType {
		t.Fatal("ordinary text and the large native arguments did not win the mixed part budget")
	}
}

// Only native work argument objects gain the new media type. The old request
// hash input and omitted/pruned display markers retain their string form.
func TestHarnessWorkArgumentPartsPreserveSessionRendering(t *testing.T) {
	const pointer = "/message/content/0/arguments"
	contents := strings.Repeat(`{"name":"`+strings.Repeat("N", 64)+`"},`, 16) + `{"name":"one"}`
	item := []byte(`{"type":"message","message":{"role":"assistant","content":[{"type":"toolCall","name":"work_items","arguments":{"example":[` +
		contents + `]}}]}}`)
	value, err := sessionItemDecode(item)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := CanonicalJson(item)
	if err != nil {
		t.Fatal(err)
	}
	keep := func(uint64) bool { return true }
	settings := DefaultRecordBodySettings()
	pointers := sessionWorkArgumentPointers(value)
	if len(pointers) != 1 || pointers[0] != pointer {
		t.Fatalf("work pointers: %v", pointers)
	}
	if recorded, cuts, err := sessionCutParts(value, settings, keep, pointers...); err != nil || len(cuts) != 0 || !bytes.Equal(recorded, canonical) {
		t.Fatalf("an item within the cap changed: %d cuts, %v", len(cuts), err)
	}
	settings.SessionItemByteCount = 512
	recorded, cuts, err := sessionCutParts(value, settings, keep, pointers...)
	if err != nil || len(cuts) != 1 || cuts[0].part.GetMediaType() != sessionWorkPartMediaType {
		t.Fatalf("expected one structured work part: %d cuts, %v", len(cuts), err)
	}
	cut := cuts[0]
	content, err := RecordStreamBytes(cut.content)
	if err != nil {
		t.Fatal(err)
	}
	parts := []*protocol.SessionPart{cut.part}
	if err := sessionPartRefsCheck(recorded, parts); err != nil {
		t.Fatal(err)
	}
	node := &SessionRenderNode{Type: SessionNodeMessage, Item: recorded, Parts: parts, PartBytes: map[string][]byte{pointer: content}}
	drawValue := func(item []byte) any {
		t.Helper()
		v, err := sessionItemDecode(item)
		if err != nil {
			t.Fatal(err)
		}
		at, err := SessionPointerGet(v, pointer)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	if sent, err := sessionRenderItemOf(node, sessionRenderSend); err != nil || !bytes.Equal(sent.Item, canonical) {
		t.Fatalf("sending the held argument changed its object: %v", err)
	}
	ref, err := sessionPartRefText(cut.part)
	if err != nil {
		t.Fatal(err)
	}
	if hashed, err := sessionRenderItemOf(node, sessionRenderHash); err != nil || drawValue(hashed.Item) != string(ref) {
		t.Fatalf("the request hash stopped using its reference string: %v", err)
	}
	legacyPart := &protocol.SessionPart{Pointer: pointer, Sha256: cut.part.GetSha256(), Size: cut.part.GetSize(), MediaType: sessionPartMediaType}
	legacy, err := SessionItemRestore(recorded, []*protocol.SessionPart{legacyPart}, node.PartBytes)
	if err != nil || drawValue(legacy) != string(content) {
		t.Fatalf("legacy restoration could not open the argument as text: %v", err)
	}

	tampered := bytes.Clone(content)
	tampered[len(tampered)-2] ^= 1
	if _, err := SessionItemRestore(recorded, parts, map[string][]byte{pointer: tampered}); !errors.Is(err, ErrSessionPartInvalid) {
		t.Fatalf("tampered work bytes restored: %v", err)
	}
	foreign := bytes.Replace(recorded, []byte(`"work_items"`), []byte(`"other_tool"`), 1)
	if err := sessionPartRefsCheck(foreign, parts); !errors.Is(err, ErrSessionNodeInvalid) {
		t.Fatalf("a non-work tool accepted the structured work part: %v", err)
	}
	if _, err := SessionItemRestore(foreign, parts, node.PartBytes); !errors.Is(err, ErrSessionPartInvalid) {
		t.Fatalf("a foreign structured work part restored: %v", err)
	}
	for _, omitted := range []bool{false, true} {
		cut.part.Omitted = omitted
		node.PartBytes = map[string][]byte{pointer: []byte(SessionPartMarker(cut.part))}
		if _, err := SessionItemRestore(recorded, parts, node.PartBytes); !errors.Is(err, ErrSessionPartInvalid) {
			t.Fatalf("omitted=%t accepted a held marker as work bytes: %v", omitted, err)
		}
		if _, err := SessionRenderRequest(sessionHarnessRenderer{}, &SessionRenderInput{Nodes: []*SessionRenderNode{node}}); !errors.Is(err, ErrSessionPartInvalid) {
			t.Fatalf("omitted=%t sent a held marker as work bytes: %v", omitted, err)
		}
		node.PartBytes = nil
		if displayed, err := sessionRenderItemOf(node, sessionRenderDisplay); err != nil || drawValue(displayed.Item) != SessionPartMarker(cut.part) {
			t.Fatalf("omitted=%t changed the display marker: %v", omitted, err)
		}
	}
}

// Exercises the real session journal's filesystem/record boundary. An index
// failure before append leaves no receipt, an append refusal leaves no plan
// even after reopening, and a committed receipt survives a later index fault.
func TestHarnessWorkReceiptCommitAgreesWithReopenAcrossJournalFaults(t *testing.T) {
	tools := map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}
	world := newHarnessRecordTestWorld(t, nil, tools)
	openRuns := newHarnessTestOpenRuns()
	world.harness.openRuns = openRuns
	index := &harnessWorkIndexFaults{SidecarStore: world.sessions.store}
	record := &harnessWorkAppendFaults{harnessTestRecordLog: world.record, index: index}
	world.sessions.store, world.sessions.record = index, record
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	refuse := func(callId string) {
		t.Helper()
		world.router.script(harnessToolsCall([3]string{callId, AgentToolWorkPlan, `{"goal":"Rejected","steps":[]}`}))
		if err := agent.Prompt(t.Context(), "Try the work report.", nil); err != nil {
			t.Fatal(err)
		}
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if state, err := world.harness.WorkState(agent.Id(), agent.Run().Id()); err != nil || state != nil {
			t.Fatalf("refused work changed the live plan: %+v, %v", state, err)
		}
	}
	observe := world.harness.observer
	world.harness.observer = func(agentId Id, event *HarnessEvent) {
		observe(agentId, event)
		if event.Type == HarnessEventToolExecutionStart && event.fields.str("toolCallId") == "index-refusal" {
			index.next = true
		}
	}
	refuse("index-refusal")
	refuse("append-refusal")
	if index.rejected != 1 || record.orphanKey == "" {
		t.Fatalf("the faults were not exercised: index %d, orphan %q", index.rejected, record.orphanKey)
	}
	reopen := func() (*Harness, HarnessAgent) {
		t.Helper()
		session, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: index, Redactor: world.sessions.redactor})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, found := session.Node(agent.Run().Id(), record.orphanKey); found {
			t.Fatal("an uncommitted receipt was visible as a journaled key")
		}
		if _, err := session.Journal(t.Context(), &SessionRun{RunId: agent.Run().Id()}, &SessionNode{
			Key: "child", ParentKey: record.orphanKey, Type: SessionNodeMessage, Item: []byte(`{}`),
		}); !errors.Is(err, ErrSessionNodeRefused) {
			t.Fatalf("a prepared key could anchor a new child: %v", err)
		}
		journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return session, nil })
		harness, err := NewHarness(&HarnessArgs{Router: world.router, Journal: journal, Skill: world.skill, Runs: world.runs,
			Clock: world.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, OpenRuns: openRuns,
			RunReader: record, WorkspaceParent: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(harness.Close)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agents, err := harness.Reopen(t.Context())
		if err != nil || len(agents) != 1 {
			t.Fatalf("reopened %d agents: %v", len(agents), err)
		}
		return harness, agents[0]
	}
	restarted, again := reopen()
	if state, err := restarted.WorkState(again.Id(), again.Run().Id()); err != nil || state != nil {
		t.Fatalf("an abandoned index manufactured work on reopen: %+v, %v", state, err)
	}
	retry := [3]string{"append-refusal", AgentToolWorkPlan, `{"goal":"Accepted retry","steps":[]}`}
	harnessWorkPrompt(t, world.harnessTestWorld, again, retry,
		[3]string{"post-append", AgentToolWorkPlan, `{"goal":"Durable report","steps":[]}`})
	harnessWorkPrompt(t, world.harnessTestWorld, again, retry,
		[3]string{"next", AgentToolWorkPlan, `{"goal":"Next report","steps":[]}`})
	current, err := restarted.WorkState(again.Id(), again.Run().Id())
	if err != nil || current == nil || current.Revision != 3 || current.Work.Goal != "Next report" ||
		index.afterAppend == "" || index.rejected != 2 {
		t.Fatalf("live commitment did not follow record append: %+v, index rejections %d, %v", current, index.rejected, err)
	}
	newJournal := func() *SessionJournal {
		t.Helper()
		session, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: index, Redactor: world.sessions.redactor})
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	runId := agent.Run().Id()
	id, chain, found := newJournal().Node(runId, record.committedKey)
	if !found || id == (Id{}) || chain == ([32]byte{}) {
		t.Fatal("a fresh session journal lost an acknowledged receipt after its cache write failed")
	}
	if _, err := newJournal().Journal(t.Context(), &SessionRun{RunId: runId}, &SessionNode{
		Key: record.committedKey, Type: SessionNodeMessage, Item: []byte(`{}`),
	}); !errors.Is(err, ErrSessionNodeRefused) {
		t.Fatalf("a fresh session journal accepted a duplicate committed key: %v", err)
	}
	parent := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), record.committedKey, world.clock.Now(),
		NewHarnessPiUserMessage("After the confirmed report.", nil, world.clock.Now().UnixMilli()))
	run, child, err := SessionNodeOfHarness(&HarnessJournalNode{RunId: runId, AgentId: agent.Id(), Entry: parent}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newJournal().Journal(t.Context(), run, child); err != nil {
		t.Fatalf("a fresh session journal could not attach a child to a confirmed receipt: %v", err)
	}
	reopened, last := reopen()
	restored, err := reopened.WorkState(last.Id(), last.Run().Id())
	if err != nil || !reflect.DeepEqual(harnessReportedWork(current), harnessReportedWork(restored)) ||
		restored.Work.Progress == nil || restored.Work.Progress.TimeLeftS != nil {
		t.Fatalf("replay disagreed with live commitment: %+v, %+v, %v", current, restored, err)
	}
}

// Restore accepted, rejected, and retried reports using their existing tool results.
func TestHarnessWorkReopenReplaysCurrentAndEarlierGoals(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	world, agent := newHarnessWorkFollowUpWorld(t, &HarnessArgs{OpenRuns: openRuns})
	items := [3]string{"latest", AgentToolWorkItems, `{"step":"sort","total":3,"items":[{"id":"a","name":"First box","state":"done"}]}`}
	harnessWorkPrompt(t, world, agent,
		[3]string{"first", AgentToolWorkPlan, `{"goal":"Check boxes","steps":[{"id":"old","title":"Check","state":"doing"}]}`},
		[3]string{"first-items", AgentToolWorkItems, `{"step":"old","items":[{"id":"b","name":"Earlier box","state":"failed"}]}`},
		[3]string{"next", AgentToolWorkPlan, `{"goal":"Sort boxes","steps":[{"id":"sort","title":"Sort","state":"doing"}]}`},
		[3]string{"refused", AgentToolWorkItems, `{"step":"old","total":3}`}, items)
	harnessWorkPrompt(t, world, agent, items)
	world.clock.Advance(time.Second)
	before, err := world.harness.WorkState(agent.Id(), agent.Run().Id())
	if err != nil || before == nil || before.Revision != 4 {
		t.Fatalf("before restart: %+v, %v", before, err)
	}
	restarted, err := NewHarness(&HarnessArgs{Settings: world.harness.settings, Router: world.harness.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{
			AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], AgentToolWorkItems: harnessToolSpecs[AgentToolWorkItems],
		}, TurnHooks: map[string]HarnessTurnHook{}, OpenRuns: openRuns,
		RunReader: &harnessTestRunReader{journal: world.journal}, WorkspaceParent: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	after, err := restarted.WorkState(agent.Id(), agent.Run().Id())
	if err != nil || !reflect.DeepEqual(harnessReportedWork(after), harnessReportedWork(before)) ||
		after.Work.Progress == nil || after.Work.Progress.Ended != nil || after.Work.Progress.TimeLeftS != nil {
		t.Fatalf("work changed at restart: %+v / %+v, %v", before, after, err)
	}
	history := reopened[0].Run().work.history(0, restarted.workSettings())
	if len(history) != 1 || history[0].Goal != "Check boxes" || history[0].Steps[0].Items.Counts.Failed != 1 {
		t.Fatalf("earlier goals: %+v", history)
	}
	page, err := restarted.WorkItems(agent.Id(), agent.Run().Id(), HarnessWorkItemQuery{Step: "sort"})
	if err != nil || len(page.Items) != 1 || page.Items[0].Name != "First box" || page.Summary.Total != 3 {
		t.Fatalf("restored items: %+v, %v", page, err)
	}
}

// Reads the subscription command through the same signature check as a receiving link.
func harnessWorkPeer(t *testing.T, sidecarId Id, origin *HarnessOrigin) (*HarnessRpcCodec, *HarnessRpcCodec, *HarnessRpcCommand) {
	t.Helper()
	expect, args := testHarnessAttachExpect(sidecarId)
	args.Mode, args.Origin = HarnessAttachModeCarried, origin
	statement, err := NewHarnessAttachOrigin(args)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x55}, bridge.SigningSeedByteCount))
	signed := testHarnessSignAttachOrigin(t, statement, key, HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN)
	header, err := VerifyHarnessAttachOrigin(signed, testIdentityPublicKey(key), expect)
	if err != nil {
		t.Fatal(err)
	}
	caller, receiver, link := newTestHarnessRpcSession(t, header, HarnessRpcModeSession, nil)
	command, refusal := testHarnessRpcSend(t, caller, receiver, link, `{"id":"work-view","type":"subscribe","from_seq":0}`)
	if refusal != nil {
		t.Fatal(refusal.Error)
	}
	return caller, receiver, command
}

// A verified remote person's device can subscribe and page. The receiving
// policy denies an unpaired peer, a model origin or a different run.
func TestHarnessWorkAttachScopesReadToAuthorizedRunAndPerson(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	peerId, runId := NewId(), agent.Run().Id()
	var allowed atomic.Bool
	allowed.Store(true)
	admit := func(ctx context.Context, peer, targetAgent, targetRun Id) error {
		if !allowed.Load() || peer != peerId || targetAgent != agent.Id() || targetRun != runId {
			return errors.New("receiving island policy refused")
		}
		return nil
	}
	caller, receiver, command := harnessWorkPeer(t, peerId, HarnessPersonOrigin())
	attachment, err := receiver.WorkView(t.Context(), command, world.harness, agent.Id(), runId, admit)
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 4)
	initial, stop, err := attachment.Subscribe(func(event *HarnessEvent) { written <- receiver.WriteEvent(event) })
	if err != nil || initial != nil {
		t.Fatalf("initial view: %+v, %v", initial, err)
	}
	t.Cleanup(stop)
	harnessWorkPrompt(t, world, agent,
		[3]string{"plan", AgentToolWorkPlan, `{"goal":"Review boxes","done":"Report each box","first_pass":["box"],"deadline":"in an hour","steps":[{"id":"box","title":"Review","state":"doing"}]}`},
		[3]string{"items", AgentToolWorkItems, `{"step":"box","items":[{"id":"a","name":"Private box","state":"done"}]}`})
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	_, event, err := caller.ReadRecord()
	if err != nil || event.WorkUpdate() == nil || event.WorkUpdate().Work.Goal != "Review boxes" {
		t.Fatalf("remote event: %+v, %v", event, err)
	}
	late, stopLate, err := attachment.Subscribe(func(event *HarnessEvent) {})
	if err != nil || late == nil || late.Revision != 2 || late.ProgressRevision == 0 || late.Work == nil || late.Work.Progress == nil ||
		late.Work.Progress.Ended == nil || *late.Work.Progress.Ended != AgentWorkOutcomeEnded ||
		late.Work.Progress.Kind != AgentWorkProgressCount || late.Work.Progress.Total != 1 {
		t.Fatalf("late attach did not start with numeric progress: %+v, %v", late, err)
	}
	t.Cleanup(stopLate)
	page, err := attachment.Items(HarnessWorkItemQuery{Step: "box"})
	if err != nil || len(page.Items) != 1 || page.Items[0].Name != "Private box" {
		t.Fatalf("remote item: %+v, %v", page, err)
	}
	_, unrelated, unrelatedCommand := harnessWorkPeer(t, NewId(), HarnessPersonOrigin())
	_, model, modelCommand := harnessWorkPeer(t, peerId, HarnessRunOrigin(NewId(), NewId(), false))
	for _, attempt := range []struct {
		codec   *HarnessRpcCodec
		command *HarnessRpcCommand
		run     Id
	}{
		{codec: unrelated, command: unrelatedCommand, run: runId},
		{codec: model, command: modelCommand, run: runId},
		{codec: receiver, command: command, run: NewId()},
		{codec: receiver, command: NewHarnessRpcCommand("forged", HarnessRpcSubscribe), run: runId},
	} {
		if view, err := attempt.codec.WorkView(t.Context(), attempt.command, world.harness, agent.Id(), attempt.run, admit); view != nil || !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("unauthorized attach obtained a view: %+v, %v", view, err)
		}
	}
	harnessWorkPrompt(t, world, agent,
		[3]string{"new-goal", AgentToolWorkPlan, `{"goal":"Next boxes","steps":[]}`})
	earlier, err := attachment.EarlierGoals(0)
	if err != nil || len(earlier) != 1 || earlier[0].Goal != "Review boxes" {
		t.Fatalf("earlier attached goal: %+v, %v", earlier, err)
	}
	allowed.Store(false)
	if earlier, err := attachment.EarlierGoals(0); earlier != nil || !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("revoked peer retained its history access: %+v, %v", earlier, err)
	}
}

// The ordinary daemon event method retains sequence and public events for a
// non-person view, withholds all private plan payloads, and gives the owner
// the original events and current state.
func TestHarnessWorkDaemonWithholdsReportAndStreamingArguments(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	methods := newTestHarnessDaemonMethods(world, map[int64]bool{17: true})
	world.harness.viewLog().open(agent.Id(), 0)
	secret := "Private planning text"
	args := `{"goal":"` + secret + `","steps":[]}`
	stream := harnessToolsCall([3]string{"private", AgentToolWorkPlan, args})
	// A provider may deliver arguments before it has resolved the tool name.
	stream.events[1].ToolCall.Name = ""
	world.router.script(stream, harnessTextCall("Public result."))
	if err := agent.Prompt(t.Context(), "Run the tools.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	params := &HarnessEventsParams{Agent: agent.Id().String()}
	person, model := &HarnessEventsReply{}, &HarnessEventsReply{}
	for _, view := range []struct {
		caller *testHarnessCaller
		reply  *HarnessEventsReply
	}{
		{caller: &testHarnessCaller{pid: 5, confirmed: true}, reply: person},
		{caller: &testHarnessCaller{pid: 17, confirmed: true}, reply: model},
	} {
		if err := view.caller.call(methods[HarnessDaemonMethodEvents], params, view.reply); err != nil {
			t.Fatal(err)
		}
	}
	if person.Work == nil || person.Work.ProgressRevision == 0 || person.Work.Work == nil || person.Work.Work.Goal != secret ||
		model.Work != nil || person.Next != model.Next || len(person.Events) != len(model.Events) {
		t.Fatalf("unexpected view envelopes: person=%+v model=%+v", person.Work, model.Work)
	}
	sawPrivate, sawStub, sawPublic := false, false, false
	for i, raw := range model.Events {
		if bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte(`"progress_revision"`)) {
			t.Fatalf("the model received private work data in event %d: %s", i, raw)
		}
		sawPrivate = sawPrivate || bytes.Contains(person.Events[i], []byte(secret))
		sawStub = sawStub || bytes.Contains(raw, []byte("Work report withheld."))
		sawPublic = sawPublic || bytes.Contains(raw, []byte("Public result."))
	}
	if !sawPrivate || !sawStub || !sawPublic {
		t.Fatal("the event log lost the owner text, restricted stub, or unrelated answer")
	}
}

// Classification survives delta folding while normal tool deltas retain their bytes.
func TestHarnessWorkRestrictedDeltasSurviveEventFolding(t *testing.T) {
	makeDelta := func(text string, private bool) *HarnessEvent {
		return NewHarnessMessageUpdateEvent(nil, &HarnessAssistantMessageEvent{
			Type: HarnessAssistantEventToolCallDelta, ContentIndex: 1, Delta: text, workPayload: private,
		})
	}
	work := harnessEventFold(makeDelta("private ", true), makeDelta("arguments", false))
	if update := work.WithholdWork().AssistantMessageEvent(); update == nil || update.Delta != "" {
		t.Fatalf("folded private arguments: %+v", update)
	}
	open := makeDelta("other-tool arguments", false)
	if open.WithholdWork() != open || !strings.Contains(open.AssistantMessageEvent().Delta, "other-tool") {
		t.Fatal("the unrelated delta was changed")
	}
	if _, err := json.Marshal(work); err != nil {
		t.Fatal(err)
	}
}

// The journal fixtures issue a fresh prompt that reports items without
// restating the plan. Use a measured weak model for that supported flow.
// Keep the large window for the maximum escaped item batch.
func harnessWorkFollowUpRouter(t *testing.T) *harnessAskModeRouter {
	t.Helper()
	manifest := testInferManifest()
	model := manifest.Models[0]
	model.Measured = true
	model.HarnessStrength = HarnessStrengthWeak
	model.HarnessSettings = &HarnessModelSettings{MeasuredOn: "2026-12-14", TypedTools: HarnessSwitchOn}
	model.ContextWindow = 4 * 1024 * 1024
	router := newHarnessScriptedRouter(t)
	router.catalog = testInferLocalCatalog(t, manifest, testInferDevice("linux/amd64", InferDeviceClassLaptop, 24, false))
	return &harnessAskModeRouter{harnessScriptedRouter: router}
}

// Keep the native tools and the writer's original prompt boundaries.
func newHarnessWorkFollowUpWorld(t *testing.T, args *HarnessArgs) (*harnessTestWorld, HarnessAgent) {
	t.Helper()
	if args == nil {
		args = &HarnessArgs{}
	}
	router := harnessWorkFollowUpRouter(t)
	args.Router = router
	args.Settings = DefaultHarnessSettings()
	args.Settings.SmallToolNames = append(args.Settings.SmallToolNames, AgentToolWorkItems)
	world := newHarnessTestWorld(t, router.harnessScriptedRouter, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], AgentToolWorkItems: harnessToolSpecs[AgentToolWorkItems],
	}, args)
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner", Model: "local-gemma-4-e2b-off"})
	harnessCheckWorkFollowUpTools(t, agent)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	return world, agent
}

// Verify that the selected model is measured and the item reports reach
// the native writer with both declarations available.
func harnessCheckWorkFollowUpTools(t *testing.T, agent HarnessAgent) {
	t.Helper()
	native := agent.(*harnessAgent)
	if !native.weakHarness() || !native.controls.TypedTools.enabled(false) {
		t.Fatal("the model was not admitted with its measured typed profile")
	}
	for _, name := range []string{AgentToolWorkPlan, AgentToolWorkItems} {
		if _, _, ok := native.toolSet.tool(name); !ok {
			t.Fatalf("the typed profile did not declare %s", name)
		}
	}
}

// A plan that changes with nothing watching the agent makes no event, so its close waits for none, and a thread that opens
// later is told the plan as it is then. While the thread watches, a change is an event again.
func TestHarnessThreadStartsWithThePlanNothingWatched(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan, `{"goal":"First goal"}`})
	if agent.(*harnessAgent).workObserved() {
		t.Fatal("a log no thread reads counts as something watching the agent")
	}
	planOf := func(start *HarnessViewStart) *HarnessWorkUpdate {
		t.Helper()
		var plan *HarnessWorkUpdate
		for _, encoded := range start.Standing {
			if event := harnessTestEventOf(t, encoded); event.Type == HarnessEventWorkUpdate {
				plan = event.WorkUpdate()
			}
		}
		return plan
	}
	start, closeThread, err := world.harness.OpenThread(agent.Id())
	if err != nil {
		t.Fatal(err)
	}
	defer closeThread()
	if plan := planOf(start); plan == nil || plan.Revision != 1 || plan.Work == nil || plan.Work.Goal != "First goal" {
		t.Fatalf("the plan at the thread's start: %+v", plan)
	}
	if !agent.(*harnessAgent).workObserved() {
		t.Fatal("a thread does not count as something watching the agent")
	}
	harnessWorkPrompt(t, world, agent, [3]string{"plan2", AgentToolWorkPlan, `{"goal":"Second goal"}`})
	// progress on the first plan may come before it, and the change waits for its place in the cadence
	world.clock.Advance(time.Second)
	for after, told := start.After, false; !told; {
		read, err := world.harness.ViewEvents(t.Context(), agent.Id(), after, 20*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		after = read.Next
		for _, encoded := range read.Events {
			event := harnessTestEventOf(t, encoded)
			if event.Type != HarnessEventWorkUpdate {
				continue
			}
			if plan := event.WorkUpdate(); plan.Revision == 2 {
				told = plan.Work != nil && plan.Work.Goal == "Second goal"
				if !told {
					t.Fatalf("the change is told as %+v", plan)
				}
			}
		}
	}
	// a second thread finds that plan in the log and is not told of it twice
	again, closeAgain, err := world.harness.OpenThread(agent.Id())
	if err != nil {
		t.Fatal(err)
	}
	defer closeAgain()
	plans := 0
	for _, encoded := range again.Standing {
		if harnessTestEventOf(t, encoded).Type == HarnessEventWorkUpdate {
			plans += 1
		}
	}
	if 1 < plans {
		t.Fatalf("%d plans stand", plans)
	}
}
