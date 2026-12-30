//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A person's decision reaches the call it is about, whatever became of the daemon that parked it (DESIGN-COMPUTE §34.6,
// Q-PAR-8).
package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// An outward effect whose yes rests on facts beside its action, which no restart keeps.
type testParkedFactsEffect struct {
	harnessTestEffect
}

// One fact the person is shown, the settings.
func (self *testParkedFactsEffect) yesFacts() []harnessYesFact {
	return []harnessYesFact{{What: harnessYesSettings, Sum: "as shown"}}
}

// Takes the facts the person was asked with, and keeps none.
func (self *testParkedFactsEffect) askedWith([]harnessYesFact) {}

// One parked call whose daemon can be restarted: the approvals, the gate, the run's record and its threads outlive it.
type testParkedDaemon struct {
	approval *harnessApprovalWorld
	world    *harnessTestWorld
	args     HarnessArgs
	threads  *ThreadStore
	harness  *Harness
	agent    *harnessAgent
	view     *HarnessParkedCall
}

// Parks one call, which asks for effect's approval, and lets its turn end.
func newTestParkedDaemon(t *testing.T, effect SidecarEffect) *testParkedDaemon {
	t.Helper()
	return newTestParkedDaemonOf(t, effect, &harnessTestTool{name: "held", tier: HarnessToolTierOutward}, "{}", func([]byte) {})
}

// The same for a call of tool with args as the model writes them. sees gets what the action is made of, each time.
func newTestParkedDaemonOf(t *testing.T, effect SidecarEffect, tool *harnessTestTool, args string, sees func(args []byte)) *testParkedDaemon {
	t.Helper()
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	if effect != nil {
		request.Effect = effect
	}
	tool.outward = func(_ *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) {
		sees(args)
		again := *request
		return &again, nil
	}
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: tool}, false, HarnessProfileLocal)
	tools := map[string]*HarnessToolSpec{spec.Name: spec}
	store, _ := newThreadTestStore(nil)
	openRuns := &testFolderOpenRuns{harnessTestOpenRuns: newHarnessTestOpenRuns()}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals, Threads: store, OpenRuns: openRuns})
	approval.gate.runs = world.runs
	daemon := &testParkedDaemon{approval: approval, world: world, threads: store, harness: world.harness,
		args: HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs, Clock: world.clock, Tools: tools,
			TurnHooks: map[string]HarnessTurnHook{}, OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal},
			Gate: approval.gate, Approvals: approval.approvals, Threads: store, RunBudgets: world.runBudgets}}
	daemon.agent = world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, daemon.agent)
	world.router.script(harnessToolsCall([3]string{"send", spec.Name, args}), harnessTextCall("Waiting."))
	harnessPromptIdle(t, daemon.agent, "send a note")
	parked := log.until(t, HarnessEventCallParked)
	daemon.view = parked[len(parked)-1].ParkedCall()
	log.until(t, HarnessEventAgentSettled)
	if err := daemon.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	return daemon
}

// Stops the daemon and starts the next one, which takes its run up.
func (self *testParkedDaemon) restart(t *testing.T) {
	t.Helper()
	self.harness.Close()
	self.start(t)
}

// Starts a daemon on what the last one left.
func (self *testParkedDaemon) start(t *testing.T) {
	t.Helper()
	args := self.args
	args.WorkspaceParent = t.TempDir()
	harness, err := NewHarness(&args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	harness.reviewSettings = harnessTestSingleWorkerSettings
	reopened, err := harness.Reopen(t.Context())
	if err != nil || len(reopened) != 1 || reopened[0].Id() != self.agent.Id() {
		t.Fatalf("reopened %d agents: %v", len(reopened), err)
	}
	self.harness, self.agent = harness, reopened[0].(*harnessAgent)
}

// Waits until no parked call is left and its message has been read.
func (self *testParkedDaemon) settled(t *testing.T) {
	t.Helper()
	self.agent.parkedWorkers.Wait()
	if err := self.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if left := self.harness.ParkedCalls(self.agent.run.Id()); len(left) != 0 {
		t.Fatalf("still parked: %+v", left)
	}
}

// What the model read last, but for the note on its workspace, which a reopened agent's first call ends with (owner decision
// 1168).
func (self *testParkedDaemon) heard() string {
	calls := self.world.router.made()
	messages := calls[len(calls)-1].Messages
	last := len(messages) - 1
	if 0 < last && messages[last].Text() == harnessWorkspaceGoneNote {
		last--
	}
	return messages[last].Text()
}

// The one thread of the parked call.
func (self *testParkedDaemon) thread(t *testing.T) *Thread {
	t.Helper()
	versions, err := self.threads.List(t.Context())
	if err != nil || len(versions) != 1 || versions[0].Thread.What != ThreadWhatParkedCall {
		t.Fatalf("threads %+v: %v", versions, err)
	}
	return versions[0].Thread
}

// Names the request that the gate files and spends next.
func (self *testParkedDaemon) presents(approvalId Id) {
	self.approval.gate.stateLock.Lock()
	defer self.approval.gate.stateLock.Unlock()
	self.approval.gate.approvalId = approvalId
}

// Refuses the nodes that gate answers an error for, none where it is nil.
func (self *testParkedDaemon) refuses(gate func(node *HarnessJournalNode) error) {
	self.world.journal.stateLock.Lock()
	defer self.world.journal.stateLock.Unlock()
	self.world.journal.gate = gate
}

// Parks one more call, which asks for a request of its own, and lets its turn end.
func (self *testParkedDaemon) parksAnother(t *testing.T, callId string, args string) *HarnessParkedCall {
	t.Helper()
	self.presents(NewId())
	log := harnessCollect(t, self.agent)
	self.world.router.script(harnessToolsCall([3]string{callId, self.view.ToolName, args}), harnessTextCall("Waiting for both."))
	harnessPromptIdle(t, self.agent, "send another")
	parked := log.until(t, HarnessEventCallParked)
	log.until(t, HarnessEventAgentSettled)
	if err := self.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	return parked[len(parked)-1].ParkedCall()
}

// Decides the request and waits for the turn in which the agent reads what came of it, while other calls still wait.
func (self *testParkedDaemon) decides(t *testing.T, approvalId Id, state ApprovalStatusState) {
	t.Helper()
	log := harnessCollect(t, self.agent)
	self.world.router.script(harnessTextCall("Understood."))
	self.approval.approvals.decide(approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, state)
	log.until(t, HarnessEventAgentSettled)
	if err := self.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The person approves while the daemon is down. The next one runs the call once and tells the agent, and the one after
// that does neither again.
func TestHarnessParkedCallApprovedWhileDaemonDown(t *testing.T) {
	daemon := newTestParkedDaemon(t, nil)
	daemon.harness.Close()
	if thread := daemon.thread(t); !thread.State.Counted() {
		t.Fatalf("the stopped daemon closed the waiting call's thread: %+v", thread)
	}
	daemon.approval.approvals.decide(daemon.view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	daemon.world.router.script(harnessTextCall("Sent."))
	daemon.start(t)
	daemon.settled(t)
	if runs := daemon.approval.effect.count(); runs != 1 {
		t.Fatalf("the approved call ran %d times", runs)
	}
	if heard := daemon.heard(); !strings.Contains(heard, "Your call send (held, which waited on your approval of held") || !strings.Contains(heard, "it was approved and ran") {
		t.Fatalf("the agent heard %q", heard)
	}
	if thread := daemon.thread(t); thread.State != ThreadStateFinished || thread.Close == nil || thread.Close.Text != "approved, and the action ran" {
		t.Fatalf("the decided call's thread %+v", thread)
	}
	calls := len(daemon.world.router.made())
	daemon.restart(t)
	daemon.settled(t)
	if runs := daemon.approval.effect.count(); runs != 1 || len(daemon.world.router.made()) != calls {
		t.Fatalf("a further restart ran the call again: %d runs, %d model calls", runs, len(daemon.world.router.made())-calls)
	}
}

// A restart leaves the call as it was: the same id, request and expiry, nothing run. Its decision then counts, a denial
// as well as a yes.
func TestHarnessParkedCallWaitsOverRestart(t *testing.T) {
	for _, decision := range []ApprovalStatusState{ApprovalStatusApproved, ApprovalStatusDenied} {
		daemon := newTestParkedDaemon(t, nil)
		calls := len(daemon.world.router.made())
		daemon.restart(t)
		waiting := daemon.harness.ParkedCalls(daemon.agent.run.Id())
		if len(waiting) != 1 || waiting[0].Id != daemon.view.Id || waiting[0].ApprovalId != daemon.view.ApprovalId ||
			!waiting[0].Expires.Equal(daemon.view.Expires) || waiting[0].WaitingOn != daemon.view.WaitingOn {
			t.Fatalf("after the restart %+v, before it %+v", waiting, daemon.view)
		}
		if daemon.approval.effect.count() != 0 || len(daemon.world.router.made()) != calls {
			t.Fatal("the restart alone ran something")
		}
		daemon.world.router.script(harnessTextCall("Understood."))
		daemon.approval.approvals.decide(daemon.view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, decision)
		daemon.settled(t)
		runs, told := 1, "it was approved and ran"
		if decision == ApprovalStatusDenied {
			runs, told = 0, "the person denied it, so it did not run"
		}
		if daemon.approval.effect.count() != runs || !strings.Contains(daemon.heard(), told) {
			t.Fatalf("%s: %d runs, the agent heard %q", decision, daemon.approval.effect.count(), daemon.heard())
		}
	}
}

// A call nobody decided expires at the time it was given, not at one the restart gave it. The run's own time was up long
// before, so the message alone arrives, once, and no model is asked (§35.9), as where no restart came between
// (TestHarnessParallelParkedDisclosure's day).
func TestHarnessParkedCallExpiresOverRestart(t *testing.T) {
	daemon := newTestParkedDaemon(t, nil)
	calls := len(daemon.world.router.made())
	daemon.harness.Close()
	daemon.world.clock.Advance(daemon.view.Expires.Sub(daemon.world.clock.Now()) + time.Minute)
	daemon.start(t)
	daemon.settled(t)
	nodes, err := daemon.args.RunReader.Nodes(t.Context(), daemon.agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	told := []string{}
	for _, node := range nodes {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleUser && strings.Contains(message.Text(), "Your call send (held") {
			told = append(told, message.Text())
		}
	}
	want := "no decision came by " + daemon.view.Expires.UTC().Format(time.RFC3339) + ", so it did not run"
	if daemon.approval.effect.count() != 0 || len(told) != 1 || !strings.HasSuffix(told[0], want) {
		t.Fatalf("%d runs, the agent was told %q, not %q", daemon.approval.effect.count(), told, want)
	}
	if made := len(daemon.world.router.made()); made != calls {
		t.Fatalf("a run whose time is up asked the model %d times", made-calls)
	}
}

// What the person dropped stays dropped: a late approval finds no call to run after a restart either.
func TestHarnessParkedCallDroppedBeforeRestart(t *testing.T) {
	daemon := newTestParkedDaemon(t, nil)
	runId := daemon.agent.run.Id()
	if _, withdrawn := daemon.harness.parked.withdraw(daemon.agent.id, runId, daemon.view.Id); !withdrawn {
		t.Fatal("the waiting call was not withdrawn")
	}
	daemon.agent.parkedWorkers.Wait()
	calls := len(daemon.world.router.made())
	daemon.approval.approvals.decide(daemon.view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	daemon.restart(t)
	daemon.settled(t)
	if daemon.approval.effect.count() != 0 || len(daemon.world.router.made()) != calls {
		t.Fatalf("the dropped call ran %d times", daemon.approval.effect.count())
	}
}

// A yes that rested on more than the action can't be held to it after a restart, so nothing runs, and the agent and
// the thread don't wait on.
func TestHarnessParkedCallLostAtRestart(t *testing.T) {
	effect := &testParkedFactsEffect{}
	daemon := newTestParkedDaemon(t, effect)
	daemon.world.router.script(harnessTextCall("Understood."))
	daemon.restart(t)
	daemon.settled(t)
	if heard := daemon.heard(); effect.count() != 0 || !strings.Contains(heard, "the daemon restarted while it waited, so it did not run") {
		t.Fatalf("%d runs, the agent heard %q", effect.count(), heard)
	}
	if thread := daemon.thread(t); thread.State.Counted() {
		t.Fatalf("the lost call's thread still waits: %+v", thread)
	}
}

// A call's record is written beside the run, so it can follow a message whose parent it shares. The run goes on from
// the message, not from the record.
func TestHarnessReopenGoesOnPastParkedRecord(t *testing.T) {
	daemon := newTestParkedDaemon(t, nil)
	runId := daemon.agent.run.Id()
	nodes, err := daemon.args.RunReader.Nodes(t.Context(), runId)
	if err != nil {
		t.Fatal(err)
	}
	last := slices.IndexFunc(nodes, func(node *HarnessJournalNode) bool {
		message := node.Entry.Message()
		return message != nil && message.Role() == HarnessPiRoleAssistant && message.Text() == "Waiting."
	})
	if last < 0 {
		t.Fatal("the last reply is not on record")
	}
	parent, _ := nodes[last].Entry.ParentId()
	data, err := json.Marshal(&harnessTimedPark{Run: runId, Agent: daemon.agent.id, Call: "other", Tool: "held", Parked: NewId(), Pass: AgentWorkLater, Withdrawn: true})
	if err != nil {
		t.Fatal(err)
	}
	late := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), parent, daemon.world.clock.Now(), harnessTimedParkEntry, data)
	if err := daemon.world.journal.Journal(t.Context(), &HarnessJournalNode{RunId: runId, AgentId: daemon.agent.id, Entry: late}); err != nil {
		t.Fatal(err)
	}
	daemon.restart(t)
	daemon.world.router.script(harnessTextCall("Yes."))
	harnessPromptIdle(t, daemon.agent, "are you still there?")
	if err := daemon.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := daemon.world.router.made()
	if !slices.ContainsFunc(calls[len(calls)-1].Messages, func(message *InferMessage) bool { return message.Text() == "Waiting." }) {
		t.Fatal("the reopened run lost its last reply")
	}
}

// A model may give two calls one id. The message that ends the first says nothing of the second, so a restart takes the
// second up, and its decision still reaches it.
func TestHarnessParkedCallsOfOneIdEndApart(t *testing.T) {
	daemon := newTestParkedDaemon(t, nil)
	second := daemon.parksAnother(t, daemon.view.CallId, "{}")
	daemon.decides(t, daemon.view.ApprovalId, ApprovalStatusDenied)
	daemon.restart(t)
	waiting := daemon.harness.ParkedCalls(daemon.agent.run.Id())
	if len(waiting) != 1 || waiting[0].Id != second.Id || waiting[0].ApprovalId != second.ApprovalId {
		t.Fatalf("after the restart %+v, before it %+v", waiting, second)
	}
	daemon.world.router.script(harnessTextCall("Sent."))
	daemon.approval.approvals.decide(second.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	daemon.settled(t)
	if runs := daemon.approval.effect.count(); runs != 1 || !strings.Contains(daemon.heard(), "it was approved and ran") {
		t.Fatalf("the second call ran %d times, and the agent heard %q", runs, daemon.heard())
	}
}

// A call's request can change long after the call, and a later call may share its id. After a restart each is still made
// with the arguments of its own message.
func TestHarnessParkedCallChangedKeepsItsArguments(t *testing.T) {
	daemon := newTestParkedDaemon(t, nil)
	later := daemon.parksAnother(t, daemon.view.CallId, `{"later":true}`)
	changed := NewId()
	daemon.presents(changed)
	// the gate asks for another request, so the approved call waits on
	daemon.decides(t, daemon.view.ApprovalId, ApprovalStatusApproved)
	daemon.restart(t)
	first, other := func() (*harnessParkedCall, *harnessParkedCall) {
		daemon.harness.parked.stateLock.Lock()
		defer daemon.harness.parked.stateLock.Unlock()
		entries := daemon.harness.parked.agents[daemon.agent.id]
		return entries[daemon.view.Id], entries[later.Id]
	}()
	if first == nil || other == nil || first.view.ApprovalId != changed {
		t.Fatalf("after the restart %+v", daemon.harness.ParkedCalls(daemon.agent.run.Id()))
	}
	if mine, its := string(first.toolCall.Arguments), string(other.toolCall.Arguments); mine != "{}" || its != `{"later":true}` {
		t.Fatalf("the changed call is made with %s and the later one with %s", mine, its)
	}
}

// A daemon can die once the message that ends a call is on record and before the call's thread closes. The next one
// closes it, so that nothing asks the person for what they have decided.
func TestHarnessParkedCallThreadClosesAfterCrash(t *testing.T) {
	daemon := newTestParkedDaemon(t, nil)
	// this daemon gets no further than the message
	threads := daemon.harness.threads
	daemon.harness.threads = nil
	daemon.world.router.script(harnessTextCall("Understood."))
	daemon.approval.approvals.decide(daemon.view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusDenied)
	daemon.settled(t)
	if thread := daemon.thread(t); !thread.State.Counted() {
		t.Fatalf("the daemon closed the thread before it died: %+v", thread)
	}
	daemon.harness.threads = threads
	daemon.restart(t)
	daemon.settled(t)
	if thread := daemon.thread(t); thread.State.Counted() {
		t.Fatalf("the decided call's thread still waits: %+v", thread)
	}
}

// A run its person closes is closed, though its host begins to stop before the run's work has ended. No daemon takes its
// calls up, so their threads don't wait on.
func TestHarnessParkedCallThreadOfClosedRun(t *testing.T) {
	daemon := newTestParkedDaemon(t, nil)
	closed := daemon.agent.closeAgentWhere(func() bool {
		// the host stops once the person's close has begun
		daemon.harness.stateLock.Lock()
		defer daemon.harness.stateLock.Unlock()
		daemon.harness.closed = true
		return true
	})
	open, err := daemon.args.OpenRuns.List()
	if !closed || err != nil || len(open) != 0 {
		t.Fatalf("closed %t, with %d runs left open: %v", closed, len(open), err)
	}
	if thread := daemon.thread(t); thread.State.Counted() {
		t.Fatalf("the closed run's thread still waits: %+v", thread)
	}
}

// The next daemon knows a parked call from its record alone. Where the record was refused, the call's thread does not
// wait on as its daemon stops, and that of a recorded call does.
func TestHarnessParkedCallOffRecordClosesItsThread(t *testing.T) {
	daemon := newTestParkedDaemon(t, nil)
	daemon.refuses(func(node *HarnessJournalNode) error {
		if harnessParkedEntry(node.Entry) {
			return errors.New("the journal is full")
		}
		return nil
	})
	unrecorded := daemon.parksAnother(t, "unrecorded", "{}")
	daemon.harness.Close()
	versions, err := daemon.threads.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	waits := map[string]bool{}
	for _, version := range versions {
		waits[version.Thread.Where.Message] = version.Thread.State.Counted()
	}
	if len(versions) != 2 || !waits[daemon.view.Id.String()] || waits[unrecorded.Id.String()] {
		t.Fatalf("of %d threads these wait: %v", len(versions), waits)
	}
}

// A daemon that dies before a batch's results are on record leaves its calls without one, which a provider refuses to go
// on past. The next daemon answers each in its place, once: the parked call waits still, and nothing runs the other.
func TestHarnessReopenAnswersCutCalls(t *testing.T) {
	daemon := newTestParkedDaemon(t, nil)
	parked := NewId()
	daemon.presents(parked)
	died := &atomic.Bool{}
	daemon.refuses(func(node *HarnessJournalNode) error {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
			died.Store(true)
		}
		if died.Load() {
			return errors.New("the daemon died")
		}
		return nil
	})
	daemon.world.router.script(harnessToolsCall([3]string{"parked", daemon.view.ToolName, "{}"}, [3]string{"cut", "no_such_tool", "{}"}))
	harnessPromptIdle(t, daemon.agent, "send two more")
	if err := daemon.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !died.Load() {
		t.Fatal("the batch had no result to lose")
	}
	daemon.harness.Close()
	daemon.refuses(nil)
	daemon.start(t)
	daemon.restart(t)
	if waiting := daemon.harness.ParkedCalls(daemon.agent.run.Id()); len(waiting) != 2 {
		t.Fatalf("%d calls wait after the restart", len(waiting))
	}
	daemon.world.router.script(harnessTextCall("Yes."))
	harnessPromptIdle(t, daemon.agent, "are you still there?")
	if err := daemon.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := daemon.world.router.made()
	messages := calls[len(calls)-1].Messages
	asked := slices.IndexFunc(messages, func(message *InferMessage) bool { return len(message.ToolCalls) == 2 })
	results := 0
	for _, message := range messages {
		if message.ToolCallId == "parked" || message.ToolCallId == "cut" {
			results += 1
		}
	}
	if asked < 0 || results != 2 || len(messages) < asked+3 {
		t.Fatalf("the two calls are message %d of %d and have %d results", asked, len(messages), results)
	}
	first, second := messages[asked+1], messages[asked+2]
	if first.ToolCallId != "parked" || !strings.Contains(first.Text(), parked.String()) {
		t.Fatalf("the parked call's result is %s: %q", first.ToolCallId, first.Text())
	}
	if second.ToolCallId != "cut" || !strings.Contains(second.Text(), "the daemon restarted before its result came") {
		t.Fatalf("the lost call's result is %s: %q", second.ToolCallId, second.Text())
	}
}
