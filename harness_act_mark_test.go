//go:build !ios_extension && !sidecar_http && !js

// An outward act that may already have been done, on one device (DESIGN-COMPUTE §7.10, §24.7): the process ends between the act and its
// record, or the act ends without an answer. The app starts again and the same session goes on, over the real gate and its ledger.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	testActResult = "the mail is sent"
	testActTo     = "ada@example.test"
)

var errTestActGone = errors.New("the process is gone")

// An outward tool that sends one mail, its effect the approval world's.
type testActTool struct {
	approval *testApprovalWorld

	// how it runs beside other calls, sequential where empty
	mode string

	stateLock sync.Mutex
	// called in the moment after the effect, before anything hears of it
	after func()
	// called when the act's outcome is known, before the call has its result
	answered func()
	// what the call answers in place of its result, nil for the result
	fails error
}

func (self *testActTool) Name() string        { return "send_mail" }
func (self *testActTool) Description() string { return "Sends a mail." }
func (self *testActTool) Schema() []byte {
	return []byte(`{"type":"object","properties":{"to":{"type":"string"}}}`)
}
func (self *testActTool) Mode() string { return cmp.Or(self.mode, HarnessToolSequential) }
func (self *testActTool) Tier() string { return HarnessToolTierOutward }

func (self *testActTool) Outward(ctx context.Context, call *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) {
	in := struct {
		To string `json:"to"`
	}{}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, err
	}
	return &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: self.approval.mailAction(in.To), PolicyRisk: SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal, Summary: "send the mail", Effect: self}, nil
}

func (self *testActTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	self.stateLock.Lock()
	answered, fails := self.answered, self.fails
	self.stateLock.Unlock()
	if answered != nil {
		answered()
	}
	if fails != nil {
		return nil, fails
	}
	return &HarnessToolResult{Text: testActResult, Trust: HarnessToolTrusted}, nil
}

func (self *testActTool) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	effectRef, err := self.approval.effect.Run(ctx, effectKey)
	self.stateLock.Lock()
	after := self.after
	self.stateLock.Unlock()
	if after != nil {
		after()
	}
	return effectRef, err
}

func (self *testActTool) setAfter(after func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.after = after
}

func (self *testActTool) setFails(fails error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fails = fails
}

// The ledger's store, which takes no more from a process that is gone.
type testActStore struct {
	SidecarStore
	isGone atomic.Bool
}

func (self *testActStore) Log(name string) (SidecarStoreLog, error) {
	log, err := OpenSidecarStoreLog(self.SidecarStore, name)
	if err != nil {
		return nil, err
	}
	return &testActLog{SidecarStoreLog: log, store: self}, nil
}

type testActLog struct {
	SidecarStoreLog
	store *testActStore
}

func (self *testActLog) Append(record []byte) error {
	if self.store.isGone.Load() {
		return errTestActGone
	}
	return self.SidecarStoreLog.Append(record)
}

// A device with one agent whose tool sends mail, under a standing grant that covers all of it.
type testActWorld struct {
	*harnessTestWorld
	t        *testing.T
	approval *testApprovalWorld
	tool     *testActTool
	store    *testActStore
	registry HarnessOpenRuns
	tools    map[string]*HarnessToolSpec
	keeper   HarnessAgent
	// the runs of the agents that the keeper launched
	childRunIds []Id
	calls       int
}

func newTestActWorld(t *testing.T, changes ...func(world *testActWorld, args *HarnessArgs)) *testActWorld {
	t.Helper()
	approval := newTestApprovalWorld(t)
	approval.grants.covers = true
	tool := &testActTool{approval: approval}
	store := &testActStore{SidecarStore: approval.ledger.store}
	approval.ledger.store = store
	self := &testActWorld{t: t, approval: approval, tool: tool, store: store, registry: newHarnessTestOpenRuns(),
		tools: map[string]*HarnessToolSpec{tool.Name(): harnessTestSpec(tool, false, HarnessProfileLocal)}}
	args := &HarnessArgs{OpenRuns: self.registry, Gate: approval.gate, Approvals: &harnessGateApprovals{gate: approval.gate}}
	for _, change := range changes {
		change(self, args)
	}
	self.harnessTestWorld = newHarnessTestWorld(t, nil, self.tools, args)
	self.journal.isStrict = true
	self.harness.runReader = &harnessTestRunReader{journal: self.journal}
	// the approvals and the run read one clock
	self.clock.stateLock.Lock()
	self.clock.now = approval.clock.Now()
	self.clock.stateLock.Unlock()
	self.keeper = self.agent(t, &HarnessAgentSpec{Name: "keeper"})
	if err := approval.runs.Create(t.Context(), &RunFile{RunId: self.runId(), Harness: HarnessRunHarnessName}); err != nil {
		t.Fatal(err)
	}
	return self
}

func (self *testActWorld) runId() Id {
	return self.keeper.Run().Id()
}

func (self *testActWorld) idle() {
	self.t.Helper()
	self.idleOf(self.keeper)
}

func (self *testActWorld) idleOf(agent HarnessAgent) {
	self.t.Helper()
	harnessAwaitIdle(self.t, agent)
}

// The model's next answers to the keeper. What a turn that ended early left of the last ones is gone.
func (self *testActWorld) script(calls ...*harnessScriptedCall) {
	self.scriptOf(self.keeper, calls...)
}

// The model's next answers to agent. Any other, as the keeper that is told how its child's turn ended, has nothing to add.
func (self *testActWorld) scriptOf(agent HarnessAgent, calls ...*harnessScriptedCall) {
	self.router.stateLock.Lock()
	defer self.router.stateLock.Unlock()
	self.router.scriptedId, self.router.calls = agent.Id(), slices.Clone(calls)
}

// The person lets the mail of request go, and agent has heard that it went out.
func (self *testActWorld) letGo(request *StoredApprovalRequest, agent HarnessAgent) {
	self.t.Helper()
	sent, asked := self.sent(), len(self.router.made())
	self.scriptOf(agent, harnessTextCall("It went out."))
	self.approve(request)
	self.awaitSent(agent, sent+1, asked)
	self.idleAfter(agent)
}

// Waits until want mails are sent and agent's model has been told so, in a call after the first asked ones, and agent rests. Until it is
// told, the act of the mail is one without a result.
func (self *testActWorld) awaitSent(agent HarnessAgent, want int, asked int) {
	self.t.Helper()
	evsTestAwait(self.t, fmt.Sprintf("%d mails are sent", want), func() bool { return self.sent() == want })
	evsTestAwait(self.t, "the agent hears that the mail is sent", func() bool {
		return slices.ContainsFunc(self.router.made()[asked:], func(request *InferRequest) bool {
			return request.AgentId != nil && *request.AgentId == agent.Id() && strings.Contains(harnessRequestText(request), testActResult)
		})
	})
	self.idleOf(agent)
}

// Waits until nothing of agent's waits beside its turns.
func testAwaitParkedWorkers(t *testing.T, agent HarnessAgent) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		agent.(*harnessAgent).parkedWorkers.Wait()
	}()
	harnessAwait(t, "the end of the agent's parked calls", done)
}

// Waits until agent has heard of each act that the person decided on, and rests.
func (self *testActWorld) idleAfter(agent HarnessAgent) {
	self.t.Helper()
	testAwaitParkedWorkers(self.t, agent)
	self.idleOf(agent)
	self.idle()
}

// Waits until none of agent's calls waits and each act has its result in the record, and agent rests. idleAfter would wait for the clock too,
// where the agent still follows a device that was away.
func (self *testActWorld) awaitResults(agent HarnessAgent) {
	self.t.Helper()
	held := agent.(*harnessAgent)
	evsTestAwait(self.t, "each act has its result in the record", func() bool {
		return len(held.harness.ParkedCalls(held.run.Id())) == 0 && len(held.run.openActs.atClose()) == 0
	})
	self.idleOf(agent)
	self.idle()
}

// The person asks for the mail to recipient, and the agent's model calls the tool once. A later answer of the model is only text.
func (self *testActWorld) ask(recipient string) {
	self.t.Helper()
	self.askOf(self.keeper, recipient)
}

func (self *testActWorld) askOf(agent HarnessAgent, recipient string) {
	self.t.Helper()
	self.calls += 1
	self.scriptOf(agent, harnessToolsCall([3]string{fmt.Sprintf("call-%d", self.calls), self.tool.Name(), fmt.Sprintf(`{"to":%q}`, recipient)}),
		harnessTextCall("Here."))
	harnessPromptIdle(self.t, agent, "Send it to "+recipient)
	self.idleOf(agent)
	// a child's turn that ended has woken it
	self.idle()
}

// The keeper launches an agent, which nobody has asked for anything yet.
func (self *testActWorld) launch(name string) HarnessAgent {
	self.t.Helper()
	child, err := self.keeper.(*harnessAgent).harness.Launch(self.t.Context(), self.keeper.Id(), &HarnessLaunchSpec{Name: name, Model: harnessTestModel})
	if err != nil {
		self.t.Fatal(err)
	}
	if err := self.approval.runs.Create(self.t.Context(), &RunFile{RunId: child.Run().Id(), Harness: HarnessRunHarnessName}); err != nil {
		self.t.Fatal(err)
	}
	self.childRunIds = append(self.childRunIds, child.Run().Id())
	return child
}

// The agent as it is after a restart.
func (self *testActWorld) again(agent HarnessAgent) HarnessAgent {
	self.t.Helper()
	found, ok := self.keeper.(*harnessAgent).harness.agentOf(agent.Id())
	if !ok {
		self.t.Fatal("the agent is not open")
	}
	return found
}

// The process ends in the moment after its next act: from then on it writes nothing.
func (self *testActWorld) dieAfterAct() {
	self.tool.setAfter(func() {
		self.journal.stateLock.Lock()
		defer self.journal.stateLock.Unlock()
		self.journal.gate = func(node *HarnessJournalNode) error { return errTestActGone }
	})
}

// The process ends a moment earlier than in dieAfterAct: the ledger doesn't have the act's outcome either.
func (self *testActWorld) dieBeforeOutcome() {
	self.dieAfterAct()
	dieAfterAct := self.tool.after
	self.tool.setAfter(func() {
		self.store.isGone.Store(true)
		dieAfterAct()
	})
}

// What the record tells the agent of how its calls that waited ended.
func (self *testActWorld) endings() []string {
	self.t.Helper()
	nodes, err := (&harnessTestRunReader{journal: self.journal}).Nodes(self.t.Context(), self.runId())
	if err != nil {
		self.t.Fatal(err)
	}
	endings := []string{}
	for _, node := range nodes {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleUser && strings.Contains(message.Text(), "[sidecar] Your call ") {
			endings = append(endings, message.Text())
		}
	}
	return endings
}

// The app starts again over the same record and ledger: what the first process held in memory is gone.
func (self *testActWorld) restart() {
	self.t.Helper()
	self.tool.setAfter(nil)
	self.store.isGone.Store(false)
	func() {
		self.journal.stateLock.Lock()
		defer self.journal.stateLock.Unlock()
		self.journal.gate = nil
	}()
	self.approval.open()
	runId := self.runId()
	restart, err := NewHarness(&HarnessArgs{
		Router: self.router, Journal: self.journal, Skill: self.skill, Runs: self.runs, Clock: self.clock, Tools: self.tools,
		TurnHooks: map[string]HarnessTurnHook{}, Gate: self.approval.gate, Approvals: &harnessGateApprovals{gate: self.approval.gate},
		RunBudgets: self.runBudgets, WorkspaceParent: self.t.TempDir(), OpenRuns: self.registry, RunReader: &harnessTestRunReader{journal: self.journal},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(restart.Close)
	restart.reviewSettings = harnessTestSingleWorkerSettings
	registered, _ := self.registry.List()
	opened, err := restart.Reopen(self.t.Context())
	at := slices.IndexFunc(opened, func(agent HarnessAgent) bool { return agent.Run().Id() == runId })
	if err != nil || len(opened) != len(registered) || at < 0 {
		self.t.Fatalf("the session did not go on: %d agents of %d, %v", len(opened), len(registered), err)
	}
	self.keeper = opened[at]
}

func (self *testActWorld) sent() int {
	_, count := self.approval.effect.counts()
	return count
}

func (self *testActWorld) wantSent(want int, when string) {
	self.t.Helper()
	if sent := self.sent(); sent != want {
		self.t.Fatalf("%s: %d mails sent, want %d; %d requests; the model was told last: %s", when, sent, want, len(self.requests()), self.told())
	}
}

// The end of what a model was told last.
func (self *testActWorld) told() string {
	requests := self.router.made()
	if len(requests) == 0 {
		return "nothing"
	}
	text := harnessRequestText(requests[len(requests)-1])
	return text[max(0, len(text)-400):]
}

// Every request in the ledger, the oldest first.
func (self *testActWorld) requests() []*StoredApprovalRequest {
	self.t.Helper()
	ids, err := self.approval.ledger.approvalIds()
	if err != nil {
		self.t.Fatal(err)
	}
	slices.SortFunc(ids, func(a Id, b Id) int { return a.Cmp(b) })
	requests := []*StoredApprovalRequest{}
	for _, id := range ids {
		state := self.approval.state(id)
		if state.Request == nil {
			// its file is made before the request is written in it, and a wait looks in between
			continue
		}
		request, err := ParseStoredApprovalRequest(state.Request)
		if err != nil {
			self.t.Fatal(err)
		}
		requests = append(requests, request)
	}
	return requests
}

// The one request that waits, which must name what may already have been done.
func (self *testActWorld) wantAsked(evidence protocol.ApprovalEarlierEvidence, isSame bool) *StoredApprovalRequest {
	self.t.Helper()
	waiting := slices.DeleteFunc(self.requests(), func(request *StoredApprovalRequest) bool {
		return self.approval.status(request.ApprovalId()) != ApprovalStatusPending
	})
	if len(waiting) != 1 {
		self.t.Fatalf("%d requests wait for the person, want 1", len(waiting))
	}
	request := waiting[0].Request
	if request.GetVersion() != approvalRequestVersion4 {
		self.t.Fatalf("the person is asked at version %d, without a word of what may have been done", request.GetVersion())
	}
	earlier := approvalEarlierActOf(request)
	began := append(self.marks(harnessActBegun), self.marks(harnessActChild)...)
	for _, runId := range self.childRunIds {
		began = append(began, self.marksOf(runId, harnessActBegun)...)
	}
	if earlier.Evidence != evidence || earlier.Same != isSame || earlier.SidecarId != self.approval.spend.laptop ||
		!slices.ContainsFunc(began, func(at int64) bool { return at == request.GetEarlier().GetBeganMillis() }) {
		self.t.Fatalf("the person is told %+v, want evidence %s, the same act %t; acts began at %v", earlier, evidence, isSame, began)
	}
	return waiting[0]
}

func (self *testActWorld) wantNobodyAsked(when string) {
	self.t.Helper()
	if requests := self.requests(); len(requests) != 0 {
		self.t.Fatalf("%s: %d requests filed, want none", when, len(requests))
	}
}

// The person decides on the phone.
func (self *testActWorld) approve(request *StoredApprovalRequest) {
	self.t.Helper()
	self.approval.log.putDecision(request.ApprovalId(), self.approval.approve(request))
	if err := self.approval.inbox.Poll(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// When each mark of state was written, in milliseconds.
func (self *testActWorld) marks(state harnessActState) []int64 {
	self.t.Helper()
	return self.marksOf(self.runId(), state)
}

func (self *testActWorld) marksOf(runId Id, state harnessActState) []int64 {
	self.t.Helper()
	nodes, _ := (&harnessTestRunReader{journal: self.journal}).Nodes(self.t.Context(), runId)
	at := []int64{}
	for _, node := range nodes {
		mark := &harnessActMark{}
		if harnessIsActEntry(node.Entry) && json.Unmarshal(node.Entry.Field("data"), mark) == nil && mark.State == state {
			at = append(at, node.Entry.Timestamp().UnixMilli())
		}
	}
	return at
}

// The process ends between an act and its record. The same session goes on after the restart, and the agent asks for the mail again.
func TestHarnessRestartDoesNoActTwiceUnasked(t *testing.T) {
	for _, c := range []struct {
		name string
		// the process ends in the moment of the act; false: after the turn, so the act's result is in the record
		dies bool
		// who gets the mail asked for after the restart
		again  string
		isSame bool
	}{
		{name: "the act's result is not in the record", dies: true, again: testActTo, isSame: true},
		{name: "the same kind of act, to somebody else", dies: true, again: "bob@example.test"},
		// what the agent asks for then is a second act of its own
		{name: "the act's result is in the record", again: testActTo},
	} {
		func() {
			t.Log(c.name)
			world := newTestActWorld(t)
			if c.dies {
				world.dieAfterAct()
			}
			world.ask(testActTo)
			world.wantSent(1, "before the restart")
			if began := world.marks(harnessActBegun); len(began) != 1 {
				t.Fatalf("%d marks before the restart, want 1", len(began))
			}
			world.clock.Advance(1)
			world.restart()
			world.ask(c.again)
			if !c.dies {
				world.wantSent(2, "the result was in the record")
				world.wantNobodyAsked("the result was in the record")
				return
			}
			world.wantSent(1, "nobody has decided")
			request := world.wantAsked(protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT, c.isSame)

			world.letGo(request, world.keeper)

			// the open act is settled: the standing grant counts again
			world.ask("carol@example.test")
			world.wantSent(3, "after the person decided")
			if count := len(world.requests()); count != 1 {
				t.Fatalf("%d requests in all, want 1", count)
			}
		}()
	}
}

// An act that ends in a broken connection may have been done. One that was refused was not.
func TestHarnessActOfUncertainOutcomeAsksThePerson(t *testing.T) {
	for _, c := range []struct {
		name      string
		answer    error
		isAsked   bool
		isRestart bool
	}{
		{name: "a broken connection", answer: errors.New("connection reset by peer"), isAsked: true},
		{name: "a broken connection, then a restart", answer: errors.New("connection reset by peer"), isAsked: true, isRestart: true},
		{name: "a refusal", answer: fmt.Errorf("%w: no such address", ErrSidecarEffectNotDone)},
		{name: "a refusal, then a restart", answer: fmt.Errorf("%w: no such address", ErrSidecarEffectNotDone), isRestart: true},
	} {
		func() {
			t.Log(c.name)
			world := newTestActWorld(t)
			world.approval.effect.setAnswer(c.answer)
			world.ask(testActTo)
			world.approval.effect.setAnswer(nil)
			world.wantSent(0, "the first try")
			if c.isRestart {
				world.restart()
			}
			world.ask(testActTo)
			if !c.isAsked {
				world.wantSent(1, "after a refusal")
				world.wantNobodyAsked("after a refusal")
				return
			}
			world.wantSent(0, "nobody has decided")
			world.wantAsked(protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN, true)
		}()
	}
}

// Without its mark an act isn't done, and the agent hears so.
func TestHarnessActWithoutItsMarkIsNotDone(t *testing.T) {
	world := newTestActWorld(t)
	func() {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		world.journal.gate = func(node *HarnessJournalNode) error {
			if harnessIsActEntry(node.Entry) {
				return errors.New("the disk is full")
			}
			return nil
		}
	}()
	world.ask(testActTo)
	world.wantSent(0, "no mark")
	made := world.router.made()
	if last := made[len(made)-1].Messages; !strings.Contains(last[len(last)-1].Text(), ErrApprovalRefused.Error()) {
		t.Fatalf("the agent reads %q", last[len(last)-1].Text())
	}
}

// A mark says that an act of a kind began, and nothing of what it was.
func TestHarnessActMarkHoldsNoText(t *testing.T) {
	world := newTestActWorld(t)
	world.dieAfterAct()
	world.ask(testActTo)
	nodes, _ := (&harnessTestRunReader{journal: world.journal}).Nodes(t.Context(), world.runId())
	count := 0
	for _, node := range nodes {
		if !harnessIsActEntry(node.Entry) {
			continue
		}
		count += 1
		text := string(node.Entry.Field("data"))
		if strings.Contains(text, "ada") || strings.Contains(text, "PREVIEW") || strings.Contains(text, "send the mail") {
			t.Fatalf("the mark holds the act's text: %s", text)
		}
	}
	if count != 1 {
		t.Fatalf("%d marks, want 1", count)
	}
}

// A call that waits for the person answers at once, and its result comes later in a message of its own. The act is open until that message
// is in the record, and its own approval answers a retry of the same act with how it ended. Where the process ends before that, the call goes
// on after the restart (DESIGN-COMPUTE §34.6), and the act is open until its message all the same.
func TestHarnessParkedActEndsWithItsLaterMessage(t *testing.T) {
	for _, c := range []struct {
		name string
		// the process ends before the message
		dies bool
		// the agent asks for the same act once the call that went on has ended, and before the message is in the record
		isAskedBefore bool
	}{
		{name: "the process lives"},
		{name: "the process ends", dies: true},
		{name: "the process ends, and the act is asked for before the agent hears", dies: true, isAskedBefore: true},
	} {
		func() {
			t.Log(c.name)
			world := newTestActWorld(t)
			world.approval.grants.covers = false
			world.ask(testActTo)
			world.wantSent(0, "the call waits")
			requests := world.requests()
			if len(requests) != 1 || requests[0].Request.GetVersion() != approvalRequestVersion2 {
				t.Fatalf("%d requests for the first act, want 1 at version 2", len(requests))
			}
			if c.dies {
				world.dieAfterAct()
			} else {
				world.script(harnessTextCall("It went out."))
			}
			world.approve(requests[0])
			evsTestAwait(t, "the approved mail goes out", func() bool { return world.sent() == 1 })
			testAwaitParkedWorkers(t, world.keeper)
			world.idle()
			if c.isAskedBefore {
				answered, told := make(chan struct{}), make(chan struct{})
				tell, isFirst := sync.OnceFunc(func() { close(told) }), &atomic.Bool{}
				defer tell()
				world.setAnswered(func() {
					if isFirst.CompareAndSwap(false, true) {
						close(answered)
						<-told
					}
				})
				world.restart()
				world.approval.grants.covers = true
				harnessAwait(t, "the approval's word to the call that goes on", answered)
				// the call that went on ends while the model answers, so its message waits for the end of that answer
				again := harnessToolsCall([3]string{"again", world.tool.Name(), fmt.Sprintf(`{"to":%q}`, testActTo)})
				again.release = make(chan struct{})
				world.script(again, harnessTextCall("Here."))
				asked := len(world.router.made())
				if err := world.keeper.Prompt(t.Context(), "Send it again", nil); err != nil {
					t.Fatal(err)
				}
				evsTestAwait(t, "the model is asked", func() bool { return asked < len(world.router.made()) })
				tell()
				testAwaitParkedWorkers(t, world.keeper)
				close(again.release)
				world.idle()
				world.wantSent(1, "a second call for the act before the agent heard of it")
			} else {
				world.restart()
			}
			// a call that was still waiting tries again under its own approval, which says how the act ended, and the agent hears that
			testAwaitParkedWorkers(t, world.keeper)
			world.idle()
			world.wantSent(1, "a retry under the act's own approval")
			if told := world.told(); !strings.Contains(told, testActResult) {
				t.Fatalf("the agent does not hear how the act ended: %s", told)
			}
			world.approval.grants.covers = true

			// known to be done, the same act is a second one of its own
			world.ask(testActTo)
			world.wantSent(2, "the result was in the record")
			world.ask("bob@example.test")
			world.wantSent(3, "another act")
			if count := len(world.requests()); count != 1 {
				t.Fatalf("%d requests in all, want 1", count)
			}
		}()
	}
}

// The process ends after an approved mail, and the next one can't take its call up, since the tool is gone there. The agent hears that
// nothing is known of it, which is no result: once the tool is back the mail doesn't go out a second time under a standing grant.
func TestHarnessLostParkedCallLeavesItsActOpen(t *testing.T) {
	world := newTestActWorld(t)
	world.approval.grants.covers = false
	world.ask(testActTo)
	requests := world.requests()
	if len(requests) != 1 {
		t.Fatalf("%d requests for the first act, want 1", len(requests))
	}
	world.dieBeforeOutcome()
	world.approve(requests[0])
	evsTestAwait(t, "the approved mail goes out", func() bool { return world.sent() == 1 })
	testAwaitParkedWorkers(t, world.keeper)
	world.idle()

	tools := world.tools
	world.tools = map[string]*HarnessToolSpec{}
	world.restart()
	testAwaitParkedWorkers(t, world.keeper)
	world.idle()
	if told := world.told(); !strings.Contains(told, harnessParkedLostText(true)) {
		t.Fatalf("the agent does not hear that nothing is known of its call: %s", told)
	}

	world.tools = tools
	world.approval.grants.covers = true
	world.clock.Advance(1)
	world.restart()
	world.ask(testActTo)
	world.wantSent(1, "nobody has decided about a second one")
}

// The process ends after an approved mail, and the next one can't get the call's result either. The agent never hears that the call
// didn't run: it hears how the mail ended where the ledger has that, and else that nothing is known, and no second mail goes out under a
// standing grant.
func TestHarnessParkedActIsNotSaidToBeUndone(t *testing.T) {
	later := func(world *testActWorld) {
		world.clock.Advance(25 * time.Hour)
		world.approval.clock.advance(25 * time.Hour)
	}
	// the mail server is away: it neither takes the mail again nor says that it has it
	var had map[string][]byte
	away := func(world *testActWorld) {
		effect := world.approval.effect
		effect.setAnswer(errors.New("connection reset by peer"))
		effect.stateLock.Lock()
		defer effect.stateLock.Unlock()
		had, effect.keyRefs = effect.keyRefs, map[string][]byte{}
	}
	for _, c := range []struct {
		name string
		// the ledger has the mail's outcome
		isKnown bool
		// the tool is gone in the next process
		isLost bool
		// between the two processes
		next func(world *testActWorld)
		// what the call answers of an uncertain mail, nil for a tool that says nothing of it
		fails error
		told  string
	}{
		{name: "the call's day is over", next: later, told: harnessParkedMayBeDoneText},
		{name: "the retry doesn't know either", next: away, fails: errors.New("nobody knows whether the mail went out"),
			told: harnessParkedMayBeDoneText + harnessParkedCauseWords},
		{name: "the retry doesn't know either, and its tool doesn't say so", next: away, told: testActResult},
		{name: "the ledger has the outcome, and the call's day is over", isKnown: true, next: later, told: harnessParkedDoneText},
		{name: "the ledger has the outcome, and the tool is gone", isKnown: true, isLost: true, told: harnessParkedDoneText},
	} {
		func() {
			t.Log(c.name)
			world := newTestActWorld(t)
			world.approval.grants.covers = false
			world.ask(testActTo)
			requests := world.requests()
			if len(requests) != 1 {
				t.Fatalf("%d requests for the first act, want 1", len(requests))
			}
			if c.isKnown {
				world.dieAfterAct()
			} else {
				world.dieBeforeOutcome()
			}
			world.approve(requests[0])
			evsTestAwait(t, "the approved mail goes out", func() bool { return world.sent() == 1 })
			testAwaitParkedWorkers(t, world.keeper)
			world.idle()
			if endings := world.endings(); len(endings) != 0 {
				t.Fatalf("a process that is gone told the agent %q", endings)
			}

			if c.next != nil {
				c.next(world)
			}
			tools := world.tools
			if c.isLost {
				world.tools = map[string]*HarnessToolSpec{}
			}
			world.tool.setFails(c.fails)
			world.restart()
			testAwaitParkedWorkers(t, world.keeper)
			world.idle()
			endings := world.endings()
			if len(endings) != 1 || !strings.Contains(endings[0], c.told) || c.fails != nil && !strings.Contains(endings[0], c.fails.Error()) {
				t.Fatalf("the agent hears %q, want one that says %q", endings, c.told)
			}
			for _, words := range []string{"did not run", "refused", "expired"} {
				if strings.Contains(endings[0], words) {
					t.Fatalf("the agent hears that its call %s: %s", words, endings[0])
				}
			}
			world.wantSent(1, "after the restart")
			wantClosed := func(when string) {
				t.Helper()
				if open := world.keeper.(*harnessAgent).run.openActs.atClose(); len(open) != 0 {
					t.Fatalf("%s: %d acts are open, though the agent heard how the mail ended", when, len(open))
				}
			}
			if c.isKnown {
				wantClosed("after the restart")
			}

			world.tools = tools
			world.tool.setFails(nil)
			if had != nil {
				func() {
					effect := world.approval.effect
					effect.stateLock.Lock()
					defer effect.stateLock.Unlock()
					had, effect.keyRefs, effect.answer = nil, had, nil
				}()
			}
			world.approval.grants.covers = true
			world.clock.Advance(1)
			world.restart()
			testAwaitParkedWorkers(t, world.keeper)
			world.idle()
			if count := len(world.endings()); count != 1 {
				t.Fatalf("the agent hears %d times how its call ended, want once", count)
			}
			if c.isKnown {
				wantClosed("after another restart")
			} else {
				world.ask(testActTo)
			}
			world.wantSent(1, "nobody has decided about a second one")
		}()
	}
}

// What is known of a call that waits, by the act that it began.
func TestHarnessParkedEffect(t *testing.T) {
	world := newTestActWorld(t)
	world.approval.grants.covers = false
	world.ask(testActTo)
	requests := world.requests()
	if len(requests) != 1 {
		t.Fatalf("%d requests for the first act, want 1", len(requests))
	}
	waitingId := requests[0].ApprovalId()
	openActs := &world.keeper.(*harnessAgent).run.openActs
	for _, c := range []struct {
		name string
		// the request that the call waits on
		approvalId Id
		act        *harnessOpenAct
		// the act began in this process, and its effect has answered
		isHere, isAnswered bool
		want               harnessParkedEffect
	}{
		{name: "nothing began", approvalId: waitingId, want: harnessParkedNotDone},
		{name: "a standing grant's act of the last process", approvalId: waitingId, act: &harnessOpenAct{}, want: harnessParkedMayBeDone},
		{name: "a standing grant's act that runs", act: &harnessOpenAct{}, isHere: true, want: harnessParkedMayBeDone},
		{name: "a standing grant's act that was done", act: &harnessOpenAct{}, isHere: true, isAnswered: true, want: harnessParkedDone},
		{name: "a standing grant's act that was done, and another request", approvalId: waitingId, act: &harnessOpenAct{}, isHere: true, isAnswered: true,
			want: harnessParkedPartDone},
		{name: "an act whose use was never reserved", approvalId: waitingId, act: &harnessOpenAct{approvalId: waitingId}, want: harnessParkedNotDone},
		{name: "an act whose approval doesn't read", approvalId: waitingId, act: &harnessOpenAct{approvalId: NewId()}, want: harnessParkedMayBeDone},
	} {
		if c.act != nil {
			c.act.id, c.act.call, c.act.evidence = NewId(), "call-9", testActNoResult
			if c.isHere {
				openActs.begin(c.act)
			} else {
				openActs.stateLock.Lock()
				openActs.acts = append(openActs.acts, c.act)
				openActs.stateLock.Unlock()
			}
			if c.isAnswered {
				openActs.ended(c.act, true)
			}
		}
		entry := &harnessParkedCall{agent: world.keeper.(*harnessAgent), view: HarnessParkedCall{ApprovalId: c.approvalId},
			toolCall: &HarnessPiToolCall{Id: "call-9"}}
		if effect := world.harness.parked.effectOf(entry); effect != c.want {
			t.Errorf("%s: %d, want %d", c.name, effect, c.want)
		}
		if c.act != nil {
			openActs.stateLock.Lock()
			openActs.settleWithLock(c.act.id)
			openActs.stateLock.Unlock()
		}
	}
}

// Two calls that waited are made again at once. The mail of the first is out and its result is on its way to the agent, which rests: the
// second call goes on, and the person isn't asked whether the first mail went out.
func TestHarnessCallsMadeAgainAtOnceAskNothingOfEachOther(t *testing.T) {
	world := newTestActWorld(t)
	away := &harnessOpenAct{id: NewId(), deviceId: world.approval.spend.phone,
		evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY}
	if err := world.keeper.(*harnessAgent).carryActs(t.Context(), []*harnessOpenAct{away}); err != nil {
		t.Fatal(err)
	}
	world.ask("ada@example.test")
	world.ask("bob@example.test")
	world.wantSent(0, "nobody has decided")
	if count := len(world.requests()); count != 2 {
		t.Fatalf("%d requests, want one for each mail", count)
	}

	// the agent is told of the first mail only after the second call has ended or asked again
	secondEnded := make(chan struct{})
	endSecond := sync.OnceFunc(func() { close(secondEnded) })
	told := atomic.Int64{}
	func() {
		parked := world.harness.parked
		parked.stateLock.Lock()
		defer parked.stateLock.Unlock()
		parked.tellHook = func(callId string) {
			if told.Add(1) == 1 {
				<-secondEnded
			}
		}
	}()
	defer endSecond()
	asked := len(world.router.made())
	if err := world.keeper.(*harnessAgent).harness.StopAskingAwayActs(t.Context(), world.keeper.Id()); err != nil {
		t.Fatal(err)
	}
	evsTestAwait(t, "the second mail is sent, or the person is asked about it again", func() bool {
		return world.sent() == 2 || len(world.requests()) != 2
	})
	if count := len(world.requests()); count != 2 {
		t.Fatalf("the person is asked again, %d requests in all, though the agent is about to hear of the first mail", count)
	}
	endSecond()
	world.awaitSent(world.keeper, 2, asked)
	world.awaitResults(world.keeper)
}

// What a device did that was away may be any number of acts of any kind: one answer of the person settles none of it, and neither does a
// restart. It ends when that device is revoked, or when the person says so for this session. A call that waits for its answer goes on past a
// restart (DESIGN-COMPUTE §34.6).
func TestHarnessAwayDeviceIsAskedAboutUntilItEnds(t *testing.T) {
	const isAway = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
	for _, isRevoked := range []bool{true, false} {
		func() {
			t.Log(fmt.Sprintf("revoked %t", isRevoked))
			world := newTestActWorld(t)
			away := &harnessOpenAct{id: NewId(), deviceId: world.approval.spend.phone, evidence: isAway}
			if err := world.keeper.(*harnessAgent).carryActs(t.Context(), []*harnessOpenAct{away}); err != nil {
				t.Fatal(err)
			}
			waiting := func(want int) *StoredApprovalRequest {
				t.Helper()
				requests := world.requests()
				if len(requests) != want {
					t.Fatalf("%d requests, want %d", len(requests), want)
				}
				last := requests[len(requests)-1]
				if earlier := approvalEarlierActOf(last.Request); earlier == nil || earlier.Evidence != isAway || earlier.Same ||
					earlier.SidecarId != world.approval.spend.phone || !earlier.Began.IsZero() {
					t.Fatalf("the person is told %+v", earlier)
				}
				return last
			}
			world.ask("ada@example.test")
			world.wantSent(0, "nobody has decided")
			world.letGo(waiting(1), world.keeper)
			world.ask("bob@example.test")
			world.wantSent(1, "another act, and nobody has decided on it")
			waiting(2)
			world.clock.Advance(1)
			world.restart()
			world.ask("carol@example.test")
			world.wantSent(1, "after a restart")
			waiting(3)

			// with the question ends what waited because of it: Bob's and Carol's mails go out under the standing grant
			asked := len(world.router.made())
			if isRevoked {
				world.keeper.Run().lease = &harnessSessionLease{claims: &harnessSessionClaims{isRevoked: func(deviceId Id) bool {
					return deviceId == world.approval.spend.phone
				}}}
			} else {
				if err := world.keeper.(*harnessAgent).harness.StopAskingAwayActs(t.Context(), world.keeper.Id()); err != nil {
					t.Fatal(err)
				}
				world.awaitSent(world.keeper, 3, asked)
			}
			// the first act after a device was revoked is what finds that out
			world.ask("dan@example.test")
			world.awaitSent(world.keeper, 4, asked)
			// Dan's mail has its result by now, and the other two may still be on the way into the record
			world.awaitResults(world.keeper)
			world.clock.Advance(1)
			world.restart()
			world.ask("eve@example.test")
			world.wantSent(5, "after another restart")
			if count := len(world.requests()); count != 3 {
				t.Fatalf("%d requests in all, want 3", count)
			}
		}()
	}
}

// "Stop asking in this session" is a person's word alone, over ur's connection too.
func TestHarnessStopAskingAwayIsThePersons(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	openActs := &agent.(*harnessAgent).run.openActs
	openActs.add(&harnessOpenAct{id: NewId(), deviceId: NewId(), evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY})
	method := newTestHarnessDaemonMethods(world, map[int64]bool{200: true})[HarnessDaemonMethodStopAskingAway]
	params := &HarnessStopAskingAwayParams{Agent: agent.Id().String()}
	for _, caller := range []*testHarnessCaller{{pid: 100}, {pid: 200, confirmed: true}} {
		if err := caller.call(method, params, nil); !errors.Is(err, ErrHarnessPersonOnly) || len(openActs.awayActs()) != 1 {
			t.Fatalf("somebody other than the person stopped the question: %v", err)
		}
	}
	if err := (&testHarnessCaller{pid: 100, confirmed: true}).call(method, params, nil); err != nil || len(openActs.awayActs()) != 0 {
		t.Fatalf("the person's own word: %v, %d acts are still asked about", err, len(openActs.awayActs()))
	}
}

// Whoever asked for the open acts reads them beside the run, whose own then change: what was answered stays as it was.
func TestHarnessOpenActsAreAnsweredAsTheyStood(t *testing.T) {
	uncertain := protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
	noResult := protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	for _, c := range []struct {
		name string
		look func(acts *harnessOpenActs) []*harnessOpenAct
	}{
		{name: "for a call", look: func(acts *harnessOpenActs) []*harnessOpenAct { return acts.now(true) }},
		{name: "at the close", look: (*harnessOpenActs).atClose},
		{name: "for a run that goes on", look: (*harnessOpenActs).all},
		{name: "of devices that were away", look: (*harnessOpenActs).awayActs},
		{name: "of children", look: (*harnessOpenActs).unreadChildren},
	} {
		func() {
			t.Log(c.name)
			act := &harnessOpenAct{id: NewId(), isChild: true, mayDoMore: true, evidence: noResult}
			acts := &harnessOpenActs{}
			acts.add(act)
			seen := c.look(acts)
			acts.addUncertain(act)
			if len(seen) != 1 || seen[0].id != act.id || seen[0].evidence != noResult {
				t.Fatalf("answered %+v", seen)
			}
			if again := c.look(acts); len(again) == 0 || again[0].evidence != uncertain {
				t.Fatalf("the next look: %+v", again)
			}
		}()
	}
}

// What a receipt, a later message, a second use of a call's id and a mark that doesn't read say of an act.
func TestHarnessOpenActsReadFromTheRecord(t *testing.T) {
	runId, agentId, clock := NewId(), NewId(), newHarnessTestClock()
	node := func(entry *HarnessPiEntry) *HarnessJournalNode {
		return &HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: entry}
	}
	mark := func(mark *harnessActMark) *HarnessJournalNode {
		mark.Run, mark.Agent = runId, agentId
		data, err := json.Marshal(mark)
		if err != nil {
			t.Fatal(err)
		}
		return node(NewHarnessPiCustomEntry(NewHarnessPiEntryId(), "leaf", clock.Now(), harnessActEntry, data))
	}
	result := func(callId string, isReceipt bool) *HarnessJournalNode {
		call := &harnessCallResult{toolCall: &HarnessPiToolCall{Id: callId, Name: "send_mail"}, text: "text", keep: true, isReceipt: isReceipt}
		return node(NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "leaf", clock.Now(), call.message(clock.Now().UnixMilli(), true)))
	}
	later := func(callIds ...string) *HarnessJournalNode {
		message := NewHarnessPiUserMessage("Job result", nil, clock.Now().UnixMilli())
		harnessStampResultOf(message, callIds)
		return node(NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "leaf", clock.Now(), message))
	}
	first, second, sha256 := NewId(), NewId(), []byte("hash")
	begun := func(act Id, callId string) *HarnessJournalNode {
		return mark(&harnessActMark{Act: act, State: harnessActBegun, Kind: uint32(SidecarActionMail), Sha256: sha256, Call: callId})
	}
	unread := node(NewHarnessPiCustomEntry(NewHarnessPiEntryId(), "leaf", clock.Now(), harnessActEntry, json.RawMessage(`{"run":7}`)))
	unknown := mark(&harnessActMark{Act: first, State: "a later version's"})
	device := NewId()
	uncertain := protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
	noResult := protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	for _, c := range []struct {
		name  string
		nodes []*HarnessJournalNode
		// 0 for no open act
		want protocol.ApprovalEarlierEvidence
		act  Id
	}{
		{name: "nothing"},
		{name: "no result", nodes: []*HarnessJournalNode{begun(first, "a")}, want: noResult, act: first},
		{name: "a result", nodes: []*HarnessJournalNode{begun(first, "a"), result("a", false)}},
		{name: "another call's result", nodes: []*HarnessJournalNode{begun(first, "a"), result("b", false)}, want: noResult, act: first},
		{name: "a receipt before it", nodes: []*HarnessJournalNode{result("a", true), begun(first, "a")}, want: noResult, act: first},
		{name: "a receipt after it", nodes: []*HarnessJournalNode{begun(first, "a"), result("a", true)}, want: noResult, act: first},
		{name: "a receipt, then the result", nodes: []*HarnessJournalNode{begun(first, "a"), result("a", true), later("b", "a")}},
		{name: "an id used again", nodes: []*HarnessJournalNode{begun(first, "a"), result("a", false), begun(second, "a")}, want: noResult, act: second},
		{name: "uncertain, with a result", nodes: []*HarnessJournalNode{begun(first, "a"),
			mark(&harnessActMark{Act: first, State: harnessActUncertain}), result("a", false)}, want: uncertain, act: first},
		{name: "uncertain, then the person decided", nodes: []*HarnessJournalNode{begun(first, "a"),
			mark(&harnessActMark{Act: first, State: harnessActUncertain}), result("a", false),
			mark(&harnessActMark{Act: second, State: harnessActBegun, Kind: uint32(SidecarActionMail), Sha256: sha256, Call: "b", Settles: &first}), result("b", false)}},
		{name: "found out later", nodes: []*HarnessJournalNode{begun(first, "a"), mark(&harnessActMark{Act: first, State: harnessActSettled})}},
		{name: "another device's, taken over", nodes: []*HarnessJournalNode{mark(&harnessActMark{Act: first, State: harnessActBegun,
			Kind: uint32(SidecarActionMail), Sha256: sha256, Device: &device, Millis: 1}), result("a", false)}, want: noResult, act: first},
		{name: "another device's of uncertain outcome", nodes: []*HarnessJournalNode{mark(&harnessActMark{Act: first, State: harnessActUncertain,
			Kind: uint32(SidecarActionMail), Sha256: sha256, Device: &device, Millis: 1})}, want: uncertain, act: first},
		{name: "a mark that doesn't read", nodes: []*HarnessJournalNode{unread, result("a", false)}, want: noResult},
		{name: "a state of a later version", nodes: []*HarnessJournalNode{unknown}, want: noResult},
	} {
		func() {
			t.Log(c.name)
			acts := &harnessOpenActs{}
			acts.restore(runId, c.nodes)
			open := harnessNearestAct(acts.all(), SidecarActionMail, sha256)
			if c.want == 0 {
				if open != nil {
					t.Fatalf("open: %+v", open)
				}
				return
			}
			if open == nil || open.evidence != c.want || open.id != c.act {
				t.Fatalf("open: %+v, want evidence %s of %s", open, c.want, c.act)
			}
			if other := harnessNearestAct(acts.all(), SidecarActionDnsSet, sha256); (other != nil) != (c.act == Id{}) {
				t.Fatalf("an act of another kind: %+v", other)
			}
		}()
	}
}
