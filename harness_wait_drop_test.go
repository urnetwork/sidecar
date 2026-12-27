//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// An action of the person's laptop waits for an approval, and they drop it on their phone (harness_wait_drop.go), over
// one vault and one log of approvals. A third device's approval comes before the Drop or after it, and the laptop hears
// of both when it is back: the action doesn't run, and its thread says that it was taken back. Where it had run before
// the Drop came, the thread says that instead, and never that it was dropped.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// A vault as another device sees and writes it. unread hides what hasn't reached the vault yet from that device.
type threadTestDevice struct {
	*threadTestLog
	id     Id
	unread func(version *ThreadVersion) bool
}

func (self *threadTestDevice) writerId() Id {
	return self.id
}

func (self *threadTestDevice) read(ctx context.Context, settings *ThreadSettings) (map[Id]*ThreadVersion, error, error) {
	versions, syncErr, err := self.threadTestLog.read(ctx, settings)
	for entryId, version := range versions {
		if self.unread != nil && self.unread(version) {
			delete(versions, entryId)
		}
	}
	return versions, syncErr, err
}

func (self *threadTestDevice) append(ctx context.Context, thread *Thread, replaces *Id, joins []Id, source RecordSource) (Id, Id, error) {
	entryId, _, err := self.threadTestLog.append(ctx, thread, replaces, joins, source)
	if err != nil {
		return Id{}, Id{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.versions[entryId].WriterSidecarId = self.id
	return entryId, self.id, nil
}

// The phone's approver: its cancels go into the log the laptop polls.
type harnessTestPhone struct {
	*harnessTestApprovals
	t        *testing.T
	approval *testApprovalWorld
	asked    []*ApprovalAsked
	// what it answers instead of signing, and instead of filing
	refuse, refuseFile error
}

func (self *harnessTestPhone) CancelAsked(ctx context.Context, asked *ApprovalAsked, origin SidecarActOrigin) (func(ctx context.Context) error, error) {
	if origin != SidecarActConfirmed || self.refuse != nil {
		return nil, errors.Join(self.refuse, ErrSidecarApprovalNotEligible)
	}
	self.asked = append(self.asked, asked)
	return func(ctx context.Context) error {
		if self.refuseFile != nil {
			return self.refuseFile
		}
		for _, approvalId := range asked.ApprovalIds {
			_, err := self.approval.log.Decision(ctx, approvalId)
			self.approval.log.putCancel(self.t, approvalId, self.approval.signedCancel(self.approval.spend.phone, approvalId), err != nil)
		}
		return nil
	}, nil
}

type harnessDropWorld struct {
	t        *testing.T
	clock    *harnessTestClock
	approval *testApprovalWorld
	tools    map[string]*HarnessToolSpec

	vault  *threadTestLog
	laptop *harnessTestWorld
	agent  *harnessAgent
	events *harnessEventLog
	// the laptop's open runs, which stay for its next start
	openRuns *harnessTestOpenRuns

	phone     *Harness
	phoneView *threadTestDevice
	approver  *harnessTestPhone

	approvalId, threadId Id
}

// The laptop's agent has asked and settled, and its action waits.
func newHarnessDropWorld(t *testing.T) *harnessDropWorld {
	t.Helper()
	self := &harnessDropWorld{t: t, clock: newHarnessTestClock(), approval: newTestApprovalWorld(t), openRuns: newHarnessTestOpenRuns()}
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
		name: "held", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) {
			return &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: self.approval.mailAction("someone@example.com"),
				PolicyRisk: SidecarRiskNormal, Effect: self.approval.effect}, nil
		},
	}}, false, HarnessProfileLocal)
	self.tools = map[string]*HarnessToolSpec{spec.Name: spec}
	_, self.vault = newThreadTestStore(self.clock)
	self.vault.writer = self.approval.spend.laptop
	self.start()

	self.phoneView = &threadTestDevice{threadTestLog: self.vault, id: self.approval.spend.phone}
	self.approver = &harnessTestPhone{harnessTestApprovals: newHarnessTestApprovals(), t: t, approval: self.approval}
	self.phone = newHarnessTestWorld(t, nil, nil, &HarnessArgs{Approvals: self.approver, Threads: newThreadStoreOn(self.phoneView, nil, self.clock)}).harness

	self.agent = self.laptop.agent(t, nil).(*harnessAgent)
	self.events = harnessCollect(t, self.agent)
	self.laptop.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("Waiting."))
	harnessPromptIdle(t, self.agent, "send a note")
	started := self.events.until(t, HarnessEventCallParked)
	self.approvalId = started[len(started)-1].ParkedCall().ApprovalId
	self.events.until(t, HarnessEventAgentSettled)
	if err := self.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !self.laptop.harness.threadLog().waits(self.agent.id) {
		t.Fatal("no approval stands in the thread of an action that waits")
	}
	versions, err := self.laptop.harness.threads.store.List(t.Context())
	if err != nil || len(versions) != 1 || versions[0].Thread.What != ThreadWhatParkedCall || !versions[0].Thread.State.Counted() {
		t.Fatalf("the waiting action's thread is %+v, %v", versions, err)
	}
	self.threadId = versions[0].Thread.Id
	self.clock.Advance(time.Minute)
	return self
}

// Starts the laptop's app over what it kept.
func (self *harnessDropWorld) start() {
	self.t.Helper()
	self.laptop = newHarnessTestWorld(self.t, nil, self.tools, &HarnessArgs{Gate: self.approval.gate,
		Approvals: &harnessGateApprovals{gate: self.approval.gate}, Threads: newThreadStoreOn(self.vault, nil, self.clock), OpenRuns: self.openRuns})
	// kept from its first use on
	self.laptop.harness.threadLog()
}

// The person drops the action on the phone.
func (self *harnessDropWorld) drop() error {
	self.t.Helper()
	choice := &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(self.threadId)}
	preview, err := self.phone.PreviewThread(self.t.Context(), choice)
	if err != nil || preview.Blocked != "" {
		self.t.Fatalf("the phone's review is %+v, %v", preview, err)
	}
	err = self.phone.ApplyThread(self.t.Context(), choice, preview.Digest, SidecarActConfirmed)
	self.clock.Advance(time.Minute)
	return err
}

// The laptop looks at the threads of its waiting actions, as it does when it hears of a Drop.
func (self *harnessDropWorld) settle() error {
	_, err := self.laptop.harness.parked.settleThreads(self.t.Context())
	return err
}

// A third device approves the action.
func (self *harnessDropWorld) approve() {
	self.t.Helper()
	request, err := ParseStoredApprovalRequest(self.approval.state(self.approvalId).Request)
	if err != nil {
		self.t.Fatal(err)
	}
	self.approval.log.putDecision(self.approvalId, self.approval.approve(request))
}

// The action's row in a device's review, and the state of its thread there.
func (self *harnessDropWorld) row(harness *Harness) *ThreadReviewRow {
	self.t.Helper()
	review, err := harness.ThreadReview(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	for _, group := range review.Groups {
		for _, row := range group.Rows {
			if row.Id == threadReviewId(self.threadId) {
				return row
			}
		}
	}
	self.t.Fatalf("no row in %+v", review)
	return nil
}

// Both devices show the action so.
func (self *harnessDropWorld) shown(state string, evidence string, unconfirmed bool) {
	self.t.Helper()
	for name, harness := range map[string]*Harness{"laptop": self.laptop.harness, "phone": self.phone} {
		row := self.row(harness)
		if row.State != state || row.Evidence != evidence || row.Unconfirmed != unconfirmed || row.RestoreUntilMillis != 0 {
			self.t.Fatalf("the %s shows %s by %q, unconfirmed %t, and not %s by %q, %t", name, row.State, row.Evidence, row.Unconfirmed, state, evidence, unconfirmed)
		}
	}
}

func (self *harnessDropWorld) effects(want int) {
	self.t.Helper()
	if _, effects := self.approval.effect.counts(); effects != want {
		self.t.Fatalf("%d effects and not %d", effects, want)
	}
}

func TestHarnessDropElsewhereOfAnActionThatStillWaits(t *testing.T) {
	for _, approved := range []string{"", "before the Drop", "after the Drop"} {
		for _, heard := range []string{"approvals", "threads"} {
			t.Log(approved + " " + heard)
			world := newHarnessDropWorld(t)
			if approved == "before the Drop" {
				world.approve()
			}
			if err := world.drop(); err != nil {
				t.Fatal(err)
			}
			if approved == "after the Drop" {
				world.approve()
			}
			if want := (ApprovalAsked{SidecarId: world.approval.spend.laptop, RunId: world.agent.run.Id(), AgentId: world.agent.id}); len(world.approver.asked) != 1 ||
				world.approver.asked[0].SidecarId != want.SidecarId || world.approver.asked[0].RunId != want.RunId || world.approver.asked[0].AgentId != want.AgentId ||
				!slices.Equal(world.approver.asked[0].ApprovalIds, []Id{world.approvalId}) {
				t.Fatalf("the phone took back %+v", world.approver.asked)
			}
			world.shown("dropped", "dropped", true)

			// the laptop is back, and either poll may be the first
			for _, first := range []bool{true, false} {
				var err error
				if first == (heard == "approvals") {
					err = world.approval.inbox.Poll(t.Context())
				} else {
					err = world.settle()
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			ended := world.events.until(t, HarnessEventCallResumed)
			if call := ended[len(ended)-1].ParkedCall(); call == nil || call.Outcome != HarnessParkedWithdrawn {
				t.Fatalf("the call ended as %+v", call)
			}
			world.agent.parkedWorkers.Wait()
			if err := world.settle(); err != nil {
				t.Fatal(err)
			}
			world.shown("dropped", "taken_back", false)
			world.effects(0)
			if got := world.approval.status(world.approvalId); got != ApprovalStatusCancelled {
				t.Fatalf("the request is %s", got)
			}
			if world.laptop.harness.threadLog().waits(world.agent.id) {
				t.Fatal("a thread opened after the Drop still shows an approval to answer")
			}
			// a Drop is no word to the agent: it doesn't go on, and asks no model
			if world.agent.Running() || len(world.laptop.router.made()) != 2 {
				t.Fatalf("the agent went on, with %d calls", len(world.laptop.router.made()))
			}
		}
	}
}

// The laptop's app ended while the action waited, and starts again after the Drop: until it takes the run up nothing waits
// there, but the request does, and is taken back all the same.
func TestHarnessDropElsewhereAcrossARestart(t *testing.T) {
	world := newHarnessDropWorld(t)
	world.laptop.harness.Close()
	if row := world.row(world.phone); row.State != "open" {
		t.Fatalf("the action's thread is %s once the app ended, and its request still waits", row.State)
	}
	if err := world.drop(); err != nil {
		t.Fatal(err)
	}
	world.approve()
	world.approval.open()
	world.start()
	if err := world.settle(); err != nil {
		t.Fatal(err)
	}
	if err := world.approval.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.shown("dropped", "taken_back", false)
	action := world.approval.action(world.approval.mailAction("someone@example.com"))
	runId, agentId := world.agent.run.Id(), world.agent.id
	action.RunId, action.AgentId = &runId, &agentId
	if again := world.approval.pendingRequest(world.approval.gate.Authorize(t.Context(), action, nil)); again.ApprovalId() == world.approvalId {
		t.Fatal("the same action waits on the request that was taken back")
	}
	world.effects(0)
}

// The action ran before the laptop heard of the Drop, whose device hadn't heard that it ran.
func TestHarnessDropElsewhereOfAnActionThatRan(t *testing.T) {
	for _, running := range []bool{false, true} {
		world := newHarnessDropWorld(t)
		if running {
			world.approval.effect.running, world.approval.effect.release = make(chan struct{}, 1), make(chan struct{})
		}
		world.laptop.router.script(harnessTextCall("Sent."))
		shownAt := world.clock.Now().UnixMilli()
		world.phoneView.unread = func(version *ThreadVersion) bool {
			return shownAt <= version.TimeMillis && version.WriterSidecarId == world.vault.writer
		}
		world.approve()
		if err := world.approval.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		ran := func() {
			t.Helper()
			ended := world.events.until(t, HarnessEventCallResumed)
			if call := ended[len(ended)-1].ParkedCall(); call == nil || call.Outcome != HarnessParkedRan {
				t.Fatalf("the call ended as %+v", call)
			}
			world.agent.parkedWorkers.Wait()
		}
		if running {
			<-world.approval.effect.running
		} else {
			ran()
		}
		world.clock.Advance(time.Minute)
		if err := world.drop(); err != nil {
			t.Fatal(err)
		}
		if row := world.row(world.phone); row.State != "dropped" || !row.Unconfirmed {
			t.Fatalf("before the laptop is back, the phone shows %+v", row)
		}
		// now the laptop's word reaches the vault, and it hears of the Drop
		world.phoneView.unread = nil
		if err := errors.Join(world.settle(), world.approval.inbox.Poll(t.Context())); err != nil {
			t.Fatal(err)
		}
		if running {
			world.shown("dropped", "dropped", true)
			close(world.approval.effect.release)
			ran()
		}
		world.shown("finished", "started", false)
		world.effects(1)
		if err := world.agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// The phone can't sign the cancel, so nothing is dropped; or it can't file it, so the action is open again and the
// person presses once more. Neither way does the review say that it is gone.
func TestHarnessDropElsewhereThatFails(t *testing.T) {
	world := newHarnessDropWorld(t)
	failed := errors.New("the vault took nothing")
	next := world.row(world.phone).Next
	for _, fail := range []struct{ refuse, refuseFile error }{{refuse: failed}, {refuseFile: failed}} {
		world.approver.refuse, world.approver.refuseFile = fail.refuse, fail.refuseFile
		if err := world.drop(); !errors.Is(err, failed) {
			t.Fatalf("the Drop answered %v", err)
		}
		world.shown("open", "", false)
		if row := world.row(world.phone); row.Next != next || next == "" {
			t.Fatalf("what comes next is %q and not %q", row.Next, next)
		}
	}
	world.approver.refuse, world.approver.refuseFile = nil, nil
	if err := world.drop(); err != nil {
		t.Fatal(err)
	}
	world.shown("dropped", "dropped", true)
	if err := world.settle(); err != nil {
		t.Fatal(err)
	}
	world.agent.parkedWorkers.Wait()
	world.shown("dropped", "taken_back", false)
}

// Two actions wait on one request, and the person drops one: the request stays for the other.
func TestHarnessDropElsewhereKeepsARequestThatAnotherActionShares(t *testing.T) {
	world := newHarnessDropWorld(t)
	store := world.laptop.harness.threads.store
	held, err := store.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	other := held[0].Thread.Clone()
	own := NewId()
	other.Id, other.Where.Message, other.Where.ApprovalIds = Id{}, NewId().String(), []Id{world.approvalId}
	if _, err := store.File(t.Context(), &ThreadFileArgs{Thread: other, Source: RecordSourceObserved}); err != nil {
		t.Fatal(err)
	}
	if err := world.drop(); err != nil {
		t.Fatal(err)
	}
	if len(world.approver.asked) != 0 {
		t.Fatalf("the phone took back %+v", world.approver.asked)
	}
	// what the dropped one alone asked for goes, and the shared request stays
	if _, err := store.Change(t.Context(), held[0].Thread.Id, RecordSourceObserved, func(thread *Thread) error {
		thread.State, thread.Close, thread.Where.ApprovalIds = ThreadStateOpen, nil, []Id{world.approvalId, own}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := world.drop(); err != nil {
		t.Fatal(err)
	}
	if len(world.approver.asked) != 1 || !slices.Equal(world.approver.asked[0].ApprovalIds, []Id{own}) {
		t.Fatalf("the phone took back %+v", world.approver.asked)
	}
}

// Nobody decides until the request's time is over: the action ends, and its card with it.
func TestHarnessActionThatExpiresClosesItsCard(t *testing.T) {
	world := newHarnessDropWorld(t)
	calls := world.laptop.harness.ParkedCalls(world.agent.run.Id())
	status, err := world.approval.inbox.Status(world.approvalId)
	if err != nil || len(calls) != 1 {
		t.Fatalf("%d calls wait, %v", len(calls), err)
	}
	world.laptop.router.script(harnessTextCall("It expired."))
	world.approval.clock.advance(status.NotAfter.Sub(world.approval.clock.Now()) + time.Second)
	world.laptop.clock.Advance(calls[0].Expires.Sub(world.laptop.clock.Now()))
	ended := world.events.until(t, HarnessEventCallResumed)
	if call := ended[len(ended)-1].ParkedCall(); call == nil || call.Outcome != HarnessParkedExpired {
		t.Fatalf("the call ended as %+v", call)
	}
	world.agent.parkedWorkers.Wait()
	if world.laptop.harness.threadLog().waits(world.agent.id) {
		t.Fatal("a thread opened after the request's end still shows an approval to answer")
	}
	world.effects(0)
	if err := world.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Nobody drops the action the ended app left waiting: it stays in the review as long as its request can be answered,
// and not a look longer. One that still waits is left alone.
func TestHarnessWaitingActionLeavesWithItsRequest(t *testing.T) {
	for _, denied := range []bool{true, false} {
		world := newHarnessDropWorld(t)
		if err := world.settle(); err != nil {
			t.Fatal(err)
		}
		world.shown("open", "", false)
		world.laptop.harness.Close()
		world.approval.open()
		world.start()
		status, err := world.approval.inbox.Status(world.approvalId)
		if err != nil {
			t.Fatal(err)
		}
		if ends, err := world.laptop.harness.parked.settleThreads(t.Context()); err != nil || !ends.Equal(status.NotAfter) {
			t.Fatalf("the request ends at %v and not %v, %v", ends, status.NotAfter, err)
		}
		world.shown("open", "", false)
		if denied {
			if err := world.approval.inbox.WithdrawRun(world.agent.run.Id(), world.agent.id, true); err != nil {
				t.Fatal(err)
			}
		} else {
			world.approval.clock.advance(status.NotAfter.Sub(world.approval.clock.Now()) + time.Second)
		}
		if ends, err := world.laptop.harness.parked.settleThreads(t.Context()); err != nil || !ends.IsZero() {
			t.Fatalf("nothing waits and it ends at %v, %v", ends, err)
		}
		world.shown("finished", "settled", false)
		world.effects(0)
	}
}
