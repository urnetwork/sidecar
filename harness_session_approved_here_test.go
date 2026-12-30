//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// The one exception to an outward action's need of the session's claim (DESIGN-COMPUTE 7.10): what the person approves on this device
// while the store is silent. On the real gate, its ledger and its inbox.

package sidecar

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The agent of an own session with one outward tool, over a real gate.
type testApprovedHere struct {
	*testOfflineSession
	t        *testing.T
	approval *testApprovalWorld
	world    *harnessTestWorld
	agent    *harnessAgent
	log      *harnessEventLog
}

func newTestApprovedHere(t *testing.T) *testApprovedHere {
	t.Helper()
	self := &testApprovedHere{t: t, approval: newTestApprovalWorld(t)}
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "send", tier: HarnessToolTierOutward,
		outward: func(call *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) {
			to := &struct{ To string }{}
			if err := json.Unmarshal(args, to); err != nil {
				return nil, err
			}
			return &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: self.approval.mailAction(to.To), PolicyRisk: SidecarRiskNormal,
				AgentAskedRisk: SidecarRiskNormal, Summary: "a note", Effect: self.approval.effect}, nil
		}}}, false, HarnessProfileLocal)
	self.testOfflineSession, self.world, self.agent = newTestOfflineAgentOn(t,
		&HarnessArgs{Gate: self.approval.gate, Approvals: &harnessGateApprovals{gate: self.approval.gate}}, map[string]*HarnessToolSpec{spec.Name: spec})
	self.approval.args.Clock, self.approval.args.Runs = self.clock, &testApprovalRunView{runs: self.world.runs}
	self.log = harnessCollect(t, self.agent)
	return self
}

func (self *testApprovedHere) away() {
	self.t.Helper()
	self.link.set(testLinkFails(errTestNoRoute))
	self.await(self.t, "the end of the claim's proof", self.agent.lease, func() bool { return !self.agent.lease.live() })
}

func (self *testApprovedHere) back() {
	self.t.Helper()
	self.link.set(nil)
	self.await(self.t, "the claim", self.agent.lease, self.agent.lease.live)
}

// Has the model send a note, and answers the call that parked and the request that the person is asked with.
func (self *testApprovedHere) send(to string) (*HarnessParkedCall, *StoredApprovalRequest) {
	self.t.Helper()
	self.world.router.script(harnessToolsCall([3]string{NewId().String(), "send", `{"to":"` + to + `"}`}), harnessTextCall("Waiting."))
	harnessPromptIdle(self.t, self.agent, "Send a note.")
	parked := self.log.until(self.t, HarnessEventCallParked)
	view := parked[len(parked)-1].ParkedCall()
	self.log.until(self.t, HarnessEventAgentSettled)
	return view, self.approval.filedRequest(view.ApprovalId)
}

// Waits for the end of the parked call, which is to have run or not.
func (self *testApprovedHere) ended(outcome HarnessParkedOutcome, effects int) {
	self.t.Helper()
	ended := self.log.until(self.t, HarnessEventCallResumed)
	_, done := self.approval.effect.counts()
	if event := ended[len(ended)-1].ParkedCall(); event == nil || event.Outcome != outcome || done != effects {
		self.t.Fatalf("%d effects, and the call ended as %+v", done, event)
	}
}

func (self *testApprovedHere) waitsForTheClaim(callId string) {
	self.t.Helper()
	evsTestAwait(self.t, "the wait for the claim", func() bool {
		return slices.ContainsFunc(self.agent.harness.RunWaits(self.agent.run.Id()).Open, func(wait *HarnessWaitRecord) bool {
			return wait.Row == "K-144" && wait.CallId == callId
		})
	})
}

// Approved on this device after the network went, the act runs there and then, once, and the session goes on when the network is back.
func TestSessionActionApprovedHereRunsOffline(t *testing.T) {
	world := newTestApprovedHere(t)
	world.away()
	view, request := world.send("a@example.com")
	world.world.router.script(harnessTextCall("Sent."))
	if err := world.approval.inbox.receiveAway(t.Context(), view.ApprovalId, world.approval.approveOn(request, true, 1)); err != nil {
		t.Fatal(err)
	}
	world.ended(HarnessParkedRan, 1)
	if !world.agent.lease.isOffline() {
		t.Fatal("the claim was there")
	}
	world.back()
	if runs, effects := world.approval.effect.counts(); runs != 1 || effects != 1 {
		t.Fatalf("%d runs, %d effects", runs, effects)
	}
}

// The person asked for before the network went, and answered here after it: the same.
func TestSessionActionAskedOnlineIsApprovedOffline(t *testing.T) {
	world := newTestApprovedHere(t)
	view, request := world.send("a@example.com")
	world.away()
	world.world.router.script(harnessTextCall("Sent."))
	if err := world.approval.inbox.receiveAway(t.Context(), view.ApprovalId, world.approval.approveOn(request, true, 1)); err != nil {
		t.Fatal(err)
	}
	world.ended(HarnessParkedRan, 1)
}

// An approval that came from another device, or of which this process can't say that it was given here, waits for the claim.
func TestSessionActionApprovedElsewhereWaits(t *testing.T) {
	for name, isHere := range map[string]bool{"on another device": false, "here, by a process that is gone": true} {
		t.Log(name)
		world := newTestApprovedHere(t)
		world.away()
		view, request := world.send("a@example.com")
		if _, err := world.approval.inbox.Receive(t.Context(), world.approval.approveOn(request, isHere, 1)); err != nil {
			t.Fatal(err)
		}
		world.waitsForTheClaim(view.CallId)
		if runs, _ := world.approval.effect.counts(); runs != 0 {
			t.Fatal("it ran without the claim")
		}
		world.world.router.script(harnessTextCall("Sent."))
		world.back()
		world.ended(HarnessParkedRan, 1)
	}
}

// What a grant lets go online asks the person while there is no claim, and goes by the grant once there is one.
func TestSessionActionOfAGrantWaitsForTheClaim(t *testing.T) {
	world := newTestApprovedHere(t)
	world.approval.grants.covers = true
	world.away()
	view, _ := world.send("a@example.com")
	if runs, _ := world.approval.effect.counts(); runs != 0 || world.approval.status(view.ApprovalId) != ApprovalStatusPending {
		t.Fatal("the grant let it go without the claim")
	}
	world.world.router.script(harnessTextCall("Sent."))
	world.back()
	world.ended(HarnessParkedRan, 1)
}

// What approvals say of when the person gave one here.
type testAwayApprovals struct {
	HarnessApprovals
	at time.Time
}

func (self *testAwayApprovals) approvedAway(approvalId Id, since time.Time) bool {
	return !self.at.IsZero() && self.at.After(since)
}

// The approval has to be younger than the claim's last proof. A session that was opened again and that no store was asked about has none.
func TestSessionActionApprovedInAnEarlierAbsence(t *testing.T) {
	session := newTestOfflineSession(t, NewId())
	lease := session.own(t)
	approvals := &testAwayApprovals{at: session.clock.Now().Add(-time.Second)}
	run := &HarnessRun{lease: lease, approvals: approvals}
	if run.asksAway() || run.actsAway(NewId()) {
		t.Fatal("with the claim")
	}
	session.link.set(testLinkFails(errTestNoRoute))
	if err := lease.work(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !run.asksAway() || run.actsAway(NewId()) {
		t.Fatal("approved before the claim's last proof")
	}
	approvals.at = session.clock.Now().Add(time.Second)
	if !run.actsAway(NewId()) || run.actsAway(Id{}) {
		t.Fatal("approved since")
	}
	approvals.at = time.Time{}
	if run.actsAway(NewId()) {
		t.Fatal("approved nobody knows when")
	}
	approvals.at = session.clock.Now().Add(time.Second)
	lease.resumes = true
	func() {
		lease.stateLock.Lock()
		defer lease.stateLock.Unlock()
		lease.version, lease.away = 0, false
	}()
	if run.asksAway() || run.actsAway(NewId()) {
		t.Fatal("a session that another device may have")
	}
	session.link.set(testLinkRefuses(t, http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE))
	lease.resumes = false
	session.await(t, "the refusal", lease, func() bool { return testStanding(lease) == sessionUnproved })
	if run.asksAway() || run.actsAway(NewId()) {
		t.Fatal("after an answer that isn't the claim")
	}
}

// A use that was reserved before the network went and that nobody knows the end of doesn't run again without the claim.
func TestGateRetriesNothingThatMayNotRun(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored := world.mailAction("a@example.com")
	world.approved(stored)
	world.effect.setAnswer(errors.New("the connection ended"))
	if err := world.gate.Authorize(t.Context(), world.action(stored), nil); err != nil {
		t.Fatal(err)
	}
	world.effect.setAnswer(nil)
	again := world.action(stored)
	again.mayRetry = func(Id) bool { return false }
	if err := world.gate.Authorize(t.Context(), again, nil); !errors.Is(err, ErrApprovalRefused) {
		t.Fatal("a retry:", err)
	}
	if runs, effects := world.effect.counts(); runs != 1 || effects != 0 {
		t.Fatalf("%d runs, %d effects", runs, effects)
	}
	if err := world.gate.Authorize(t.Context(), world.action(stored), nil); err != nil {
		t.Fatal(err)
	}
	if _, effects := world.effect.counts(); effects != 1 {
		t.Fatalf("%d effects", effects)
	}
}
