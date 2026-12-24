//go:build !ios_extension && !sidecar_http && !js

// An act that a child agent did is asked about in the whole session: by the agent that launched it, and by the next child (DESIGN-COMPUTE
// §7.10, §24.7; harness_act_mark.go).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	testActNoResult  = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	testActUncertain = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
	testActAway      = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
)

// The person lets the mail go that waits, and the session is asked about it no more, after another restart too.
func (self *testActWorld) wantSettledBy(request *StoredApprovalRequest, agent HarnessAgent) {
	self.t.Helper()
	sent, filed := self.sent(), len(self.requests())
	self.script(harnessTextCall("It went out."))
	self.approve(request)
	evsTestAwait(self.t, "the approved mail goes out", func() bool { return self.sent() == sent+1 })
	self.idleOf(agent)
	self.restart()
	self.ask("carol@example.test")
	self.wantSent(sent+2, "after the person decided")
	if count := len(self.requests()); count != filed {
		self.t.Fatalf("%d requests in all, want %d", count, filed)
	}
}

// The process ends between a child's act and its record. After the restart the agent that launched the child, or a new child, is asked for
// the same act under a standing grant.
func TestHarnessRestartDoesNoActOfAChildTwiceUnasked(t *testing.T) {
	for _, c := range []struct {
		name string
		// the child's run isn't opened again, so its record alone says what its act was
		isLost bool
		// nor is that left: the person has erased the child's conversation
		isErased bool
		// a new child is asked for the act, and not the root agent
		byChild bool
	}{
		{name: "the root agent"},
		{name: "a new child", byChild: true},
		{name: "the root agent, without the child", isLost: true},
		{name: "a new child, without the first", isLost: true, byChild: true},
		{name: "the root agent, after the child's conversation was erased", isLost: true, isErased: true},
	} {
		func() {
			t.Log(c.name)
			world := newTestActWorld(t)
			child := world.launch("helper")
			world.dieAfterAct()
			world.askOf(child, testActTo)
			world.wantSent(1, "before the restart")
			if named, began := world.marks(harnessActChild), world.marksOf(child.Run().Id(), harnessActBegun); len(named) != 1 || len(began) != 1 {
				t.Fatalf("%d marks name the child, and it has %d of its own, want 1 and 1", len(named), len(began))
			}
			if c.isLost {
				if err := world.registry.Remove(child.Run().Id()); err != nil {
					t.Fatal(err)
				}
			}
			if c.isErased {
				world.erase(child)
			}
			world.clock.Advance(1)
			world.restart()
			agent := world.keeper
			if c.byChild {
				agent = world.launch("second helper")
			}
			world.askOf(agent, testActTo)
			world.wantSent(1, "nobody has decided")
			world.wantSettledBy(world.wantAsked(testActNoResult, !c.isErased), agent)
		}()
	}
}

// Nothing is left of the conversation of an agent that is closed.
func (self *testActWorld) erase(agent HarnessAgent) {
	self.journal.stateLock.Lock()
	defer self.journal.stateLock.Unlock()
	delete(self.journal.runNodes, agent.Run().Id())
}

// A child sent two mails, and neither result came into the record. The person was asked before the second one, which says nothing of how that
// one ended, so after a restart they are asked again.
func TestHarnessRestartAsksAboutEachActOfAChild(t *testing.T) {
	world := newTestActWorld(t)
	child := world.launch("helper")
	world.refuseResults()
	world.askOf(child, testActTo)
	world.setGate(nil)
	world.clock.Advance(1)
	world.script(harnessToolsCall([3]string{"other", world.tool.Name(), `{"to":"bob@example.test"}`}), harnessTextCall("Here."))
	world.dieAfterAct()
	harnessPromptIdle(t, child, "And to Bob")
	world.idleOf(child)
	world.approve(world.wantAsked(testActNoResult, false))
	evsTestAwait(t, "Bob's mail goes out", func() bool { return world.sent() == 2 })
	world.idleOf(child)
	if err := world.registry.Remove(child.Run().Id()); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(1)
	world.restart()
	world.ask("bob@example.test")
	world.wantSent(2, "nobody has decided about Bob's")
	world.wantAsked(testActNoResult, true)
}

// The session went on here with a child that deviceId had, whose record leaves one act open, the mail to testActTo. This app started again
// since.
func (self *testActWorld) childOf(deviceId Id) (childRunId Id) {
	self.t.Helper()
	childRunId = NewId()
	sha256 := self.approval.mailAction(testActTo).PayloadSha256()
	mark := &harnessActMark{Run: childRunId, Agent: childRunId, Act: NewId(), State: harnessActBegun, Kind: uint32(SidecarActionMail), Sha256: sha256[:]}
	data, err := json.Marshal(mark)
	if err != nil {
		self.t.Fatal(err)
	}
	if err := self.journal.Journal(self.t.Context(), &HarnessJournalNode{RunId: childRunId, AgentId: childRunId,
		Entry: NewHarnessPiCustomEntry(NewHarnessPiEntryId(), "", time.UnixMilli(1000), harnessActEntry, data)}); err != nil {
		self.t.Fatal(err)
	}
	if err := self.keeper.(*harnessAgent).carryActs(self.t.Context(), []*harnessOpenAct{{id: childRunId, isChild: true, deviceId: deviceId, evidence: testActNoResult}}); err != nil {
		self.t.Fatal(err)
	}
	self.restart()
	return childRunId
}

// The person lets the mail of the newest request go, which must tell of evidence on deviceId.
func (self *testActWorld) wantAnswered(deviceId Id, evidence protocol.ApprovalEarlierEvidence, isSame bool) {
	self.t.Helper()
	requests, sent := self.requests(), self.sent()
	if len(requests) == 0 || self.approval.status(requests[len(requests)-1].ApprovalId()) != ApprovalStatusPending {
		self.t.Fatalf("no request waits for the person, of %d", len(requests))
	}
	request := requests[len(requests)-1]
	if earlier := approvalEarlierActOf(request.Request); earlier == nil || earlier.SidecarId != deviceId || earlier.Evidence != evidence || earlier.Same != isSame {
		self.t.Fatalf("the person is told %+v, want evidence %s of the other device, the same act %t", earlier, evidence, isSame)
	}
	self.script(harnessTextCall("It went out."))
	self.approve(request)
	evsTestAwait(self.t, "the approved mail goes out", func() bool { return self.sent() == sent+1 })
	self.idle()
}

// The session went on here, and a child of its agent works on, on the other device. Each act in the child's record is asked about by itself.
// Beyond those no standing grant counts, however often the person answers, until that device gives the child's session up or the person
// wants no more questions.
func TestHarnessChildThatWorksOnElsewhereIsAskedAbout(t *testing.T) {
	for _, isStopped := range []bool{false, true} {
		func() {
			t.Log("the person wants no more questions", isStopped)
			world := newTestActWorld(t)
			deviceId := world.approval.spend.phone
			childRunId := world.childOf(deviceId)
			setAway := func(isAway bool) {
				world.keeper.(*harnessAgent).harness.available = func(ctx context.Context, runId Id, writerId Id) (bool, bool, error) {
					return !isAway, isAway && runId == childRunId && writerId == deviceId, nil
				}
			}
			setAway(true)
			world.ask(testActTo)
			world.wantSent(0, "nobody has decided about the act in the child's record")
			world.wantAnswered(deviceId, testActNoResult, true)
			for sent, recipient := range []string{"bob@example.test", "carol@example.test"} {
				world.ask(recipient)
				world.wantSent(sent+1, "nobody has decided about what the child does since")
				world.wantAnswered(deviceId, testActAway, false)
			}

			if isStopped {
				if err := world.keeper.(*harnessAgent).harness.StopAskingAwayActs(t.Context(), world.keeper.Id()); err != nil {
					t.Fatal(err)
				}
			} else {
				setAway(false)
			}
			world.ask("dan@example.test")
			world.wantSent(4, "nothing is open any more")
			world.restart()
			setAway(isStopped)
			world.ask("erin@example.test")
			world.wantSent(5, "nothing is open after a restart")
			if count := len(world.requests()); count != 3 {
				t.Fatalf("%d requests in all, want 3", count)
			}
		}()
	}
}

// Reads the runs of the reader below it, unless it is told to fail.
type testActReader struct {
	HarnessRunReader

	stateLock sync.Mutex
	err       error
}

func (self *testActReader) setErr(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

func (self *testActReader) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.err
	}()
	if err != nil {
		return nil, err
	}
	return self.HarnessRunReader.Nodes(ctx, runId)
}

// The record of a child can't be read for a moment. What the person answers meanwhile settles nothing that it says later.
func TestHarnessChildWhoseRecordCantBeReadNowIsAskedLater(t *testing.T) {
	world := newTestActWorld(t)
	child := world.launch("helper")
	world.dieAfterAct()
	world.askOf(child, testActTo)
	if err := world.registry.Remove(child.Run().Id()); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(1)
	world.restart()
	harness := world.keeper.(*harnessAgent).harness
	reader := &testActReader{HarnessRunReader: harness.runReader, err: errors.New("the vault is locked")}
	harness.runReader = reader

	world.ask("bob@example.test")
	world.wantSent(1, "nobody has decided")
	request := world.wantAsked(testActNoResult, false)
	world.script(harnessTextCall("It went out."))
	world.approve(request)
	evsTestAwait(t, "the approved mail goes out", func() bool { return world.sent() == 2 })
	world.idle()

	reader.setErr(nil)
	world.ask(testActTo)
	world.wantSent(2, "nobody has decided about the act in the child's record")
	world.wantAsked(testActNoResult, true)
}

// An agent was closed and its child works on. Whoever goes on with the session on this device is asked about what the child leaves open from
// then on, and the child about what they do.
func TestHarnessChildHereIsAskedByTheAgentThatWentOn(t *testing.T) {
	for _, childFirst := range []bool{true, false} {
		func() {
			t.Log("the child acts first", childFirst)
			world := newTestActWorld(t)
			child := world.launch("helper")
			world.askOf(child, testActTo)
			world.keeper.Close()
			world.keeper = world.agent(t, &HarnessAgentSpec{Name: "successor"})
			if err := world.approval.runs.Create(t.Context(), &RunFile{RunId: world.runId(), Harness: HarnessRunHarnessName}); err != nil {
				t.Fatal(err)
			}
			successor, named := world.keeper.(*harnessAgent), &harnessOpenAct{id: child.Run().Id(), isChild: true, evidence: testActNoResult}
			if (&SessionContinue{harness: successor.harness}).childActs(t.Context(), named, nil) != nil {
				t.Fatal("the child is here, and its record was asked in its place")
			}
			if err := successor.carryActs(t.Context(), []*harnessOpenAct{named}); err != nil {
				t.Fatal(err)
			}
			world.ask("bob@example.test")
			world.wantSent(2, "the child has nothing open")
			world.wantNobodyAsked("the child has nothing open")

			first, second := child, world.keeper
			if !childFirst {
				first, second = second, first
			}
			world.approval.effect.setAnswer(errors.New("the connection broke"))
			world.askOf(first, "carol@example.test")
			world.approval.effect.setAnswer(nil)
			sent := world.sent()
			world.askOf(second, "carol@example.test")
			world.wantSent(sent, "nobody has decided")
			world.wantAsked(testActUncertain, true)
		}()
	}
}

// The session went on here with a child's act open, and this app started again since. The request names the device that had the child.
func TestHarnessChildOfAnotherDeviceIsNamedWithItsDevice(t *testing.T) {
	world := newTestActWorld(t)
	deviceId := world.approval.spend.phone
	world.childOf(deviceId)
	world.ask(testActTo)
	world.wantSent(0, "nobody has decided")
	requests := world.requests()
	if len(requests) != 1 {
		t.Fatalf("%d requests, want 1", len(requests))
	}
	if earlier := approvalEarlierActOf(requests[0].Request); earlier == nil || earlier.SidecarId != deviceId || !earlier.Same || earlier.Evidence != testActNoResult {
		t.Fatalf("the person is told %+v, want this same act on the other device", earlier)
	}
}

// A child whose act has its result in the record holds nothing up, while it is open, after a restart and once it is closed.
func TestHarnessChildsRecordedActHoldsNothingUp(t *testing.T) {
	world := newTestActWorld(t)
	child := world.launch("helper")
	world.askOf(child, testActTo)
	world.ask(testActTo)
	world.wantSent(2, "the child is open")
	world.restart()
	world.ask(testActTo)
	world.wantSent(3, "both are open again")
	world.again(child).Close()
	world.ask(testActTo)
	world.wantSent(4, "the child is closed")
	world.restart()
	world.ask(testActTo)
	world.wantSent(5, "the root agent alone is open again")
	world.wantNobodyAsked("nothing was open")
}

// A child closes after an act that nobody knows the end of. The act stays open in the session, and after a restart the child's own record
// says what it was. The root agent's record only names the child, so nothing is left of the act once the child's conversation is erased.
func TestHarnessClosedChildLeavesItsOpenActs(t *testing.T) {
	for _, c := range []struct{ isRestart, isErased bool }{{}, {isRestart: true}, {isRestart: true, isErased: true}} {
		func() {
			t.Logf("restart %t, erased %t", c.isRestart, c.isErased)
			world := newTestActWorld(t)
			child := world.launch("helper")
			world.approval.effect.setAnswer(errors.New("the connection broke"))
			world.askOf(child, testActTo)
			world.approval.effect.setAnswer(nil)
			child.Close()
			nodes, _ := (&harnessTestRunReader{journal: world.journal}).Nodes(t.Context(), world.runId())
			marks := 0
			for _, node := range nodes {
				if !harnessIsActEntry(node.Entry) {
					continue
				}
				mark := &harnessActMark{}
				if err := json.Unmarshal(node.Entry.Field("data"), mark); err != nil || mark.State != harnessActChild || mark.Kind != 0 || mark.Sha256 != nil {
					t.Fatalf("the root agent's record says of the child's act: %+v, %v", mark, err)
				}
				marks += 1
			}
			if marks != 1 {
				t.Fatalf("%d marks name the child, want 1", marks)
			}
			evidence := testActUncertain
			if c.isErased {
				world.erase(child)
				evidence = testActNoResult
			}
			if c.isRestart {
				world.restart()
			}
			sent := world.sent()
			world.ask(testActTo)
			world.wantSent(sent, "nobody has decided")
			world.wantSettledBy(world.wantAsked(evidence, !c.isErased), world.keeper)
		}()
	}
}

// A child acts for the first time after its root agent closed, so no record can name it any more. The person is asked once, and then the
// standing grant counts.
func TestHarnessChildOfAClosedAgentAsksOnce(t *testing.T) {
	world := newTestActWorld(t)
	child := world.launch("helper")
	world.keeper.Close()
	world.askOf(child, testActTo)
	world.wantSent(0, "nobody has decided")
	requests := world.requests()
	if len(requests) != 1 || requests[0].Request.GetEarlier() != nil {
		t.Fatalf("%d requests, want one that names no earlier act", len(requests))
	}
	world.script(harnessTextCall("It went out."))
	world.approve(requests[0])
	evsTestAwait(t, "the approved mail goes out", func() bool { return world.sent() == 1 })
	world.idleOf(child)
	world.askOf(child, "bob@example.test")
	world.wantSent(2, "after the person was asked once")
	if count := len(world.requests()); count != 1 {
		t.Fatalf("%d requests in all, want 1", count)
	}
}

// The question about a device that was away is asked for a child's act too, until the person says that they don't want it any more.
func TestHarnessChildAsksAboutAnAwayDevice(t *testing.T) {
	world := newTestActWorld(t)
	keeper := world.keeper.(*harnessAgent)
	if err := keeper.carryActs(t.Context(), []*harnessOpenAct{{id: NewId(), deviceId: world.approval.spend.phone, evidence: testActAway}}); err != nil {
		t.Fatal(err)
	}
	child := world.launch("helper")
	world.askOf(child, testActTo)
	world.wantSent(0, "nobody has decided")
	requests := world.requests()
	if len(requests) != 1 || approvalEarlierActOf(requests[0].Request).Evidence != testActAway {
		t.Fatalf("%d requests, want one that names the device", len(requests))
	}
	if err := keeper.harness.StopAskingAwayActs(t.Context(), child.Id()); err != nil {
		t.Fatal(err)
	}
	world.askOf(child, "bob@example.test")
	world.wantSent(1, "after the person was asked for the last time")
}

// An act whose call was cut off before its result was written is open once its run has ended here.
func TestHarnessOpenActsOfARunThatEnds(t *testing.T) {
	acts := &harnessOpenActs{}
	cutOff := &harnessOpenAct{id: NewId(), kind: SidecarActionMail, call: "cut off", evidence: testActNoResult}
	done := &harnessOpenAct{id: NewId(), kind: SidecarActionMail, call: "done", evidence: testActNoResult}
	unknown := &harnessOpenAct{id: NewId(), kind: SidecarActionMail, call: "unknown", evidence: testActNoResult}
	for _, act := range []*harnessOpenAct{cutOff, done, unknown} {
		acts.begin(act)
	}
	acts.addUncertain(unknown)
	for _, callId := range []string{"done", "another"} {
		acts.recorded(NewHarnessPiToolResultMessage(callId, "send_mail", nil, nil, false, 1))
	}
	if open := acts.atClose(); len(open) != 2 || open[0] != unknown || open[1] != cutOff || unknown.evidence != testActUncertain {
		t.Fatalf("%d acts are open: %+v", len(open), open)
	}
}
