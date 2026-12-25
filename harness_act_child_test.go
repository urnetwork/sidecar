//go:build !ios_extension && !sidecar_http && !js

// An act that a child agent did is asked about in the whole session: by the agent that launched it, and by the next child (DESIGN-COMPUTE
// §7.10, §24.7; harness_act_mark.go).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	testActNoResult  = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	testActUncertain = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
	testActAway      = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
	testActDone      = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE
)

// The person lets the mail go that waits, and the session is asked about it no more, after another restart too.
func (self *testActWorld) wantSettledBy(request *StoredApprovalRequest, agent HarnessAgent) {
	self.t.Helper()
	sent, filed := self.sent(), len(self.requests())
	self.letGo(request, agent)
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
	world.scriptOf(child, harnessToolsCall([3]string{"other", world.tool.Name(), `{"to":"bob@example.test"}`}), harnessTextCall("Here."))
	world.dieAfterAct()
	harnessPromptIdle(t, child, "And to Bob")
	world.idleOf(child)
	world.approve(world.wantAsked(testActNoResult, false))
	evsTestAwait(t, "Bob's mail goes out", func() bool { return world.sent() == 2 })
	world.idleAfter(child)
	if err := world.registry.Remove(child.Run().Id()); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(1)
	world.restart()
	world.ask("bob@example.test")
	world.wantSent(2, "nobody has decided about Bob's")
	world.wantAsked(testActNoResult, true)
}

// The call that the act of childOf's child answers.
const testActChildCall = "call-of-the-child"

// The session went on here while deviceId worked on with a child, whose record leaves one act open, the mail to testActTo. This app started
// again since.
func (self *testActWorld) childOf(deviceId Id) (childRunId Id, actId Id) {
	self.t.Helper()
	childRunId, actId = NewId(), NewId()
	self.childActs(childRunId, actId, testActTo, testActChildCall)
	if err := self.keeper.(*harnessAgent).carryActs(self.t.Context(), []*harnessOpenAct{
		{id: childRunId, isChild: true, mayDoMore: true, deviceId: deviceId, began: time.UnixMilli(1000), evidence: testActAway}}); err != nil {
		self.t.Fatal(err)
	}
	self.restart()
	return childRunId, actId
}

// The child begins the mail to recipient, which callId asked for.
func (self *testActWorld) childActs(childRunId Id, actId Id, recipient string, callId string) {
	self.t.Helper()
	sha256 := self.approval.mailAction(recipient).PayloadSha256()
	self.childMarks(childRunId, &harnessActMark{Act: actId, State: harnessActBegun, Kind: uint32(SidecarActionMail), Sha256: sha256[:], Call: callId})
}

func (self *testActWorld) childMarks(childRunId Id, mark *harnessActMark) {
	self.t.Helper()
	mark.Run, mark.Agent = childRunId, childRunId
	data, err := json.Marshal(mark)
	if err != nil {
		self.t.Fatal(err)
	}
	self.childWrites(childRunId, NewHarnessPiCustomEntry(NewHarnessPiEntryId(), "", time.UnixMilli(1000), harnessActEntry, data))
}

// The child's call has its result.
func (self *testActWorld) childHears(childRunId Id, callId string, isError bool) {
	self.t.Helper()
	message := NewHarnessPiToolResultMessage(callId, self.tool.Name(), []*HarnessPiBlock{NewHarnessPiTextBlock("Sent.")}, nil, isError, 2000)
	self.childWrites(childRunId, NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", time.UnixMilli(2000), message))
}

func (self *testActWorld) childWrites(childRunId Id, entry *HarnessPiEntry) {
	self.t.Helper()
	if err := self.journal.Journal(self.t.Context(), &HarnessJournalNode{RunId: childRunId, AgentId: childRunId, Entry: entry}); err != nil {
		self.t.Fatal(err)
	}
}

// Says that deviceId works on with the child's session, or has given it up. For the app that runs now.
func (self *testActWorld) setChildAway(childRunId Id, deviceId Id, isAway bool) {
	self.keeper.(*harnessAgent).harness.available = func(ctx context.Context, runId Id, writerId Id) (bool, bool, error) {
		return !isAway, isAway && runId == childRunId && writerId == deviceId, nil
	}
}

// The person lets the mail of the newest request go, which must tell of evidence on deviceId.
func (self *testActWorld) wantAnswered(deviceId Id, evidence protocol.ApprovalEarlierEvidence, isSame bool) {
	self.t.Helper()
	requests := self.requests()
	if len(requests) == 0 || self.approval.status(requests[len(requests)-1].ApprovalId()) != ApprovalStatusPending {
		self.t.Fatalf("no request waits for the person, of %d", len(requests))
	}
	request := requests[len(requests)-1]
	if earlier := approvalEarlierActOf(request.Request); earlier == nil || earlier.SidecarId != deviceId || earlier.Evidence != evidence || earlier.Same != isSame {
		self.t.Fatalf("the person is told %+v, want evidence %s of the other device, the same act %t", earlier, evidence, isSame)
	}
	self.letGo(request, self.keeper)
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
			childRunId, _ := world.childOf(deviceId)
			world.setChildAway(childRunId, deviceId, true)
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
				world.setChildAway(childRunId, deviceId, false)
			}
			world.ask("dan@example.test")
			world.wantSent(4, "nothing is open any more")
			world.restart()
			world.setChildAway(childRunId, deviceId, isStopped)
			world.ask("erin@example.test")
			world.wantSent(5, "nothing is open after a restart")
			if count := len(world.requests()); count != 3 {
				t.Fatalf("%d requests in all, want 3", count)
			}
		}()
	}
}

// The child's act ends on the other device after the session went on here, and then that device gives the child's session up. Nobody tells the
// agent here how it ended, so the person is asked about it, once.
func TestHarnessChildsActThatEndedUnheardIsAskedAboutOnce(t *testing.T) {
	for _, c := range []struct {
		name      string
		isStopped bool
		end       func(world *testActWorld, childRunId Id, actId Id)
		evidence  protocol.ApprovalEarlierEvidence
	}{
		{name: "it has its result", evidence: testActDone, end: func(world *testActWorld, childRunId Id, actId Id) {
			world.childHears(childRunId, testActChildCall, false)
		}},
		{name: "its tool answers an error", evidence: testActUncertain, end: func(world *testActWorld, childRunId Id, actId Id) {
			world.childHears(childRunId, testActChildCall, true)
		}},
		{name: "a retry finds that it was done", evidence: testActDone, end: func(world *testActWorld, childRunId Id, actId Id) {
			world.childMarks(childRunId, &harnessActMark{Act: actId, State: harnessActUncertain})
			world.childMarks(childRunId, &harnessActMark{Act: actId, State: harnessActSettled, Done: true})
		}},
		{name: "the person wanted no more questions before it ended", isStopped: true, evidence: testActDone, end: func(world *testActWorld, childRunId Id, actId Id) {
			world.childHears(childRunId, testActChildCall, false)
			// what it did after that isn't asked about
			world.childActs(childRunId, NewId(), "bob@example.test", "a later call")
			world.childHears(childRunId, "a later call", false)
		}},
	} {
		func() {
			t.Log(c.name)
			world := newTestActWorld(t)
			deviceId := world.approval.spend.phone
			childRunId, actId := world.childOf(deviceId)
			world.setChildAway(childRunId, deviceId, true)
			if c.isStopped {
				if err := world.keeper.(*harnessAgent).harness.StopAskingAwayActs(t.Context(), world.keeper.Id()); err != nil {
					t.Fatal(err)
				}
				world.restart()
			}
			c.end(world, childRunId, actId)
			world.setChildAway(childRunId, deviceId, false)
			world.ask(testActTo)
			world.wantSent(0, "nobody has decided about what the child did")
			world.wantAnswered(deviceId, c.evidence, true)
			world.ask(testActTo)
			world.wantSent(2, "the person has decided")
			world.restart()
			world.ask(testActTo)
			world.wantSent(3, "the person has decided, and the app started again")
			if count := len(world.requests()); count != 1 {
				t.Fatalf("%d requests in all, want 1", count)
			}
		}()
	}
}

// A journal whose entries aren't all in the vault while err is set.
type testActUnsent struct {
	HarnessContextJournal

	stateLock sync.Mutex
	err       error
}

func (self *testActUnsent) setErr(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

func (self *testActUnsent) runSent(ctx context.Context, runId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.err
}

// The vault hasn't all yet that this device wrote of a child's run, so what the child's record says may not be all that it did. An answer
// about what is known settles that alone.
func TestHarnessChildWhoseRecordIsntAllSentIsAskedAbout(t *testing.T) {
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
	journal := &testActUnsent{HarnessContextJournal: harness.journal, err: ErrRecordNotLanded}
	harness.journal = journal

	for sent, isSame := range []bool{true, false} {
		recipient := testActTo
		if !isSame {
			recipient = "bob@example.test"
		}
		world.ask(recipient)
		world.wantSent(sent+1, "nobody has decided")
		request := world.wantAsked(testActNoResult, isSame)
		world.letGo(request, world.keeper)
	}

	journal.setErr(nil)
	world.ask("carol@example.test")
	world.wantSent(4, "all of the child's record is here, and nothing in it is open")
	if count := len(world.requests()); count != 2 {
		t.Fatalf("%d requests in all, want 2", count)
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
	world.letGo(request, world.keeper)

	reader.setErr(nil)
	world.ask(testActTo)
	world.wantSent(2, "nobody has decided about the act in the child's record")
	world.wantAsked(testActNoResult, true)
}

// The record of a child that another device had can't be read for a moment. Neither that the device is revoked nor the person's wish for no more
// questions hides what the child did: once the record reads, its open act is asked about.
func TestHarnessChildWhoseRecordCantBeReadNowIsNeverHidden(t *testing.T) {
	for _, isRevoked := range []bool{true, false} {
		func() {
			t.Log("the device is revoked", isRevoked)
			world := newTestActWorld(t)
			deviceId := world.approval.spend.phone
			childRunId, _ := world.childOf(deviceId)
			world.setChildAway(childRunId, deviceId, true)
			harness := world.keeper.(*harnessAgent).harness
			reader := &testActReader{HarnessRunReader: harness.runReader, err: errors.New("the vault is locked")}
			harness.runReader = reader
			if isRevoked {
				world.keeper.Run().lease = &harnessSessionLease{claims: &harnessSessionClaims{isRevoked: func(id Id) bool { return id == deviceId }}}
			} else if err := harness.StopAskingAwayActs(t.Context(), world.keeper.Id()); err != nil {
				t.Fatal(err)
			}
			world.ask("bob@example.test")
			world.wantSent(0, "nothing says what the child did")
			world.wantAnswered(deviceId, testActNoResult, false)

			reader.setErr(nil)
			world.ask(testActTo)
			world.wantSent(1, "nobody has decided about the act in the child's record")
			world.wantAnswered(deviceId, testActNoResult, true)
			if !isRevoked {
				if err := harness.StopAskingAwayActs(t.Context(), world.keeper.Id()); err != nil {
					t.Fatal(err)
				}
			}
			world.ask("carol@example.test")
			world.wantSent(3, "all that can be known of the child is, and the person has decided")
		}()
	}
}

// Nothing will ever say what a child did whose record is gone, all of it or a part, or was never written: one answer settles it.
func TestHarnessChildWhoseRecordIsGoneIsAskedAboutOnce(t *testing.T) {
	for _, err := range []error{errHarnessRunErased, fmt.Errorf("%w: %w", ErrHarnessReopenUnread, errHarnessRunPartGone), ErrSessionRunUnknown} {
		func() {
			t.Log(err)
			world := newTestActWorld(t)
			deviceId := world.approval.spend.phone
			world.childOf(deviceId)
			harness := world.keeper.(*harnessAgent).harness
			harness.runReader = &testActReader{HarnessRunReader: harness.runReader, err: err}
			world.ask("bob@example.test")
			world.wantSent(0, "nobody has decided")
			world.wantAnswered(deviceId, testActNoResult, false)
			world.ask("carol@example.test")
			world.wantSent(2, "the person has decided")
			if count := len(world.requests()); count != 1 {
				t.Fatalf("%d requests in all, want 1", count)
			}
		}()
	}
}

// Another device starts a child for an agent here. While the link to it stands, and once the agent has the child's answer, nothing is asked. A
// link that breaks first leaves the agent without a word of what the child did.
func TestHarnessRemoteChildIsAskedAboutWhereItsLinkBreaks(t *testing.T) {
	for _, c := range []struct {
		name      string
		isHeard   bool
		restarted bool
	}{{name: "the answer came", isHeard: true}, {name: "the link broke"}, {name: "this app started again", restarted: true}} {
		func() {
			t.Log(c.name)
			world := newTestActWorld(t)
			deviceId, childRunId := world.approval.spend.phone, NewId()
			ended, err := world.keeper.(*harnessAgent).nameRemoteChild(t.Context(), childRunId, deviceId)
			if err != nil {
				t.Fatal(err)
			}
			world.childActs(childRunId, NewId(), testActTo, testActChildCall)
			world.ask("bob@example.test")
			world.wantSent(1, "the agent is still to hear from the child")
			world.childHears(childRunId, testActChildCall, false)
			if !c.restarted {
				ended(c.isHeard, false)
			}
			if c.restarted || c.isHeard {
				world.clock.Advance(1)
				world.restart()
			}
			world.ask(testActTo)
			if c.isHeard {
				world.wantSent(2, "the agent heard how the child ended")
				world.wantNobodyAsked("the agent heard how the child ended")
				return
			}
			world.wantSent(1, "nobody has decided about the child's mail")
			world.wantAnswered(deviceId, testActDone, true)
			world.ask(testActTo)
			world.wantSent(3, "the person has decided")
		}()
	}
}

// A child on another device sent a mail whose outcome nobody knows. The person is asked about it while the link to that device stands, and after
// the child's answer came and said that it left an act open. What the child finished is for the agent here to hear, and one answer of the
// person settles the rest.
func TestHarnessRemoteChildIsAskedAboutWhatItLeavesOpen(t *testing.T) {
	for _, c := range []struct {
		name              string
		isOver, isRestart bool
	}{{name: "the link stands"}, {name: "the answer came", isOver: true}, {name: "the answer came, and this app started again", isOver: true, isRestart: true}} {
		func() {
			t.Log(c.name)
			world := newTestActWorld(t)
			deviceId, childRunId, actId := world.approval.spend.phone, NewId(), NewId()
			ended, err := world.keeper.(*harnessAgent).nameRemoteChild(t.Context(), childRunId, deviceId)
			if err != nil {
				t.Fatal(err)
			}
			world.childActs(childRunId, actId, testActTo, testActChildCall)
			world.childMarks(childRunId, &harnessActMark{Act: actId, State: harnessActUncertain})
			world.childHears(childRunId, testActChildCall, true)
			world.childActs(childRunId, NewId(), "bob@example.test", "a later call")
			world.childHears(childRunId, "a later call", false)
			if c.isOver {
				ended(true, true)
			}
			if c.isRestart {
				world.clock.Advance(1)
				world.restart()
			}
			world.ask(testActTo)
			world.wantSent(0, "nobody has decided about the child's mail")
			world.wantAnswered(deviceId, testActUncertain, true)
			world.ask(testActTo)
			world.ask("bob@example.test")
			world.wantSent(3, "the person has decided, and the agent heard of the other mail")
			if requests := world.requests(); len(requests) != 1 {
				t.Fatalf("%d requests, want the one", len(requests))
			}
		}()
	}
}

// The record of a child on another device was read while its link stood, and the child did one more act before the link broke. The person is
// asked about that one too, whatever the first was and whether they have answered about it.
func TestHarnessRemoteChildIsReadAgainOnceItsLinkEnds(t *testing.T) {
	for _, isAnswered := range []bool{false, true} {
		func() {
			t.Log("the person answered about the first act while the link stood", isAnswered)
			world := newTestActWorld(t)
			deviceId, childRunId, actId, sent := world.approval.spend.phone, NewId(), NewId(), 1
			ended, err := world.keeper.(*harnessAgent).nameRemoteChild(t.Context(), childRunId, deviceId)
			if err != nil {
				t.Fatal(err)
			}
			if isAnswered {
				world.childActs(childRunId, actId, "bob@example.test", "the first call")
			} else {
				world.childMarks(childRunId, &harnessActMark{Act: actId, State: harnessActBegun, Kind: uint32(SidecarActionGitPush),
					Sha256: bytes.Repeat([]byte{1}, 32), Call: "the first call"})
			}
			world.childMarks(childRunId, &harnessActMark{Act: actId, State: harnessActUncertain})
			world.childHears(childRunId, "the first call", true)
			world.ask("bob@example.test")
			if isAnswered {
				world.wantSent(0, "nobody has decided about the child's first mail")
				world.wantAnswered(deviceId, testActUncertain, true)
			}
			world.wantSent(sent, "the child's first act is decided on, or of another kind")

			world.childActs(childRunId, NewId(), testActTo, testActChildCall)
			world.childHears(childRunId, testActChildCall, false)
			ended(false, false)
			world.ask(testActTo)
			world.wantSent(sent, "nobody told the agent of the mail that the child sent last")
			world.wantAnswered(deviceId, testActDone, true)
			world.ask(testActTo)
			world.wantSent(sent+2, "the person has decided")
		}()
	}
}

// A child on another device left an act open that was asked for while the link stood, and settled it before it answered. A read of its record
// that was under way as it answered brings nothing back.
func TestHarnessRemoteChildThatAnsweredIsAskedAboutNoMore(t *testing.T) {
	world := newTestActWorld(t)
	keeper, deviceId, childRunId, actId := world.keeper.(*harnessAgent), world.approval.spend.phone, NewId(), NewId()
	ended, err := keeper.nameRemoteChild(t.Context(), childRunId, deviceId)
	if err != nil {
		t.Fatal(err)
	}
	world.childActs(childRunId, actId, testActTo, testActChildCall)
	world.childMarks(childRunId, &harnessActMark{Act: actId, State: harnessActUncertain})
	children := keeper.run.openActs.unreadChildren()
	if len(children) != 1 {
		t.Fatalf("%d children to read, want the one", len(children))
	}
	keeper.harness.readChildActs(t.Context(), keeper.run, children[0], func(Id) bool { return true })
	if ids := keeper.run.openActs.idsOf(childRunId); len(ids) != 1 || ids[0] != actId {
		t.Fatalf("known of the child while its link stands: %v", ids)
	}
	world.childMarks(childRunId, &harnessActMark{Act: actId, State: harnessActSettled})
	ended(true, false)
	keeper.run.openActs.takeChild(childRunId, &harnessChildActs{acts: []*harnessOpenAct{{id: actId, evidence: testActUncertain}}, isRead: true, isHere: true, isLinked: true})
	if ids := keeper.run.openActs.idsOf(childRunId); len(ids) != 0 {
		t.Fatalf("still asked about the child that answered: %v", ids)
	}
	world.ask(testActTo)
	world.wantSent(1, "the agent heard how the child ended")
	world.wantNobodyAsked("the agent heard how the child ended")
}

// What a child on another device says of itself as it ends: whether it, or a child of its own, leaves an act whose outcome isn't known.
func TestHarnessChildSaysWhetherItLeavesAnActOpen(t *testing.T) {
	world := newTestActWorld(t)
	child := world.launch("helper")
	want := func(want bool, when string) {
		t.Helper()
		if leaves := world.keeper.(*harnessAgent).leavesActs(); leaves != want {
			t.Fatalf("%s: it says that it leaves an act open: %t", when, leaves)
		}
	}
	world.askOf(child, testActTo)
	want(false, "the mail went out")
	world.approval.effect.setAnswer(errors.New("the connection broke"))
	world.askOf(child, "bob@example.test")
	world.approval.effect.setAnswer(nil)
	want(true, "nobody knows whether the second one did")
	child.Close()
	want(true, "its child has closed since")
}

// A device wrote one more act of its child, a finished one, and was revoked, both after this app had last read the child's record. That act is
// asked about too before the question about the device ends.
func TestHarnessChildOfARevokedDeviceIsReadToItsEnd(t *testing.T) {
	world := newTestActWorld(t)
	deviceId, childRunId := world.approval.spend.phone, NewId()
	if err := world.keeper.(*harnessAgent).carryActs(t.Context(), []*harnessOpenAct{
		{id: childRunId, isChild: true, mayDoMore: true, deviceId: deviceId, began: time.UnixMilli(1000), evidence: testActAway}}); err != nil {
		t.Fatal(err)
	}
	world.setChildAway(childRunId, deviceId, true)
	isWritten := atomic.Bool{}
	world.keeper.Run().lease = &harnessSessionLease{claims: &harnessSessionClaims{isRevoked: func(id Id) bool {
		if id == deviceId && isWritten.CompareAndSwap(false, true) {
			world.childActs(childRunId, NewId(), testActTo, testActChildCall)
			world.childHears(childRunId, testActChildCall, false)
		}
		return id == deviceId
	}}}
	world.ask(testActTo)
	world.wantSent(0, "nobody has decided about the child's mail")
	world.wantAnswered(deviceId, testActDone, true)
	world.ask(testActTo)
	world.wantSent(2, "the person has decided")
}

// The keeper is closed while child is open, and another agent goes on with the session here.
func (self *testActWorld) succeed(child HarnessAgent) {
	self.t.Helper()
	self.keeper.Close()
	self.keeper = self.goOn("successor", child)
}

// An agent that goes on with the session here while child is open.
func (self *testActWorld) goOn(name string, child HarnessAgent) HarnessAgent {
	self.t.Helper()
	agent := self.agent(self.t, &HarnessAgentSpec{Name: name})
	if err := self.approval.runs.Create(self.t.Context(), &RunFile{RunId: agent.Run().Id(), Harness: HarnessRunHarnessName}); err != nil {
		self.t.Fatal(err)
	}
	successor, named := agent.(*harnessAgent), &harnessOpenAct{id: child.Run().Id(), isChild: true, began: time.UnixMilli(1000), evidence: testActNoResult}
	known := (&SessionContinue{harness: successor.harness}).childActs(self.t.Context(), named, nil, nil)
	if known.isRead || !known.mayDoMore {
		self.t.Fatalf("the child is here and at work, and this is known of it: %+v", known)
	}
	named.mayDoMore = known.mayDoMore
	if err := successor.carryActs(self.t.Context(), []*harnessOpenAct{named}); err != nil {
		self.t.Fatal(err)
	}
	return agent
}

// The session was forked while its child worked, and then the child sends a mail and closes with nothing left open. The agent that launched
// it heard so and sends the next one by itself; the fork heard nothing, and its person is asked, once.
func TestHarnessForkIsAskedAboutAChildThatClosed(t *testing.T) {
	world := newTestActWorld(t)
	child := world.launch("helper")
	fork := world.goOn("fork", child)
	world.askOf(child, testActTo)
	world.wantSent(1, "the child has a standing grant")
	child.Close()
	world.ask(testActTo)
	world.wantSent(2, "the child told the agent that launched it")
	world.wantNobodyAsked("the child told the agent that launched it")
	world.askOf(fork, testActTo)
	world.wantSent(2, "nobody told the fork of the mail that the child sent")
	world.letGo(world.wantAsked(testActDone, true), fork)
	world.askOf(fork, testActTo)
	world.wantSent(4, "the person has decided")
}

// The agent that went on hears nothing of what the child does just then either, and the child's own calls are no question to itself.
func TestHarnessChildHereIsAskedAboutWhatItDoesNow(t *testing.T) {
	world := newTestActWorld(t)
	child := world.launch("helper")
	// its first act is asked about where the agent that launched it can't name it any more, so it has done one
	world.askOf(child, "bob@example.test")
	world.succeed(child)
	sha256 := world.approval.mailAction(testActTo).PayloadSha256()
	looked := 0
	world.tool.setAfter(func() {
		looked += 1
		open, isOwn := world.keeper.(*harnessAgent).openActFor(t.Context(), SidecarActionMail, sha256[:])
		if open == nil || isOwn || open.evidence != testActNoResult || !bytes.Equal(open.sha256, sha256[:]) {
			t.Errorf("the mail is going out, and the successor is told %+v", open)
		}
		if open, _ := child.(*harnessAgent).openActFor(t.Context(), SidecarActionMail, sha256[:]); open != nil {
			t.Errorf("the child is told %+v of its own mail", open)
		}
	})
	world.askOf(child, testActTo)
	if looked != 1 {
		t.Fatalf("looked %d times, want once", looked)
	}
}

// Nothing here can read a child's record. Whatever the child did is asked about, and no answer of the person settles all of it.
func TestHarnessChildHereWithoutAReaderIsAskedAbout(t *testing.T) {
	world := newTestActWorld(t)
	child := world.launch("helper")
	world.askOf(child, testActTo)
	world.succeed(child)
	world.harness.runReader = nil
	for sent, recipient := range []string{testActTo, "bob@example.test"} {
		world.ask(recipient)
		world.wantSent(sent+1, "nobody has decided")
		requests := world.requests()
		if len(requests) != sent+1 {
			t.Fatalf("%d requests, want %d", len(requests), sent+1)
		}
		if earlier := approvalEarlierActOf(requests[sent].Request); earlier == nil || earlier.Evidence != testActNoResult || earlier.Same {
			t.Fatalf("the person is told %+v, want that something may have been done", earlier)
		}
		world.letGo(requests[sent], world.keeper)
	}
}

// The person is asked about what a child did that the agent which went on heard nothing of. The child itself knows it.
func TestHarnessChildHereKnowsWhatItDid(t *testing.T) {
	world := newTestActWorld(t)
	child := world.launch("helper")
	world.askOf(child, testActTo)
	world.succeed(child)
	world.ask("bob@example.test")
	world.wantSent(1, "nobody told the successor of the mail that the child sent")
	world.wantAsked(testActDone, false)
	world.askOf(child, testActTo)
	world.wantSent(2, "the child knows of its first mail")
	if count := len(world.requests()); count != 1 {
		t.Fatalf("%d requests in all, want 1", count)
	}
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
			world.succeed(child)
			world.ask("bob@example.test")
			world.wantSent(1, "nobody told the successor of the mail that the child sent")
			request := world.wantAsked(testActDone, false)
			world.letGo(request, world.keeper)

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
			if marks != 2 {
				t.Fatalf("%d marks name the child, want one before its act and one as it closed", marks)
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
	world.letGo(requests[0], child)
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
	if open := acts.atClose(); len(open) != 2 || open[0].id != unknown.id || open[1].id != cutOff.id || open[0].evidence != testActUncertain {
		t.Fatalf("%d acts are open: %+v", len(open), open)
	}
}
