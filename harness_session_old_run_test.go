//go:build !ios_extension && !sidecar_http && !js

// The end of a run whose device was away when its session went on here (harness_session_old_run.go), over the real gate and its ledger.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A device whose session went on here from another one that was away, and that device's run as its entries reach the vault.
type testOldRunWorld struct {
	*testActWorld
	reader *harnessTestRunReader
	events *harnessEventLog
	// the run of the device that was away, and that device
	oldId    Id
	deviceId Id
	place    int
}

func newTestOldRunWorld(t *testing.T) *testOldRunWorld {
	t.Helper()
	acts := newTestActWorld(t)
	world := &testOldRunWorld{testActWorld: acts, reader: &harnessTestRunReader{journal: acts.journal}, oldId: NewId(),
		deviceId: acts.approval.spend.phone, events: harnessCollect(t, acts.keeper)}
	world.harness.runReader = world.reader
	return world
}

// The session goes on here, taking open over with the question about the device that was away.
func (self *testOldRunWorld) takeOver(open ...*harnessOpenAct) {
	self.t.Helper()
	away := &harnessOpenAct{id: NewId(), deviceId: self.deviceId, runId: self.oldId,
		evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY}
	agent := self.keeper.(*harnessAgent)
	if err := agent.carryActs(self.t.Context(), append(open, away)); err != nil {
		self.t.Fatal(err)
	}
	count, next := self.reader.followCount.Load(), self.clock.Now().Add(self.harness.settings.SessionClaimRenewAfter)
	agent.followAway()
	// what a test lets arrive after this arrives after the first look, or that one would read the old run's end and no other came
	evsTestAwait(self.t, "the first look at the old run", func() bool { return count < self.reader.followCount.Load() && self.clock.isAwaitedAt(next) })
}

func (self *testOldRunWorld) arrive(entry func(parentKey string, at time.Time) *HarnessPiEntry) {
	self.t.Helper()
	self.place += 1
	at := time.UnixMilli(int64(1000 * self.place))
	if err := self.journal.Journal(self.t.Context(), &HarnessJournalNode{RunId: self.oldId, AgentId: self.oldId, Entry: entry("leaf", at)}); err != nil {
		self.t.Fatal(err)
	}
}

// The old run's next mark reaches the vault.
func (self *testOldRunWorld) mark(mark *harnessActMark) {
	self.t.Helper()
	self.arrive(func(parentKey string, at time.Time) *HarnessPiEntry {
		mark.Run, mark.Agent = self.oldId, self.oldId
		entry, err := newHarnessActEntry(NewHarnessPiEntryId(), mark, parentKey, at)
		if err != nil {
			self.t.Fatal(err)
		}
		return entry
	})
}

// A mail that the old run sent, in call.
func (self *testOldRunWorld) began(sha256 []byte, callId string) {
	self.t.Helper()
	self.mark(&harnessActMark{Act: NewId(), State: harnessActBegun, Kind: uint32(SidecarActionMail), Sha256: sha256, Call: callId})
}

func (self *testOldRunWorld) result(callId string, isError bool) {
	self.t.Helper()
	self.arrive(func(parentKey string, at time.Time) *HarnessPiEntry {
		call := &harnessCallResult{toolCall: &HarnessPiToolCall{Id: callId, Name: "send_mail"}, text: "text", keep: true, isError: isError}
		return NewHarnessPiMessageEntry(NewHarnessPiEntryId(), parentKey, at, call.message(at.UnixMilli(), true))
	})
}

// The old run's last entry.
func (self *testOldRunWorld) end() {
	self.t.Helper()
	self.mark(&harnessActMark{Act: NewId(), State: harnessActMoved, Device: &self.approval.spend.laptop})
}

// This device looks at the old run once more.
func (self *testOldRunWorld) follow() {
	self.t.Helper()
	count := self.reader.followCount.Load()
	testAwaitSteps(self.t, "another look at the old run", self.clock, self.harness.settings.SessionClaimRenewAfter,
		func() bool { return count < self.reader.followCount.Load() })
}

func (self *testOldRunWorld) wantRequests(want int) {
	self.t.Helper()
	if requests := self.requests(); len(requests) != want {
		self.t.Fatalf("%d requests, want %d", len(requests), want)
	}
}

// The newest request, which names an act of the device that was away.
func (self *testOldRunWorld) wantNames(evidence protocol.ApprovalEarlierEvidence, isSame bool) *StoredApprovalRequest {
	self.t.Helper()
	requests := self.requests()
	last := requests[len(requests)-1]
	if earlier := approvalEarlierActOf(last.Request); earlier == nil || earlier.Evidence != evidence || earlier.Same != isSame || earlier.SidecarId != self.deviceId {
		self.t.Fatalf("the person is told %+v, want evidence %s, the same act %t", earlier, evidence, isSame)
	}
	return last
}

// The approval's card is closed, in state.
func (self *testOldRunWorld) awaitResolved(approvalId Id, state string) *HarnessEvent {
	self.t.Helper()
	guard := time.After(ScaledForTest(20 * time.Second))
	for {
		select {
		case event := <-self.events.events:
			if event.Type != HarnessEventApprovalResolved || event.fields.str("approvalId") != approvalId.String() {
				continue
			}
			if is := event.fields.str("state"); is != state {
				self.t.Fatalf("the request is %s, want %s", is, state)
			}
			return event
		case <-guard:
			self.t.Fatalf("the request's card stays open")
			return nil
		}
	}
}

// The agent's model has been told text.
func (self *testOldRunWorld) awaitHeard(text string) {
	self.t.Helper()
	evsTestAwait(self.t, "the agent hears: "+text, func() bool {
		return slices.ContainsFunc(self.router.made(), func(request *InferRequest) bool { return strings.Contains(harnessRequestText(request), text) })
	})
	self.idle()
}

// A request waits for the person as the old run's end arrives. It is judged again by what that run did last.
func TestSessionOldRunEndsWhileARequestWaits(t *testing.T) {
	const (
		isAway      = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
		isDone      = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE
		hasNoResult = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
		isUncertain = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
	)
	for _, c := range []struct {
		name string
		// what arrives of the old run after its session went on here, sha256 the waiting act's
		tail func(world *testOldRunWorld, sha256 []byte)
		// what the person is asked then, 0 for nothing
		evidence protocol.ApprovalEarlierEvidence
		isSame   bool
	}{
		{name: "nothing", tail: func(world *testOldRunWorld, sha256 []byte) {}},
		{name: "another mail", evidence: isDone, tail: func(world *testOldRunWorld, sha256 []byte) {
			world.began([]byte("another"), "old-1")
			world.result("old-1", false)
		}},
		{name: "the same mail without a result", evidence: hasNoResult, isSame: true, tail: func(world *testOldRunWorld, sha256 []byte) {
			world.began(sha256, "old-1")
		}},
		{name: "the same mail that ended with an error", evidence: isUncertain, isSame: true, tail: func(world *testOldRunWorld, sha256 []byte) {
			world.began(sha256, "old-1")
			world.result("old-1", true)
		}},
		{name: "a mark that doesn't read", evidence: hasNoResult, tail: func(world *testOldRunWorld, sha256 []byte) {
			world.mark(&harnessActMark{Act: NewId(), State: "a later version's"})
		}},
	} {
		func() {
			t.Log(c.name)
			world := newTestOldRunWorld(t)
			world.takeOver()
			world.ask(testActTo)
			world.wantRequests(1)
			first := world.wantNames(isAway, false)
			sha256 := first.Action.PayloadSha256()

			c.tail(world, sha256[:])
			world.follow()
			world.follow()
			world.wantSent(0, "the old run isn't over yet")
			world.wantRequests(1)

			world.router.script(harnessTextCall("I see."))
			world.end()
			world.follow()
			world.awaitResolved(first.ApprovalId(), HarnessApprovalOutdated)
			if c.evidence == 0 {
				evsTestAwait(t, "the standing grant counts again", func() bool { return world.sent() == 1 })
				world.wantRequests(1)
				// until then the mail that went out is an act without a result
				world.awaitHeard(testActResult)
			} else {
				world.awaitHeard("waits on a new approval that says so")
				world.wantRequests(2)
				world.wantSent(0, "nobody has decided")
				world.router.script(harnessTextCall("It went out."))
				world.approve(world.wantNames(c.evidence, c.isSame))
				evsTestAwait(t, "the approved mail goes out", func() bool { return world.sent() == 1 })
				world.awaitHeard(testActResult)
			}
			requestCount := len(world.requests())
			world.ask("carol@example.test")
			world.wantSent(2, "nothing is unknown any more")
			world.wantRequests(requestCount)
		}()
	}
}

// The old run did the very act that waits here: it isn't done again, the card says so, and what is asked for after that is a new act.
func TestSessionOldRunDidTheActThatWaits(t *testing.T) {
	world := newTestOldRunWorld(t)
	world.takeOver()
	world.ask(testActTo)
	first := world.requests()[0]
	sha256 := first.Action.PayloadSha256()
	world.began(sha256[:], "old-1")
	world.result("old-1", false)
	world.end()
	world.router.script(harnessTextCall("It was sent before."))
	world.follow()
	earlier := &ApprovalEarlierActView{}
	if event := world.awaitResolved(first.ApprovalId(), HarnessApprovalAlreadyDone); !event.fields.decode("earlier", earlier) ||
		earlier.SidecarId != world.deviceId || earlier.BeganMillis != 1000 {
		t.Fatalf("the card says %+v", earlier)
	}
	world.awaitHeard(ErrSessionActDone.Error())
	for _, request := range world.router.made() {
		if strings.Contains(harnessRequestText(request), world.deviceId.String()) {
			t.Fatal("the model reads which device it was")
		}
	}
	world.wantSent(0, "it was done already")
	world.ask(testActTo)
	world.wantSent(1, "a second mail, under the standing grant")
	world.wantRequests(1)
}

// The old run had a child that this session knew nothing open of. It acted while its device was away, and its acts are known once the old run
// is over: one with a result isn't done again, and one without is the person's to decide, also after a restart.
func TestSessionOldRunsChildActedMeanwhile(t *testing.T) {
	const hasNoResult = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	for _, c := range []struct {
		name                 string
		hasResult, isRestart bool
	}{{name: "with a result", hasResult: true}, {name: "without one"}, {name: "without one, and a restart", isRestart: true}} {
		func() {
			t.Log(c.name)
			world := newTestOldRunWorld(t)
			child := *world
			child.oldId = NewId()
			world.mark(&harnessActMark{Act: child.oldId, State: harnessActChild})
			world.takeOver()
			sha256 := world.approval.mailAction(testActTo).PayloadSha256()
			child.began(sha256[:], "child-1")
			if c.hasResult {
				child.result("child-1", false)
			}
			world.end()
			world.follow()
			evsTestAwait(t, "the old run's end", func() bool { return len(world.keeper.Run().openActs.awayActs()) == 0 })
			if c.isRestart {
				world.restart()
			}
			world.ask(testActTo)
			world.wantSent(0, "the child has done it, or may have")
			if c.hasResult {
				world.awaitHeard(ErrSessionActDone.Error())
				world.wantRequests(0)
				return
			}
			world.wantRequests(1)
			world.wantNames(hasNoResult, true)
		}()
	}
}

// The app was closed as the old run's end arrived. It reads the run from where it had left it, and the act is refused without a request.
func TestSessionOldRunEndsBeforeARestart(t *testing.T) {
	world := newTestOldRunWorld(t)
	world.takeOver()
	sha256 := world.approval.mailAction(testActTo).PayloadSha256()
	world.began(sha256[:], "old-1")
	world.result("old-1", false)
	world.end()
	world.restart()
	open := &world.keeper.Run().openActs
	evsTestAwait(t, "the old run's end", func() bool { return len(open.awayActs()) == 0 })
	world.ask(testActTo)
	world.awaitHeard(ErrSessionActDone.Error())
	world.wantSent(0, "it was done already")
	world.ask("carol@example.test")
	world.wantSent(1, "another mail")
	world.wantRequests(0)
}

// The person decided here on an act that the old run had left open. Its result arrives later and holds nothing up.
func TestSessionOldRunEndsAfterThePersonDecided(t *testing.T) {
	const hasNoResult = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	for _, hasDecided := range []bool{true, false} {
		func() {
			t.Log(map[bool]string{true: "decided", false: "not asked yet"}[hasDecided])
			world := newTestOldRunWorld(t)
			action := world.approval.mailAction(testActTo)
			sha256 := action.PayloadSha256()
			world.takeOver(&harnessOpenAct{id: NewId(), kind: SidecarActionMail, sha256: sha256[:], call: "old-1", deviceId: world.deviceId,
				runId: world.oldId, began: time.UnixMilli(1), evidence: hasNoResult})
			if hasDecided {
				world.ask(testActTo)
				world.router.script(harnessTextCall("It went out."))
				world.approve(world.wantNames(hasNoResult, true))
				evsTestAwait(t, "the approved mail goes out", func() bool { return world.sent() == 1 })
				world.awaitHeard(testActResult)
			}
			world.result("old-1", false)
			world.end()
			world.follow()
			open := &world.keeper.Run().openActs
			evsTestAwait(t, "the old run's end", func() bool { return len(open.awayActs()) == 0 })
			sent, requestCount := world.sent(), len(world.requests())
			world.ask(testActTo)
			if hasDecided {
				world.wantSent(sent+1, "a new act, under the standing grant")
			} else {
				world.awaitHeard(ErrSessionActDone.Error())
				world.wantSent(sent, "the old run did it")
			}
			world.wantRequests(requestCount)
		}()
	}
}

// A device that is revoked never sends its run's end. The waiting request ends all the same.
func TestSessionOldRunOfARevokedDevice(t *testing.T) {
	world := newTestOldRunWorld(t)
	var isRevoked atomic.Bool
	world.keeper.Run().lease = &harnessSessionLease{claims: &harnessSessionClaims{isRevoked: func(deviceId Id) bool {
		return deviceId == world.deviceId && isRevoked.Load()
	}}}
	world.takeOver()
	world.ask(testActTo)
	first := world.requests()[0]
	world.follow()
	world.wantSent(0, "nobody has decided")
	isRevoked.Store(true)
	world.router.script(harnessTextCall("It went out."))
	testAwaitSteps(t, "the standing grant counts again", world.clock, world.harness.settings.SessionClaimRenewAfter,
		func() bool { return world.sent() == 1 })
	world.awaitResolved(first.ApprovalId(), HarnessApprovalOutdated)
	world.wantRequests(1)
}

// A call that can't park waits in place, and is judged again too.
func TestSessionOldRunEndsWhileACallHoldsItsAgent(t *testing.T) {
	world := newTestOldRunWorld(t)
	world.takeOver()
	ended := make(chan error, 1)
	request := &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: world.approval.mailAction(testActTo), PolicyRisk: SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal, Summary: "send the mail", Effect: world.tool}
	go func() {
		_, err := world.keeper.Run().Authorize(context.WithoutCancel(t.Context()), request)
		ended <- err
	}()
	evsTestAwait(t, "the request", func() bool { return len(world.requests()) == 1 })
	sha256 := request.Action.PayloadSha256()
	world.began(sha256[:], "old-1")
	world.result("old-1", false)
	world.end()
	world.follow()
	select {
	case err := <-ended:
		done := &SessionActDoneError{}
		if !errors.Is(err, ErrSessionActDone) || !errors.As(err, &done) || done.Device != world.deviceId {
			t.Fatal("the call ended with", err)
		}
	case <-time.After(ScaledForTest(20 * time.Second)):
		t.Fatal("the call waits still")
	}
	world.wantSent(0, "it was done already")
}
