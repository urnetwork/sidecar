//go:build !ios_extension

package sidecar

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The approval world's log as this device files into it: an answer waits here until it is sent, and each question of the
// inbox is told.
type testApprovalHereLog struct {
	*testApprovalLog
	asked chan Id
	// what the next send puts into the log, nil for none, why a send fails, and how many were asked for
	unsent     map[Id][]byte
	refuseSend error
	sendCount  int
}

func (self *testApprovalHereLog) sendFiled(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sendCount += 1
	if self.refuseSend != nil {
		return self.refuseSend
	}
	for approvalId, storedSigned := range self.unsent {
		self.approvalIdDecisions[approvalId] = storedSigned
	}
	self.unsent = map[Id][]byte{}
	return nil
}

func (self *testApprovalHereLog) Decision(ctx context.Context, approvalId Id) (*StoredApprovalDecision, error) {
	decision, err := self.testApprovalLog.Decision(ctx, approvalId)
	self.asked <- approvalId
	return decision, err
}

func (self *testApprovalHereLog) setRefuseSend(refuseSend error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refuseSend = refuseSend
}

func (self *testApprovalHereLog) sends() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.sendCount
}

func (self *testApprovalHereLog) file(approvalId Id, storedSigned []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unsent[approvalId] = storedSigned
}

// An approval world whose inbox runs, on a clock no poll ever comes due on: what is read after the first poll was handed
// over.
type testApprovalHereWorld struct {
	*testApprovalWorld
	here *testApprovalHereLog
	// ends the inbox's run and waits for it
	stop func()
}

// The clock of an inbox whose polls the test lets come due: each wait is told as it is armed.
type testApprovalPollClock struct {
	*recordTestClock
	armed chan testApprovalPollWait
}

type testApprovalPollWait struct {
	timeout time.Duration
	due     chan time.Time
}

func (self *testApprovalPollClock) After(timeout time.Duration) <-chan time.Time {
	wait := testApprovalPollWait{timeout: timeout, due: make(chan time.Time, 1)}
	self.armed <- wait
	return wait.due
}

// Ends wait: its time has passed on the clock then, as it has where a wait comes due by itself.
func (self *testApprovalPollClock) comeDue(wait testApprovalPollWait) {
	self.advance(wait.timeout)
	wait.due <- self.Now()
}

// The world with a request filed for each recipient, its start's two polls over.
func newTestApprovalHereWorld(t *testing.T, recipients ...string) (*testApprovalHereWorld, []*StoredApprovalRequest) {
	t.Helper()
	world := &testApprovalHereWorld{testApprovalWorld: newTestApprovalWorld(t)}
	world.here = &testApprovalHereLog{testApprovalLog: world.log, asked: make(chan Id, 64), unsent: map[Id][]byte{}}
	world.args.Approvals = world.here
	requests := []*StoredApprovalRequest{}
	for _, recipient := range recipients {
		requests = append(requests, world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction(recipient)), nil)))
	}
	world.run()
	for range 2 * len(requests) {
		world.awaitAsked()
	}
	return world, requests
}

// Runs the inbox, until stop.
func (self *testApprovalHereWorld) run() {
	ctx, cancel := context.WithCancel(self.t.Context())
	done := make(chan struct{})
	inbox := self.inbox
	go func() {
		defer close(done)
		inbox.Run(ctx)
	}()
	self.stop = func() {
		cancel()
		<-done
	}
	self.t.Cleanup(self.stop)
}

// Starts the app again: what this device filed and didn't send is in its journal as before.
func (self *testApprovalHereWorld) restart() *testApprovalPollClock {
	self.t.Helper()
	self.stop()
	self.open()
	clock := &testApprovalPollClock{recordTestClock: self.clock, armed: make(chan testApprovalPollWait, 16)}
	self.args.Approvals, self.args.Clock = self.here, clock
	self.run()
	return clock
}

func (self *testApprovalHereWorld) awaitArmed(clock *testApprovalPollClock) testApprovalPollWait {
	self.t.Helper()
	select {
	case wait := <-clock.armed:
		return wait
	case <-time.After(30 * time.Second):
		self.t.Fatal("the inbox armed no poll")
		return testApprovalPollWait{}
	}
}

func (self *testApprovalHereWorld) awaitAsked() Id {
	self.t.Helper()
	select {
	case approvalId := <-self.here.asked:
		return approvalId
	case <-time.After(30 * time.Second):
		self.t.Fatal("the inbox read nothing")
		return Id{}
	}
}

func (self *testApprovalHereWorld) awaitStatus(approvalId Id, want ApprovalStatusState) {
	self.t.Helper()
	changed := make(chan struct{}, 1)
	defer self.inbox.AddUpdateCallback(func(Id) {
		select {
		case changed <- struct{}{}:
		default:
		}
	})()
	deadline := time.After(30 * time.Second)
	for self.status(approvalId) != want {
		select {
		case <-changed:
		case <-deadline:
			self.t.Fatalf("approval %s is %s, not %s", approvalId, self.status(approvalId), want)
		}
	}
}

// Every question the inbox has asked and not been heard on, once nothing more comes: a further approval handed over is
// read after everything before it.
func (self *testApprovalHereWorld) askedBefore(last Id) []Id {
	self.t.Helper()
	self.inbox.decidedOnThisDevice(last)
	asked := []Id{}
	for {
		approvalId := self.awaitAsked()
		if approvalId == last {
			return asked
		}
		asked = append(asked, approvalId)
	}
}

// What this device's own approver filed counts at once, with no poll due: a yes lets the action go once, a no refuses it,
// and two handed over at the same moment are both read.
func TestADecisionMadeHereIsReadAtOnce(t *testing.T) {
	world, requests := newTestApprovalHereWorld(t, "a@example.com", "b@example.com")
	approved, denied := requests[0].ApprovalId(), requests[1].ApprovalId()
	world.here.file(approved, world.approve(requests[0]))
	world.here.file(denied, world.decision(requests[1], world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0))
	start := make(chan struct{})
	for _, approvalId := range []Id{approved, denied} {
		go func() {
			<-start
			world.inbox.decidedOnThisDevice(approvalId)
		}()
	}
	close(start)
	world.awaitStatus(approved, ApprovalStatusApproved)
	world.awaitStatus(denied, ApprovalStatusDenied)
	action := world.action(world.mailAction("a@example.com"))
	if err := world.gate.Authorize(t.Context(), action, nil); err != nil || action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
		t.Fatalf("approved: %v, %+v", err, action.Outcome)
	}
	if err := world.gate.Authorize(t.Context(), world.action(world.mailAction("b@example.com")), nil); !errors.Is(err, ErrApprovalDenied) {
		t.Fatalf("denied: %v", err)
	}
	// spent and denied requests, and one that is another device's, are read no more
	for _, approvalId := range []Id{approved, denied, NewId()} {
		world.inbox.decidedOnThisDevice(approvalId)
	}
	last := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("c@example.com")), nil)).ApprovalId()
	for len(world.here.asked) != 0 {
		<-world.here.asked
	}
	if asked := world.askedBefore(last); len(asked) != 0 {
		t.Fatalf("read again: %v", asked)
	}
	if runCount, effectCount := world.effect.counts(); runCount != 1 || effectCount != 1 {
		t.Fatalf("%d runs, %d effects", runCount, effectCount)
	}
}

// Handed over, a decision still has to be the request's own and its approver's: one that names another approval, one with
// a wrong signature, one that a stranger signed and one for a request that has expired let nothing go.
func TestADecisionMadeHereIsCheckedAsEver(t *testing.T) {
	forged := func(world *testApprovalHereWorld, request *StoredApprovalRequest, change func(signed *bridge.Signed)) []byte {
		world.t.Helper()
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(world.approve(request), signed); err != nil {
			world.t.Fatal(err)
		}
		change(signed)
		stored, err := proto.Marshal(signed)
		if err != nil {
			world.t.Fatal(err)
		}
		return stored
	}
	for name, decided := range map[string]func(world *testApprovalHereWorld, requests []*StoredApprovalRequest) []byte{
		"another approval": func(world *testApprovalHereWorld, requests []*StoredApprovalRequest) []byte {
			return world.approve(requests[1])
		},
		"a wrong signature": func(world *testApprovalHereWorld, requests []*StoredApprovalRequest) []byte {
			return forged(world, requests[0], func(signed *bridge.Signed) { signed.Signature[0] ^= 1 })
		},
		"a stranger's": func(world *testApprovalHereWorld, requests []*StoredApprovalRequest) []byte {
			return forged(world, requests[0], func(signed *bridge.Signed) {
				_, key, err := ed25519.GenerateKey(nil)
				if err != nil {
					world.t.Fatal(err)
				}
				signed.Signature = testRecordSigningKey(key).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, signed.Body)
			})
		},
		"an expired request's": func(world *testApprovalHereWorld, requests []*StoredApprovalRequest) []byte {
			world.clock.advance(time.UnixMilli(requests[0].Request.GetNotAfterMillis()).Sub(world.clock.Now()) + time.Second)
			return world.approve(requests[0])
		},
	} {
		t.Log(name)
		world, requests := newTestApprovalHereWorld(t, "a@example.com", "b@example.com")
		first := requests[0].ApprovalId()
		world.here.file(first, decided(world, requests))
		world.inbox.decidedOnThisDevice(first)
		if world.status(first) != ApprovalStatusExpired && world.awaitAsked() != first {
			t.Fatal("the inbox read another approval")
		}
		last := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("c@example.com")), nil)).ApprovalId()
		world.askedBefore(last)
		if status := world.status(first); status != ApprovalStatusPending && status != ApprovalStatusExpired {
			t.Fatalf("the approval is %s", status)
		}
		if err := world.gate.Authorize(t.Context(), world.action(world.mailAction("a@example.com")), nil); err == nil {
			t.Fatal("the action went")
		}
		if runCount, _ := world.effect.counts(); runCount != 0 || len(world.state(first).Decisions) != 0 {
			t.Fatalf("%d runs, %d decisions kept", runCount, len(world.state(first).Decisions))
		}
	}
}

// A decision that isn't out yet is left to the polls, and one handed over after the inbox has closed to the next run.
func TestADecisionMadeHereWaitsWhereItCantBeRead(t *testing.T) {
	world, requests := newTestApprovalHereWorld(t, "a@example.com")
	approvalId := requests[0].ApprovalId()
	world.here.setRefuseSend(errors.New("no network"))
	world.here.file(approvalId, world.approve(requests[0]))
	world.inbox.decidedOnThisDevice(approvalId)
	if asked := world.awaitAsked(); asked != approvalId || world.status(approvalId) != ApprovalStatusPending {
		t.Fatalf("asked for %s, the approval is %s", asked, world.status(approvalId))
	}
	world.stop()
	world.here.setRefuseSend(nil)
	world.inbox.decidedOnThisDevice(approvalId)
	if status := world.status(approvalId); status != ApprovalStatusPending || len(world.here.asked) != 0 {
		t.Fatalf("a closed inbox read it: %s", status)
	}
	if err := world.here.sendFiled(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := world.inbox.Poll(t.Context()); err != nil || world.status(approvalId) != ApprovalStatusApproved {
		t.Fatalf("the next poll: %v, %s", err, world.status(approvalId))
	}
}

// The person decides and closes the app at once, so their yes is only in this device's journal. Opened again, the app
// finds it as soon as the journal is out, before any wait; where that takes longer, by one of the start's polls at 1, 2,
// 4, 8 and 16 s, after which they come each half minute as ever.
func TestADecisionLeftInTheJournalIsFoundAtTheNextStart(t *testing.T) {
	world, requests := newTestApprovalHereWorld(t, "a@example.com")
	approvalId := requests[0].ApprovalId()
	offline := errors.New("no network")
	world.here.setRefuseSend(offline)
	world.here.file(approvalId, world.approve(requests[0]))
	clock := world.restart()
	for i, want := range []time.Duration{1, 1, 2, 4, 8, 30, 30} {
		wait := world.awaitArmed(clock)
		if wait.timeout != want*time.Second || world.status(approvalId) != ApprovalStatusPending {
			t.Fatalf("wait %d is %s, the approval is %s", i, wait.timeout, world.status(approvalId))
		}
		clock.comeDue(wait)
	}
	// the journal goes out by itself after the first of the start's waits
	clock = world.restart()
	wait := world.awaitArmed(clock)
	world.here.setRefuseSend(nil)
	if err := world.here.sendFiled(t.Context()); err != nil || wait.timeout != time.Second || world.status(approvalId) != ApprovalStatusPending {
		t.Fatalf("%v, a wait of %s, the approval is %s", err, wait.timeout, world.status(approvalId))
	}
	clock.comeDue(wait)
	world.awaitStatus(approvalId, ApprovalStatusApproved)

	// and here with the start's own send, no wait over
	world, requests = newTestApprovalHereWorld(t, "a@example.com")
	approvalId = requests[0].ApprovalId()
	world.here.setRefuseSend(offline)
	world.here.file(approvalId, world.approve(requests[0]))
	world.stop()
	world.here.setRefuseSend(nil)
	clock = world.restart()
	if wait := world.awaitArmed(clock); wait.timeout != 30*time.Second || world.status(approvalId) != ApprovalStatusApproved {
		t.Fatalf("the first wait is %s, the approval is %s", wait.timeout, world.status(approvalId))
	}
	action := world.action(world.mailAction("a@example.com"))
	if err := world.gate.Authorize(t.Context(), action, nil); err != nil || action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
		t.Fatalf("approved: %v, %+v", err, action.Outcome)
	}
}

// A device on which no request waits sends nothing and asks nobody at its start, nor sooner than each half minute.
func TestAStartWithNothingWaitingAsksNobody(t *testing.T) {
	world, _ := newTestApprovalHereWorld(t)
	clock := world.restart()
	for range 3 {
		wait := world.awaitArmed(clock)
		if wait.timeout != 30*time.Second {
			t.Fatalf("a wait of %s", wait.timeout)
		}
		clock.comeDue(wait)
	}
	world.awaitArmed(clock)
	if len(world.here.asked) != 0 || world.here.sends() != 0 {
		t.Fatalf("%d questions, %d sends", len(world.here.asked), world.here.sends())
	}
}

// An approver whose filing fails in the middle, for the hand-over below.
type testApproverRefusingLog struct {
	*testApproverLog
	refuses atomic.Bool
}

func (self *testApproverRefusingLog) FileDecision(ctx context.Context, logId Id, storedSigned []byte, runId *Id) (*RecordEntryRef, error) {
	if self.refuses.Load() {
		return nil, ErrRecordStreamsUnavailable
	}
	return self.testApproverLog.FileDecision(ctx, logId, storedSigned, runId)
}

// The approver hands this device's gate the id of what it filed, an approval or a denial, and nothing where it filed
// nothing, where the request is another device's, or where no gate stands.
func TestAnApproverTellsItsOwnGateWhatItDecided(t *testing.T) {
	world, own := newTestApproverWorld(t), newTestApprovalWorld(t)
	log := &testApproverRefusingLog{testApproverLog: world.log}
	approver := NewApprovalApprover(world.sidecar, log)
	put := func(address string, here bool) *StoredApprovalRequest {
		request := world.put(world.requesterId, testApproverDnsSet(t, address), "")
		if here {
			own.inbox.index(&approvalIndexed{request: request, filed: true})
		}
		return request
	}
	decide := func(request *StoredApprovalRequest, decision string) error {
		return approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: decision, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil)
	}
	told := func() []Id {
		own.inbox.stateLock.Lock()
		defer own.inbox.stateLock.Unlock()
		approvalIds := []Id{}
		for approvalId := range own.inbox.decidedHere {
			approvalIds = append(approvalIds, approvalId)
		}
		slices.SortFunc(approvalIds, Id.Cmp)
		clear(own.inbox.decidedHere)
		return approvalIds
	}
	// the two worlds' clocks differ, and a request that is over is nobody's to read
	own.clock.advance(world.sidecar.clock.Now().Sub(own.clock.Now()))
	if err := decide(put("198.51.100.1", true), SidecarDecisionApprove); err != nil || len(told()) != 0 {
		t.Fatalf("with no gate: %v", err)
	}
	remove := world.sidecar.installGate(own.gate, false)
	defer remove()
	yes, no, elsewhere, unfiled := put("198.51.100.2", true), put("198.51.100.3", true), put("198.51.100.4", false), put("198.51.100.5", true)
	for request, decision := range map[*StoredApprovalRequest]string{yes: SidecarDecisionApprove, no: SidecarDecisionDeny, elsewhere: SidecarDecisionApprove} {
		if err := decide(request, decision); err != nil {
			t.Fatal(err)
		}
	}
	log.refuses.Store(true)
	if err := decide(unfiled, SidecarDecisionApprove); !errors.Is(err, ErrRecordStreamsUnavailable) {
		t.Fatalf("a filing that fails: %v", err)
	}
	want := []Id{yes.ApprovalId(), no.ApprovalId()}
	slices.SortFunc(want, Id.Cmp)
	if got := told(); !slices.Equal(got, want) {
		t.Fatalf("told %v, not %v", got, want)
	}
}
