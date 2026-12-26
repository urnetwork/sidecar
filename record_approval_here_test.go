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
	// what the next send puts into the log, nil for none, and why a send fails
	unsent     map[Id][]byte
	refuseSend error
}

func (self *testApprovalHereLog) sendFiled(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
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

// The world with a request filed for each recipient, its first poll over.
func newTestApprovalHereWorld(t *testing.T, recipients ...string) (*testApprovalHereWorld, []*StoredApprovalRequest) {
	t.Helper()
	world := &testApprovalHereWorld{testApprovalWorld: newTestApprovalWorld(t)}
	world.here = &testApprovalHereLog{testApprovalLog: world.log, asked: make(chan Id, 64), unsent: map[Id][]byte{}}
	world.args.Approvals = world.here
	requests := []*StoredApprovalRequest{}
	for _, recipient := range recipients {
		requests = append(requests, world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction(recipient)), nil)))
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		world.inbox.Run(ctx)
	}()
	world.stop = func() {
		cancel()
		<-done
	}
	t.Cleanup(world.stop)
	for range requests {
		world.awaitAsked()
	}
	return world, requests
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
	for end := time.Now().Add(30 * time.Second); self.status(approvalId) != want; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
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
		t.Run(name, func(t *testing.T) {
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
		})
	}
}

// A decision that isn't out yet is left to the polls, and one handed over after the inbox has closed to the next run.
func TestADecisionMadeHereWaitsWhereItCantBeRead(t *testing.T) {
	world, requests := newTestApprovalHereWorld(t, "a@example.com")
	approvalId := requests[0].ApprovalId()
	world.here.stateLock.Lock()
	world.here.refuseSend = errors.New("no network")
	world.here.stateLock.Unlock()
	world.here.file(approvalId, world.approve(requests[0]))
	world.inbox.decidedOnThisDevice(approvalId)
	if asked := world.awaitAsked(); asked != approvalId || world.status(approvalId) != ApprovalStatusPending {
		t.Fatalf("asked for %s, the approval is %s", asked, world.status(approvalId))
	}
	world.stop()
	world.here.stateLock.Lock()
	world.here.refuseSend = nil
	world.here.stateLock.Unlock()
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
