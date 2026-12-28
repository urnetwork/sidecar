//go:build !ios_extension

// A request its requester took back (record_approval_withdraw.go): a decision that comes afterwards, from this device
// or another, spends nothing, not even for the same action asked again, nor after a restart; a template approved
// afterwards covers nothing; the approvers hear of a person's withdrawal once; and a withdrawal and a decision at the
// same moment leave either one use that was reserved before it, or none. The same where another of the person's devices
// takes it back.

package sidecar

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The member's approval of request for uses, from the phone or, by presence, from the requesting device itself.
func (self *testApprovalWorld) approveOn(request *StoredApprovalRequest, here bool, uses uint32) []byte {
	self.t.Helper()
	if !here {
		return self.decision(request, self.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
			protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, uses)
	}
	requestSha256, payloadSha256 := request.Sha256(), request.Action.PayloadSha256()
	stored, err := proto.Marshal(self.spend.presenceSigned(self.t, self.spend.laptop, &protocol.ApprovalDecision{
		ApprovalId: request.Request.GetApprovalId(), RequestSha256: requestSha256[:], PayloadSha256: payloadSha256[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: uses,
		NotAfterMillis: request.Request.GetNotAfterMillis(), ApproverMemberId: self.spend.member.Bytes(),
		Channel:            uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE),
		RequesterSidecarId: request.Request.GetRequesterSidecarId(), AuthPin: self.spend.pin, Version: 1,
	}))
	if err != nil {
		self.t.Fatal(err)
	}
	return stored
}

func TestWithdrawnRequestSpendsNothing(t *testing.T) {
	for _, here := range []bool{true, false} {
		for _, restart := range []bool{true, false} {
			world := newTestApprovalWorld(t)
			stored := world.mailAction("someone@example.com")
			request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
			other := world.action(stored)
			otherAgent := testConfigId("approval world other agent")
			other.AgentId = &otherAgent
			otherRequest := world.pendingRequest(world.gate.Authorize(t.Context(), other, nil))

			if err := world.inbox.WithdrawRun(world.runId, world.agentId, true); err != nil {
				t.Fatal(err)
			}
			if restart {
				world.open()
			}
			decision := world.approveOn(request, here, 1)
			if _, err := world.inbox.Receive(t.Context(), decision); err != nil {
				t.Fatal(err)
			}
			if got := world.status(request.ApprovalId()); got != ApprovalStatusCancelled {
				t.Errorf("here %t: approved after its withdrawal, the request is %s", here, got)
			}
			// presented itself, or found for the same action: neither spends it
			presented := &bridge.Signed{}
			if err := proto.Unmarshal(decision, presented); err != nil {
				t.Fatal(err)
			}
			if err := world.gate.Authorize(t.Context(), world.action(stored), presented); !errors.Is(err, ErrApprovalCancelled) {
				t.Errorf("here %t, restart %t: the decision presented itself: %v", here, restart, err)
			}
			signed := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
			if signed.ApprovalId() == request.ApprovalId() {
				t.Errorf("here %t, restart %t: the withdrawn request answered the next call", here, restart)
			}
			if _, effects := world.effect.counts(); effects != 0 || len(world.state(request.ApprovalId()).Reserves) != 0 {
				t.Fatalf("here %t, restart %t: a withdrawn request ran %d effects", here, restart, effects)
			}
			if got := world.status(otherRequest.ApprovalId()); got != ApprovalStatusPending {
				t.Errorf("another agent's request is %s", got)
			}
			// asked anew and approved, it runs once
			if _, err := world.inbox.Receive(t.Context(), world.approveOn(signed, here, 1)); err != nil {
				t.Fatal(err)
			}
			if err := world.gate.Authorize(t.Context(), world.action(stored), nil); err != nil {
				t.Fatal(err)
			}
			if _, effects := world.effect.counts(); effects != 1 {
				t.Errorf("asked anew, %d effects", effects)
			}
		}
	}
}

// A template approved after its withdrawal leaves no standing permission; one approved but never used goes with the
// stop too, and one in use stays as the person approved it.
func TestWithdrawnTemplateCoversNothing(t *testing.T) {
	world := newTestApprovalWorld(t)
	template := world.mailTemplate("a@example.com", "b@example.com")
	asked := world.action(template)
	asked.Uses = 5
	request, err := world.router.FindOrFile(t.Context(), asked)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.inbox.WithdrawRun(world.runId, world.agentId, true); err != nil {
		t.Fatal(err)
	}
	if _, err := world.inbox.Receive(t.Context(), world.approveOn(request, false, 5)); err != nil {
		t.Fatal(err)
	}
	covered := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("a@example.com")), nil))
	if covered.ApprovalId() == request.ApprovalId() {
		t.Error("a template approved after its withdrawal still answers")
	}

	unused, _ := world.approvedTemplate(template, 4)
	if err := world.inbox.WithdrawRun(world.runId, world.agentId, true); err != nil {
		t.Fatal(err)
	}
	if got := world.status(unused.ApprovalId()); got != ApprovalStatusCancelled {
		t.Errorf("approved and never used, the template is %s", got)
	}

	used, _ := world.approvedTemplate(template, 3)
	if err := world.gate.Authorize(t.Context(), world.action(world.mailAction("a@example.com")), nil); err != nil {
		t.Fatal(err)
	}
	if err := world.inbox.WithdrawRun(world.runId, world.agentId, true); err != nil {
		t.Fatal(err)
	}
	if got := world.status(used.ApprovalId()); got != ApprovalStatusApproved {
		t.Errorf("in use, the template is %s", got)
	}
	if _, effects := world.effect.counts(); effects != 1 {
		t.Errorf("%d effects", effects)
	}
}

// The approvers hear of a person's withdrawal once, also where the log takes it only later or the app was started
// again in between, and of a program's that nobody waits for the request.
func TestWithdrawalIsToldOnce(t *testing.T) {
	world := newTestApprovalWorld(t)
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("a@example.com")), nil))
	world.log.stateLock.Lock()
	world.log.refuseWithdrawal = errors.New("away")
	world.log.stateLock.Unlock()
	if err := world.inbox.Withdraw(world.runId, world.agentId, request.ApprovalId(), true); err != nil {
		t.Fatal(err)
	}
	if err := world.inbox.Poll(t.Context()); err == nil {
		t.Error("a withdrawal the log refused went unsaid")
	}
	world.open()
	world.log.stateLock.Lock()
	world.log.refuseWithdrawal = nil
	world.log.stateLock.Unlock()
	for range 2 {
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.open()
	}
	retired := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("b@example.com")), nil))
	if err := world.inbox.WithdrawRun(world.runId, world.agentId, false); err != nil {
		t.Fatal(err)
	}
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := world.status(retired.ApprovalId()); got != ApprovalStatusCancelled {
		t.Errorf("retired here, the request is %s", got)
	}
	if told := world.log.withdrawnIds(); !slices.Equal(told, []Id{request.ApprovalId()}) {
		t.Errorf("told of %v, want %s once", told, request.ApprovalId())
	}
	if told := world.log.retiredIds(); !slices.Equal(told, []Id{retired.ApprovalId()}) {
		t.Errorf("told that nobody waits for %v, want %s", told, retired.ApprovalId())
	}
	// a decision a person made is no longer the requester's to take back
	denied := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("c@example.com")), nil))
	if _, err := world.inbox.Receive(t.Context(), world.decision(denied, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
		protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)); err != nil {
		t.Fatal(err)
	}
	if err := world.inbox.WithdrawRun(world.runId, world.agentId, true); err != nil {
		t.Fatal(err)
	}
	if got := world.status(denied.ApprovalId()); got != ApprovalStatusDenied {
		t.Errorf("denied, then withdrawn, the request is %s", got)
	}
}

// That nobody waits for a request is told once, also where the log takes it only later or the app was started again in
// between. One that was answered before stands as it was answered: nothing is told of it.
func TestRetiredIsToldOnceAndNotOfAnAnsweredOne(t *testing.T) {
	world := newTestApprovalWorld(t)
	retired := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("a@example.com")), nil))
	approved := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("b@example.com")), nil))
	if _, err := world.inbox.Receive(t.Context(), world.approveOn(approved, false, 1)); err != nil {
		t.Fatal(err)
	}
	world.log.stateLock.Lock()
	world.log.refuseWithdrawal = errors.New("away")
	world.log.stateLock.Unlock()
	if err := world.inbox.WithdrawRun(world.runId, world.agentId, false); err != nil {
		t.Fatal(err)
	}
	if err := world.inbox.Poll(t.Context()); err == nil {
		t.Error("what the log refused went unsaid")
	}
	world.open()
	world.log.stateLock.Lock()
	world.log.refuseWithdrawal = nil
	world.log.stateLock.Unlock()
	for range 2 {
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.open()
	}
	if told := world.log.retiredIds(); !slices.Equal(told, []Id{retired.ApprovalId()}) {
		t.Errorf("told of %v, want %s once and not %s", told, retired.ApprovalId(), approved.ApprovalId())
	}
	if told := world.log.withdrawnIds(); len(told) != 0 {
		t.Errorf("a program's end cancelled %v", told)
	}
}

// A stop and the use of an approval at the same moment: one use reserved before it, or none ever.
func TestWithdrawalAgainstAUse(t *testing.T) {
	ran, stopped := 0, 0
	for range 60 {
		world := newTestApprovalWorld(t)
		stored := world.mailAction("someone@example.com")
		request := world.approved(stored)
		var group sync.WaitGroup
		start := make(chan struct{})
		var spendErr, withdrawErr error
		group.Go(func() { <-start; spendErr = world.gate.Authorize(t.Context(), world.action(stored), nil) })
		group.Go(func() { <-start; withdrawErr = world.inbox.WithdrawRun(world.runId, world.agentId, true) })
		close(start)
		group.Wait()
		if withdrawErr != nil {
			t.Fatal(withdrawErr)
		}
		_, effects := world.effect.counts()
		reserves := len(world.state(request.ApprovalId()).Reserves)
		cancelled := world.state(request.ApprovalId()).Cancel != nil
		if effects != reserves || cancelled == (effects == 1) || (spendErr == nil) != (effects == 1) {
			t.Fatalf("%d effects, %d uses, cancelled %t: %v", effects, reserves, cancelled, spendErr)
		}
		if effects == 1 {
			ran += 1
		} else {
			stopped += 1
		}
	}
	t.Logf("%d ran, %d stopped", ran, stopped)
}

// Another device of the person's takes the request back, and both its cancel and an approval wait in the log when the
// asking device is back: whichever was filed first, nothing runs, and the same action is refused as after any cancel of
// the person's (TestCancelOfAWaitingRequestRefuses) until that device reads that they dropped it, and is asked anew from
// then on. A cancel by someone else's device counts for nothing. One that comes after the action ran leaves what was done.
func TestWithdrawnElsewhereBeforeTheDecisionIsTakenUp(t *testing.T) {
	for _, test := range []struct {
		name        string
		cancelFirst bool
		colleague   bool
		ran         bool
	}{{name: "approved, then taken back"}, {name: "taken back, then approved", cancelFirst: true}, {name: "a colleague's cancel", colleague: true}, {name: "ran, then taken back", ran: true}} {
		t.Log(test.name)
		func() {
			world := newTestApprovalWorld(t)
			stored := world.mailAction("someone@example.com")
			request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
			approvalId := request.ApprovalId()
			signer := world.spend.phone
			if test.colleague {
				signer = world.spend.otherDevice
			}
			world.log.putDecision(approvalId, world.approveOn(request, false, 1))
			if test.ran {
				if err := world.inbox.Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := world.gate.Authorize(t.Context(), world.action(stored), nil); err != nil {
					t.Fatal(err)
				}
			}
			world.log.putCancel(t, approvalId, world.signedCancel(signer, approvalId), test.cancelFirst)
			notified := 0
			defer world.inbox.AddUpdateCallback(func(updated Id) {
				if updated == approvalId {
					notified += 1
				}
			})()
			for range 2 {
				if err := world.inbox.Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			want, effects, again := ApprovalStatusCancelled, 0, false
			switch {
			case test.colleague:
				want, effects, again = ApprovalStatusApproved, 1, true
			case test.ran:
				// the same action once more is the retry of one that ran: it answers what that did, and does nothing
				want, effects, again = ApprovalStatusSpent, 1, true
			}
			if got := world.status(approvalId); got != want || !test.ran && notified != 1 {
				t.Fatalf("the request is %s and not %s, told %d times", got, want, notified)
			}
			err := world.gate.Authorize(t.Context(), world.action(stored), nil)
			if again != (err == nil) {
				t.Fatalf("the same action again: %v", err)
			}
			if _, did := world.effect.counts(); did != effects {
				t.Fatalf("%d effects and not %d", did, effects)
			}
			if !again {
				if !errors.Is(err, ErrApprovalCancelled) || world.log.filedCount() != 1 {
					t.Fatalf("before the Drop is read, with %d requests filed: %v", world.log.filedCount(), err)
				}
				if err := world.inbox.Withdraw(world.runId, world.agentId, approvalId, true); err != nil {
					t.Fatal(err)
				}
				if second := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil)); second.ApprovalId() == approvalId {
					t.Fatal("the same action waits on the request that was taken back")
				}
			}
		}()
	}
}

// Puts an approver's cancel in the log, as its device files it, before the decision there or after it.
func (self *testApprovalLog) putCancel(t *testing.T, approvalId Id, cancel *bridge.Signed, first bool) {
	t.Helper()
	storedSigned, err := proto.Marshal(cancel)
	if err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.approvalIdCancels[approvalId] = storedSigned
	self.approvalIdCancelled[approvalId] = first
}

// A device of the member's takes back what another of their devices asked for, by its own key and only once it is told
// to: the requests that were named, and of them those which that device's agent asked for in that run. Never a
// colleague's, never one that ran out, and never by anything but the person's own press.
func TestWithdrawAskedOnAnotherDevice(t *testing.T) {
	world := newTestApproverWorld(t)
	colleagueId, colleague := NewId(), NewId()
	world.authority.stateLock.Lock()
	world.authority.sidecars[world.requesterId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: world.requesterId.Bytes(), MemberId: world.memberId.Bytes()}, MemberId: world.memberId}
	world.authority.sidecars[colleagueId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: colleagueId.Bytes(), MemberId: colleague.Bytes()}, MemberId: colleague}
	world.authority.stateLock.Unlock()
	runId, agentId := NewId(), NewId()
	put := func(requesterId Id, runId Id, agentId Id, left time.Duration) Id {
		request := world.put(requesterId, testApproverDnsSet(t, "198.51.100.7"), "agent words")
		body := proto.Clone(request.Request).(*protocol.ApprovalRequest)
		body.RunId, body.AgentId = runId.Bytes(), agentId.Bytes()
		body.NotAfterMillis = world.sidecar.clock.Now().Add(left).UnixMilli()
		stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		changed, err := ParseStoredApprovalRequest(stored)
		if err != nil {
			t.Fatal(err)
		}
		world.log.stateLock.Lock()
		defer world.log.stateLock.Unlock()
		world.log.pending[len(world.log.pending)-1].Request = changed
		return changed.ApprovalId()
	}
	first, second := put(world.requesterId, runId, agentId, time.Hour), put(world.requesterId, runId, agentId, time.Hour)
	asked := func(sidecarId Id, approvalIds ...Id) *ApprovalAsked {
		return &ApprovalAsked{SidecarId: sidecarId, RunId: runId, AgentId: agentId, ApprovalIds: approvalIds}
	}
	filed := func() []Id {
		world.log.stateLock.Lock()
		defer world.log.stateLock.Unlock()
		approvalIds := []Id{}
		for _, storedSigned := range world.log.cancels {
			signed := &bridge.Signed{}
			cancel := &protocol.ApprovalCancel{}
			if err := errors.Join(proto.Unmarshal(storedSigned, signed), proto.Unmarshal(signed.GetBody(), cancel)); err != nil {
				t.Fatal(err)
			}
			if err := bridge.VerifySigned(signed, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, bridge.SignedKeyAlgSigning,
				ed25519.PublicKey(world.sidecar.currentIdentity().IdentityPublicKey)); err != nil {
				t.Fatal(err)
			}
			approvalIds = append(approvalIds, recordIdOf(cancel.GetApprovalId()))
		}
		return approvalIds
	}
	// none of these is this run's agent's to take back, or can be spent any more
	passed := []Id{put(world.requesterId, NewId(), agentId, time.Hour), put(world.requesterId, runId, NewId(), time.Hour),
		put(colleagueId, runId, agentId, time.Hour), put(world.requesterId, runId, agentId, 0), NewId()}
	file, err := world.approver.CancelAsked(t.Context(), asked(world.requesterId, append(passed, first, second)...), SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if got := filed(); len(got) != 0 {
		t.Fatalf("%v taken back before the person's choice was written", got)
	}
	if err := file(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := filed(); !slices.Equal(got, []Id{first, second}) {
		t.Fatalf("took back %v and not %v", got, []Id{first, second})
	}
	if _, err := world.approver.CancelAsked(t.Context(), asked(world.requesterId, first), SidecarActOrigin(0)); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("taken back with nobody's press: %v", err)
	}
	for _, sidecarId := range []Id{colleagueId, NewId()} {
		if _, err := world.approver.CancelAsked(t.Context(), asked(sidecarId, first), SidecarActConfirmed); !errors.Is(err, ErrSidecarApprovalNotEligible) {
			t.Fatalf("taken back for a device that isn't the member's: %v", err)
		}
	}
	// a device that may not answer requests takes none back
	world.authority.stateLock.Lock()
	clear(world.authority.consents)
	world.authority.stateLock.Unlock()
	if _, err := world.approver.CancelAsked(t.Context(), asked(world.requesterId, first), SidecarActConfirmed); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Fatalf("taken back by a device that may not answer: %v", err)
	}
	if got := filed(); len(got) != 2 {
		t.Fatalf("%d taken back", len(got))
	}
}
