//go:build !ios_extension

// A request its requester took back (record_approval_withdraw.go): a decision that comes afterwards, from this device
// or another, spends nothing, not even for the same action asked again, nor after a restart; a template approved
// afterwards covers nothing; the approvers hear of a person's withdrawal once; and a withdrawal and a decision at the
// same moment leave either one use that was reserved before it, or none.

package sidecar

import (
	"errors"
	"slices"
	"sync"
	"testing"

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
// again in between, and of a program's never.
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
