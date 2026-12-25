//go:build !js && !ios_extension && !sidecar_http

// The cancel before the approval it takes away (record_approval_delivered.go's cancel row): an approval is good for a use
// from the moment it is kept, so no waiter may hear of one that its approver, or the requester's own member, cancelled
// before this device read either. Synthetic members and keys.

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An approval delivered to the requester is taken away by its approver's cancel, or by one of the requester's own member,
// that was delivered after it or that the log alone holds: the approval never stands, not for a moment, and the gate runs
// nothing. An admin's whom nobody asked takes it from nobody.
func TestDeliveredApprovalNeverStandsBeforeItsCancel(t *testing.T) {
	for _, test := range []struct {
		name      string
		signer    func(spend *testSpendWorld) Id
		delivered bool
		want      ApprovalStatusState
	}{
		{name: "its approver's, delivered", signer: func(spend *testSpendWorld) Id { return spend.otherDevice }, delivered: true, want: ApprovalStatusCancelled},
		{name: "its approver's, in the log", signer: func(spend *testSpendWorld) Id { return spend.otherDevice }, want: ApprovalStatusCancelled},
		{name: "the requester's member's, delivered", signer: func(spend *testSpendWorld) Id { return spend.phone }, delivered: true, want: ApprovalStatusCancelled},
		{name: "the requester's member's, in the log", signer: func(spend *testSpendWorld) Id { return spend.phone }, want: ApprovalStatusCancelled},
		{name: "another admin's, in the log", signer: func(spend *testSpendWorld) Id { return spend.adminDevice }, want: ApprovalStatusApproved},
	} {
		world := newTestDeliveredWorld(t)
		spend, approvalId := world.spend, world.request.ApprovalId()
		world.args.States = func() (ApprovalStates, error) {
			return &testRequesterStates{testApprovalStates: world.states, memberIds: map[Id]Id{spend.laptop: spend.member}}, nil
		}
		stood := false
		defer world.inbox.AddUpdateCallback(func(id Id) {
			if id == approvalId && world.status(approvalId) == ApprovalStatusApproved {
				stood = true
			}
		})()
		world.deliver(testQuorumDecision(t, spend, world.request, spend.other, spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), false)
		cancel := world.cancel(world.request, test.signer(spend))
		if test.delivered {
			world.deliver(cancel, true)
		} else {
			world.log.approvalIdCancels[approvalId] = cancel
		}
		world.poll()
		if got := world.status(approvalId); got != test.want || stood != (test.want == ApprovalStatusApproved) {
			t.Errorf("%s cancel: status %s, want %s, and the approval stood %t", test.name, got, test.want, stood)
		}
		if test.want != ApprovalStatusCancelled {
			continue
		}
		if err := world.gate.Authorize(t.Context(), world.action(world.stored), nil); !errors.Is(err, ErrApprovalCancelled) {
			t.Errorf("the action after %s cancel: %v", test.name, err)
		}
		if runCount, _ := world.effect.counts(); runCount != 0 {
			t.Errorf("%s cancel: the effect ran %d times", test.name, runCount)
		}
	}
}

// Of two approvals a rule asks for, the first is kept and its member cancels before the second comes: neither the poll nor
// the look a waiting caller takes completes the set first, whether the second is in the log or was delivered.
func TestSecondApprovalDoesNotStandBeforeTheFirstOnesCancel(t *testing.T) {
	for _, delivered := range []bool{false, true} {
		for _, asked := range []bool{false, true} {
			world := newTestDeliveredWorld(t)
			spend, approvalId := world.spend, world.request.ApprovalId()
			world.states.rule.count = 2
			approve := protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
			world.log.putDecision(approvalId, testQuorumDecision(t, spend, world.request, spend.member, spend.phone, approve))
			world.poll()
			if got := world.status(approvalId); got != ApprovalStatusPending || !world.inbox.decided(approvalId) {
				t.Fatalf("one of two approvals: status %s", got)
			}
			stood := false
			defer world.inbox.AddUpdateCallback(func(id Id) {
				if id == approvalId && world.status(approvalId) == ApprovalStatusApproved {
					stood = true
				}
			})()
			second := testQuorumDecision(t, spend, world.request, spend.other, spend.otherDevice, approve)
			if delivered {
				world.deliver(second, false)
			} else {
				world.log.putDecision(approvalId, second)
			}
			world.log.approvalIdCancels[approvalId] = world.cancel(world.request, spend.phone)
			if asked {
				if _, err := world.inbox.freshStatus(t.Context(), approvalId); err != nil {
					t.Fatal(err)
				}
			} else {
				world.poll()
			}
			if got := world.status(approvalId); got != ApprovalStatusCancelled || stood {
				t.Errorf("the second delivered %t, a caller's look %t: status %s, and the approval stood %t", delivered, asked, got, stood)
			}
		}
	}
}

// Of two approvals a rule asks for, the first is kept. After a restart the head that folded its delivery does not read yet, so
// the deliveries tell of the second approval and then of the first one's cancel alone: the second completes no set first.
func TestSecondApprovalDoesNotStandWhileTheFirstOnesDeliveryDoesNotRead(t *testing.T) {
	world := newTestDeliveredWorld(t)
	spend, approvalId := world.spend, world.request.ApprovalId()
	world.states.rule.count = 2
	approve := protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
	world.deliver(testQuorumDecision(t, spend, world.request, spend.other, spend.otherDevice, approve), false)
	world.poll()
	if got := world.status(approvalId); got != ApprovalStatusPending || !world.inbox.decided(approvalId) {
		t.Fatalf("one of two approvals: status %s", got)
	}
	world.restart()
	world.deliveries.approvalIdAnswers = map[Id][]*ApprovalDeliveredAnswer{}
	world.deliveries.err = errors.New("the head does not read")
	stood := false
	defer world.inbox.AddUpdateCallback(func(id Id) {
		if id == approvalId && world.status(approvalId) == ApprovalStatusApproved {
			stood = true
		}
	})()
	world.deliver(testQuorumDecision(t, spend, world.request, spend.member, spend.phone, approve), false)
	world.deliver(world.cancel(world.request, spend.otherDevice), true)
	world.poll()
	if got := world.status(approvalId); got != ApprovalStatusCancelled || stood {
		t.Errorf("status %s, and the approval stood %t", got, stood)
	}
	if err := world.gate.Authorize(t.Context(), world.action(world.stored), nil); !errors.Is(err, ErrApprovalCancelled) {
		t.Errorf("the action after the cancel: %v", err)
	}
	if runCount, _ := world.effect.counts(); runCount != 0 {
		t.Errorf("the effect ran %d times", runCount)
	}
}
