//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A compute host at the approval world's own gate and ledger, as they are now, over their reopening.
type testComputeApprovalHost struct {
	*testComputeHost
	world *testApprovalWorld
}

func (self *testComputeApprovalHost) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return self.world.gate.Authorize(ctx, action, decision)
}

func (self *testComputeApprovalHost) FiledActionDetail5(clear *protocol.CanonicalAction, detail *protocol.CanonicalActionDetail5, runId *Id, agentId *Id) (*StoredCanonicalAction, error) {
	key := evsTestRepoKey(evsTestId("compute config repo"), 1)
	return self.world.inbox.filedActionDetail5(clear, detail, runId, agentId, self.networkId, func(generation uint64) *EvsRepoKey {
		if generation != key.Generation() {
			return nil
		}
		return key
	})
}

// A raise asked again stands by the request it filed, over a restart, though its detail seals differently each time: the
// person's yes lets it go once, their no refuses it, another raise is another request, and so is the same one once it is
// done or its refusal's time is over.
func TestARaiseAskedAgainUsesItsRequest(t *testing.T) {
	registered := computeBudgetRaiseEffectSource
	t.Cleanup(func() { computeBudgetRaiseEffectSource = registered })
	world := newTestApprovalWorld(t)
	world.lookups[SidecarActionComputeBudgetRaise] = world.effect.lookup
	computeBudgetRaiseEffectSource = func(client *ComputeClient, action *StoredCanonicalAction) SidecarEffect { return world.effect }
	host := &testComputeApprovalHost{testComputeHost: newTestComputeHost(t, testComputeApi(nil)), world: world}
	client := newTestComputeClient(t, host, nil)
	grantId := NewId()
	ask := func(amountNanoUsd int64) *ComputeBudgetRaiseArgs {
		return &ComputeBudgetRaiseArgs{GrantId: &grantId, Period: "month", AmountNanoUsd: amountNanoUsd, CurrentNanoUsd: 1}
	}
	waits := func(args *ComputeBudgetRaiseArgs) Id {
		t.Helper()
		result, err := client.RaiseBudget(t.Context(), args)
		if err != nil || result.Outcome != ComputeBudgetRaisePending || result.ApprovalId == nil {
			t.Fatalf("%+v, %v", result, err)
		}
		return *result.ApprovalId
	}
	answer := func(approvalId Id, verdict protocol.ApprovalVerdict) {
		t.Helper()
		request := world.pendingRequest(&ApprovalPendingError{ApprovalId: approvalId})
		world.log.putDecision(approvalId, world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict, 1))
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}

	first := waits(ask(2))
	other := waits(ask(3))
	world.open()
	if again := waits(ask(2)); again != first || other == first || len(world.log.filed) != 2 {
		t.Fatalf("asked again: %s, first %s, other %s, %d filed", again, first, other, len(world.log.filed))
	}
	// the same raise asked by a run is that run's own
	inRun := ask(2)
	inRun.RunId, inRun.RunAgentId = &world.runId, &world.agentId
	if waits(inRun) == first {
		t.Fatal("a run took the person's request")
	}

	answer(first, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	world.open()
	if result, err := client.RaiseBudget(t.Context(), ask(2)); err != nil || result.Outcome != ComputeBudgetRaiseDone {
		t.Fatalf("approved: %+v, %v", result, err)
	}
	if status := world.status(first); status != ApprovalStatusSpent {
		t.Fatalf("the approval is %s", status)
	}
	if again := waits(ask(2)); again == first {
		t.Fatal("one approval for two raises")
	}

	answer(other, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
	for range 2 {
		if _, err := client.RaiseBudget(t.Context(), ask(3)); !errors.Is(err, ErrApprovalDenied) {
			t.Fatalf("refused: %v", err)
		}
		world.open()
	}
}

// An approved raise is done only once the broker kept it: one it refused is an error, and one whose answer was lost is
// uncertain, never done or refused, and goes on under its one approval when it is asked again.
func TestARaiseIsDoneOnlyOnceItIsKept(t *testing.T) {
	registered := computeBudgetRaiseEffectSource
	t.Cleanup(func() { computeBudgetRaiseEffectSource = registered })
	world := newTestApprovalWorld(t)
	world.lookups[SidecarActionComputeBudgetRaise] = world.effect.lookup
	computeBudgetRaiseEffectSource = func(client *ComputeClient, action *StoredCanonicalAction) SidecarEffect { return world.effect }
	host := &testComputeApprovalHost{testComputeHost: newTestComputeHost(t, testComputeApi(nil)), world: world}
	client := newTestComputeClient(t, host, nil)
	grantId := NewId()
	raise := func(amountNanoUsd int64) (*ComputeBudgetRaiseResult, error) {
		return client.RaiseBudget(t.Context(), &ComputeBudgetRaiseArgs{GrantId: &grantId, Period: "month", AmountNanoUsd: amountNanoUsd, CurrentNanoUsd: 1})
	}
	approved := func(amountNanoUsd int64) Id {
		t.Helper()
		result, err := raise(amountNanoUsd)
		if err != nil || result.Outcome != ComputeBudgetRaisePending || result.ApprovalId == nil {
			t.Fatalf("%+v, %v", result, err)
		}
		world.log.putDecision(*result.ApprovalId, world.approve(world.pendingRequest(&ApprovalPendingError{ApprovalId: *result.ApprovalId})))
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		return *result.ApprovalId
	}

	first := approved(2)
	world.effect.setAnswer(errors.New("the answer was lost"))
	for range 2 {
		if result, err := raise(2); err != nil || result.Outcome != ComputeBudgetRaiseUncertain {
			t.Fatalf("a lost answer reads %+v, %v", result, err)
		}
	}
	world.effect.setAnswer(nil)
	if result, err := raise(2); err != nil || result.Outcome != ComputeBudgetRaiseDone {
		t.Fatalf("asked again: %+v, %v", result, err)
	}
	if _, effectCount := world.effect.counts(); effectCount != 1 || world.status(first) != ApprovalStatusSpent {
		t.Fatalf("%d raises, the approval is %s", effectCount, world.status(first))
	}

	approved(3)
	world.effect.setAnswer(ErrSidecarEffectNotDone)
	if result, err := raise(3); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatalf("a refused raise reads %+v, %v", result, err)
	}
}
