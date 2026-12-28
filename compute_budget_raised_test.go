//go:build !ios_extension && !sidecar_http && !js

// A raise that a person approved is what this device then holds the agent to.
package sidecar

import (
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A raise of agentId's budget taken through the real gate up to the broker's answer, a synthetic one: before the
// decision, before the use and after it, step sees where it stands. Answers the approval and its rows.
func testBudgetRaised(t *testing.T, agentId Id, period ComputeBudgetPeriod, amount uint64, expire time.Time, step func(world *testApprovalWorld, approvalId Id)) (*testApprovalWorld, *StoredApprovalRequest) {
	t.Helper()
	world := newTestApprovalWorld(t)
	world.lookups[SidecarActionComputeBudgetRaise] = world.effect.lookup
	stored := testBudgetRaiseStored(t, agentId, uint32(period), amount)
	action := world.action(stored)
	request := world.pendingRequest(world.gate.Authorize(t.Context(), action, nil))
	approvalId := request.ApprovalId()
	step(world, approvalId)
	world.log.putDecision(approvalId, world.approve(request))
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	step(world, approvalId)
	reference, err := proto.Marshal(&protocol.ComputeBudgetRaiseAnswer{
		ApprovalId: approvalId.Bytes(), SubjectId: agentId.Bytes(), Period: uint32(period), Amount: amount, ExpireMs: expire.UnixMilli(),
		DeviceOnly: period == ComputeBudgetPeriodRun,
	})
	if err != nil {
		t.Fatal(err)
	}
	key := ApprovalEffectKey(approvalId, stored.ActionId(approvalId))
	world.effect.keyRefs[string(key[:])] = reference
	if err := world.gate.Authorize(t.Context(), action, nil); err != nil {
		t.Fatal(err)
	}
	return world, request
}

// agentId's raises in force at now, as the approval ledger of world's device holds them.
func testBudgetRaisesKept(t *testing.T, world *testApprovalWorld, agentId Id, now time.Time) []*ComputeBudgetRaise {
	t.Helper()
	raises, err := world.gate.args.Ledger.budgetRaises(NewId())
	if err != nil {
		t.Fatal(err)
	}
	return testBudgetRaisesInForce(raises, agentId, now)
}

// The raises of agentId's budgets among raises that stand at now.
func testBudgetRaisesInForce(raises []*ComputeBudgetRaise, agentId Id, now time.Time) []*ComputeBudgetRaise {
	return slices.DeleteFunc(raises, func(raise *ComputeBudgetRaise) bool {
		return raise.Name != ComputeBudgetNameAgent || raise.SubjectId != agentId || !now.Before(raise.NotAfter)
	})
}

// Only the broker's answer lifts a budget here: not the request, not the person's yes before the raise reached the
// broker, and not past its day or its expiry, for another agent, or with an answer to something else. A restart keeps it.
func TestComputeBudgetRaiseIsTheBrokersAnswer(t *testing.T) {
	agentId := NewId()
	amount := testBudgetUsd(12)
	var now, expire time.Time
	none := func(world *testApprovalWorld, approvalId Id) {
		t.Helper()
		now = world.clock.Now()
		if raises := testBudgetRaisesKept(t, world, agentId, now); len(raises) != 0 {
			t.Fatalf("raised before the broker did: %+v", raises[0])
		}
	}
	expire = time.Now().Add(100 * 365 * 24 * time.Hour).Truncate(time.Millisecond)
	world, request := testBudgetRaised(t, agentId, ComputeBudgetPeriodDay, amount, expire, none)
	world.open()
	raises := testBudgetRaisesKept(t, world, agentId, now)
	if len(raises) != 1 {
		t.Fatalf("%d raises after a restart", len(raises))
	}
	// a day's raise ends with the day the broker took it in, though its answer runs longer
	_, dayEndsMs := budgetLedgerWindow(&ComputeBudget{Period: ComputeBudgetPeriodDay}, now)
	if raise := raises[0]; raise.Name != ComputeBudgetNameAgent || raise.SubjectId != agentId || raise.Period != ComputeBudgetPeriodDay || raise.CapNanoUsd != amount || raise.NotAfter.UnixMilli() != dayEndsMs || raise.ApprovalId != request.ApprovalId() {
		t.Errorf("raised %+v", raise)
	}
	budgets := ComputeBudgetsFor(&ComputeBudgetCall{SidecarId: NewId(), MemberId: NewId(), AgentId: &agentId, Raises: raises}, nil, now)
	for _, budget := range budgets {
		want := map[ComputeBudgetPeriod]uint64{ComputeBudgetPeriodDay: amount, ComputeBudgetPeriodMonth: testBudgetUsd(50)}[budget.Period]
		if budget.Name == ComputeBudgetNameAgent && budget.CapNanoUsd != want {
			t.Errorf("the agent's %s budget is %d, not %d", budget.Period, budget.CapNanoUsd, want)
		}
	}
	if len(testBudgetRaisesKept(t, world, NewId(), now)) != 0 {
		t.Error("another agent's budget rose")
	}
	if len(testBudgetRaisesKept(t, world, agentId, expire)) != 0 {
		t.Error("the raise stands past its expiry")
	}
	for name, change := range map[string]func(state *ApprovalLedgerState){
		"an answer to another approval": func(state *ApprovalLedgerState) {
			state.Outcomes[len(state.Outcomes)-1].EffectRef = testBudgetRaiseAnswerOf(t, NewId(), agentId, amount, expire)
		},
		"an answer with more": func(state *ApprovalLedgerState) {
			state.Outcomes[len(state.Outcomes)-1].EffectRef = testBudgetRaiseAnswerOf(t, request.ApprovalId(), agentId, amount+1, expire)
		},
		"an answer for another agent": func(state *ApprovalLedgerState) {
			state.Outcomes[len(state.Outcomes)-1].EffectRef = testBudgetRaiseAnswerOf(t, request.ApprovalId(), NewId(), amount, expire)
		},
		"no known end": func(state *ApprovalLedgerState) {
			state.Outcomes[len(state.Outcomes)-1].State = ApprovalOutcomeUncertain
		},
		"no use":   func(state *ApprovalLedgerState) { state.Reserves = nil },
		"a cancel": func(state *ApprovalLedgerState) { state.Cancel = &ApprovalCancelRow{Millis: now.UnixMilli()} },
	} {
		state := world.state(request.ApprovalId())
		if len(testBudgetRaisesInForce(approvalBudgetRaises(state, NewId()), agentId, now)) != 1 {
			t.Fatal("the untouched approval raises nothing")
		}
		change(state)
		if raises := testBudgetRaisesInForce(approvalBudgetRaises(state, NewId()), agentId, now); len(raises) != 0 {
			t.Errorf("%s raised to %d", name, raises[0].CapNanoUsd)
		}
	}
}

// The broker's answer as a use's reference holds it.
func testBudgetRaiseAnswerOf(t *testing.T, approvalId Id, agentId Id, amount uint64, expire time.Time) []byte {
	t.Helper()
	reference, err := proto.Marshal(&protocol.ComputeBudgetRaiseAnswer{
		ApprovalId: approvalId.Bytes(), SubjectId: agentId.Bytes(), Period: uint32(ComputeBudgetPeriodDay), Amount: amount, ExpireMs: expire.UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return reference
}

// Take back on any device of the person's ends a raise that is spent: the computer that asked reads the cancel at its next
// poll and keeps to the limit from before (owner decision 1472). One that is over has nothing left to end.
func TestATakenBackRaiseLiftsNoLimit(t *testing.T) {
	agentId := NewId()
	expire := time.Now().Add(100 * 365 * 24 * time.Hour).Truncate(time.Millisecond)
	world, request := testBudgetRaised(t, agentId, ComputeBudgetPeriodMonth, testBudgetUsd(12), expire, func(world *testApprovalWorld, approvalId Id) {})
	approvalId := request.ApprovalId()
	if raises := testBudgetRaisesKept(t, world, agentId, world.clock.Now()); len(raises) != 1 {
		t.Fatalf("%d raises before the take back", len(raises))
	}
	cancel, err := proto.Marshal(world.signedCancel(world.spend.phone, approvalId))
	if err != nil {
		t.Fatal(err)
	}
	world.log.stateLock.Lock()
	world.log.approvalIdCancels[approvalId] = cancel
	world.log.stateLock.Unlock()
	if err := world.inbox.pollCancel(t.Context(), approvalId, expire); err != nil || world.state(approvalId).Cancel != nil {
		t.Errorf("a raise that is over: %v, %+v", err, world.state(approvalId).Cancel)
	}
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if raises := testBudgetRaisesKept(t, world, agentId, world.clock.Now()); len(raises) != 0 {
		t.Errorf("the limit is still lifted after the take back: %+v", raises[0])
	}
}
