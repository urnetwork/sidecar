//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Two holds on the same agent, device and run, with a signed remote model.
type reviewLedgerFixture struct {
	clock    *recordTestClock
	identity *SidecarIdentity
	scope    *reviewBudgetScope
	limits   []*ComputeBudget
	reserve  *harnessReviewBudget
	charge   *harnessReviewCharge
}

// Keep the second check's equal-sized hold open through every refusal.
func newReviewLedgerFixture(t *testing.T) *reviewLedgerFixture {
	t.Helper()
	ledger, _, clock := newTestBudgetLedger(t)
	identity := &SidecarIdentity{NetworkId: NewId(), SidecarId: NewId(), ClientId: NewId(), Generation: 1}
	billing := NewId()
	limits := testBudgetAgentCall(identity.SidecarId, billing, clock.Now())
	scope := &reviewBudgetScope{network: identity.NetworkId, device: identity.SidecarId, client: identity.ClientId, generation: identity.Generation,
		billing: billing, active: NewId(), run: NewId(), model: *testBudgetReviewSelection(t), ledger: ledger, ordinary: reviewDeviceBudgets(limits)}
	run := &ComputeBudget{Name: ComputeBudgetNameRun, SubjectId: scope.run, Period: ComputeBudgetPeriodRun, CapNanoUsd: testBudgetUsd(1), DeviceCounts: true}
	reserve := &harnessReviewBudget{bind: scope.bind, budgets: reviewDeviceBudgets(limits, []*ComputeBudget{run}), worst: testBudgetUsd(.15)}
	for _, slot := range []**harnessRunBudgetHold{&reserve.initial, &reserve.revised} {
		hold := &harnessRunBudgetHold{ledger: ledger, callId: NewId(), worstCase: reserve.worst}
		if err := ledger.Hold(hold.callId, reserve.budgets, reserve.worst); err != nil {
			t.Fatal(err)
		}
		*slot = hold
	}
	charge, err := reserve.start()
	if err != nil {
		t.Fatal(err)
	}
	return &reviewLedgerFixture{clock: clock, identity: identity, scope: scope, limits: limits, reserve: reserve, charge: charge}
}

// A check admitted before a wait still has to own the exact held windows
// at dispatch. A copied request and an identical but unrelated hold fail.
func TestBudgetLedgerReviewPending(t *testing.T) {
	for _, change := range []string{"generation", "network", "client", "device", "active", "billing", "absent", "run", "alternate model", "price", "copy", "tool", "day", "month", "release", "lower", "ledger", "closed", "canceled", "probe", "extra budget", "missing budget"} {
		f := newReviewLedgerFixture(t)
		ctx, call, invocation := testBoundBudgetReview(t, f.scope, f.charge)
		ledger := f.scope.ledger
		if err := invocation.verify(ctx, call, f.identity, ledger, f.limits, false); err != nil {
			t.Fatal(err)
		}
		switch change {
		case "generation":
			f.identity.Generation++
		case "network":
			f.identity.NetworkId = NewId()
		case "client":
			f.identity.ClientId = NewId()
		case "device":
			f.identity.SidecarId = NewId()
		case "active":
			*call.Request.AgentId = NewId()
		case "billing":
			*call.Request.billingAgentId = NewId()
		case "absent":
			call.Request.billingAgentId = nil
		case "run":
			*call.Request.RunId = NewId()
		case "alternate model":
			call.Entry.Remote.ProviderModelId = "other"
		case "price":
			call.Entry.Remote.CachedInputNanoUsdPerMillion++
		case "copy":
			copied := *call.Request
			call.Request = &copied
		case "tool":
			call.Request.ToolChoice = "required"
		case "day":
			f.clock.advance(time.Hour)
		case "month":
			f.clock.advance(31 * 24 * time.Hour)
		case "release":
			if err := ledger.Release(f.charge.hold.callId); err != nil {
				t.Fatal(err)
			}
		case "lower":
			f.limits[0].CapNanoUsd--
		case "ledger":
			ledger, _, _ = newTestBudgetLedger(t)
		case "closed":
			f.reserve.close()
		case "canceled":
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			ctx = canceled
		case "probe":
			ctx = context.WithValue(ctx, programScheduledCheckKey{}, call)
		case "extra budget":
			f.limits = append(f.limits, &ComputeBudget{Name: ComputeBudgetNameDevice, SubjectId: NewId(), Period: ComputeBudgetPeriodDay, CapNanoUsd: testBudgetUsd(5), DeviceCounts: true})
		case "missing budget":
			f.limits = f.limits[1:]
		}
		if err := invocation.verify(ctx, call, f.identity, ledger, f.limits, true); !errors.Is(err, ErrBudgetExceeded) {
			t.Fatalf("%s during admission: %v", change, err)
		}
	}
}

// Racing copies cannot buy a second dispatch or a second ticket.
func TestBudgetLedgerReviewParallel(t *testing.T) {
	f := newReviewLedgerFixture(t)
	ctx, call, invocation := testBoundBudgetReview(t, f.scope, f.charge)
	if _, err := f.scope.bind(ctx, f.charge, call.Request); err == nil {
		t.Fatal("bound one hold twice")
	}
	for _, final := range []bool{false, true} {
		results := make(chan error, 2)
		start := make(chan struct{})
		for range 2 {
			go func() {
				<-start
				results <- invocation.verify(ctx, call, f.identity, f.scope.ledger, f.limits, final)
			}()
		}
		close(start)
		one, two := <-results, <-results
		if (one == nil) == (two == nil) {
			t.Fatalf("final %t: %v, %v", final, one, two)
		}
	}
	f.charge.record(testBudgetUsd(.04))
	f.charge.finish()
	f.reserve.close()
	if left := f.scope.ledger.Room(f.limits[0]); left != testBudgetUsd(4.96) {
		t.Fatalf("parallel charge left %d", left)
	}
}

// Only the amount already consumed may be replenished. The first check
// can never borrow the equal-sized reservation for the revised delivery.
func TestBudgetLedgerReviewReplacement(t *testing.T) {
	for _, room := range []uint64{0, testBudgetUsd(.04)} {
		f := newReviewLedgerFixture(t)
		ledger := f.scope.ledger
		day := f.limits[0]
		testBudgetReviewSpend(t, ledger, []*ComputeBudget{day}, ledger.Room(day)-room)
		dispatch := func() {
			t.Helper()
			ctx, call, invocation := testBoundBudgetReview(t, f.scope, f.charge)
			for _, final := range []bool{false, true} {
				if err := invocation.verify(ctx, call, f.identity, ledger, f.limits, final); err != nil {
					t.Fatal(err)
				}
			}
		}
		dispatch()
		f.charge.record(testBudgetUsd(.04))
		err := f.charge.replace()
		if room == 0 {
			if !errors.Is(err, ErrBudgetExceeded) || f.charge.extra != nil {
				t.Fatalf("used the other check's room: %v", err)
			}
		} else {
			if err != nil || f.charge.extra == nil || ledger.Room(day) != 0 {
				t.Fatalf("headroom: %v", err)
			}
			dispatch()
			f.charge.record(testBudgetUsd(.15))
			if err := f.charge.replace(); err == nil {
				t.Fatal("second malformed replacement")
			}
		}
		f.charge.finish()
		if f.reserve.revised == nil {
			t.Fatal("spent revised check")
		}
		f.reserve.close()
		want := testBudgetUsd(.15)
		if room == 0 {
			want += testBudgetUsd(.11)
		}
		if left := ledger.Room(day); left != want {
			t.Fatalf("room %d, left %d, want %d", room, left, want)
		}
	}
}

// A single call may already exceed the remaining ten cents. A missing
// disclosure must not be presented as an invitation to raise a cap.
func TestBudgetLedgerReviewOffer(t *testing.T) {
	worker := testHarnessReviewModel("one", "qwen", InferCatalogKindTee)
	other := testHarnessReviewModel("two", "glm", InferCatalogKindTee)
	plan := testHarnessReviewModel("three", "gpt", "plan")
	workers := []*InferCatalogResolution{worker}
	short := []harnessReviewOffer{{selection: other, success: .9}, {selection: plan, success: 1, exceeded: &ComputeBudgetExceededError{Budget: ComputeBudgetNameDevice, Period: ComputeBudgetPeriodMonth, RoomNanoUsd: testBudgetUsd(.05)}}}
	if pick, err := harnessReviewCheckedOffers("auto", workers, nil, nil, short); pick != nil || !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("low room: %v, %v", pick, err)
	}
	// the budget that the picked one lacks is named, and not another's
	short[0].exceeded = &ComputeBudgetExceededError{Budget: ComputeBudgetNameAgent, Period: ComputeBudgetPeriodDay, RoomNanoUsd: testBudgetUsd(.10)}
	if _, err := harnessReviewCheckedOffers("auto", workers, nil, nil, short); err == nil || err.Error() != testBudgetReviewRefusal+"the agent budget for the day has $0.10 left" {
		t.Fatalf("low room without what is left: %v", err)
	}
	if pick, err := harnessReviewCheckedOffers(plan.Name, workers, nil, nil, short); pick != nil || !errors.Is(err, ErrHarnessReviewUnavailable) {
		t.Fatalf("unapproved offer: %v, %v", pick, err)
	}
	allowed := []harnessReviewOffer{{selection: worker, success: .2}}
	if pick, err := harnessReviewCheckedOffers("auto", workers, nil, allowed, short); err != nil || pick == nil || pick.selection != worker {
		t.Fatalf("available reviewer: %v, %v", pick, err)
	}
}
