//go:build !ios_extension && !sidecar_http && !js

// What a model call was charged, as the device's own budgets count it.
package sidecar

import (
	"context"
	"errors"
	"testing"
)

// Each call's charge comes off its agent's day here, whole where it ran past the budget, and the next call is refused
// in the broker's words with nothing sent. The day held $5 whatever its calls cost, so compute_balance and ur compute
// budget said the agent had it all left (OVR-1).
func VerifyDeviceBudgetsCountChargesForTest(t *testing.T, device *Sidecar) {
	t.Helper()
	selection := testBudgetReviewSelection(t)
	gate, host := &sidecarBudgetGate{sidecar: device}, &computeHarnessHost{sidecar: device}
	active, billing := NewId(), NewId()
	call := &InferCall{Request: &InferRequest{Model: selection.Name, AgentId: &active, billingAgentId: &billing},
		Entry: selection.Entry, Name: selection.Name, Effort: selection.Effort}
	left := func(label string, want uint64) {
		t.Helper()
		budget, err := device.ComputeBudgetLeft(t.Context(), billing)
		if err != nil || budget.Day == nil || budget.Month == nil || *budget.Day.LeftNanoUsd != int64(want) {
			t.Fatalf("%s: the agent's day is %+v, %v, want %d left", label, budget, err, want)
		}
	}
	charge := func(nanoUsd ...uint64) {
		t.Helper()
		if err := gate.Admit(t.Context(), call); err != nil {
			t.Fatal(err)
		}
		counted := (&inferSourceChecker{sources: &InferCheckSources{Budgets: gate}}).charging(t.Context(), call)
		for _, amount := range nanoUsd {
			counted.record(amount)
		}
	}
	left("before any call", testBudgetUsd(5))
	// the broker's answer comes in the call's usage and again to the settlement keeper
	charge(testBudgetUsd(4.80), testBudgetUsd(4.80))
	left("after a call", testBudgetUsd(.20))
	charge(testBudgetUsd(2))
	left("after a call past the budget", 0)
	refusal, ok := gate.Admit(t.Context(), call).(*InferError)
	if !ok || refusal.Reason != InferQuotaReasonBudget || refusal.Budget != ComputeBudgetNameAgent || refusal.Period != "day" ||
		refusal.Message != "the agent budget for the day ran out" {
		t.Fatalf("the next call: %+v", refusal)
	}

	// a reviewer's call settles its own hold, and a local model's or a plan's spends none
	reviewed := context.WithValue(t.Context(), reviewBudgetInvocationKey{}, &reviewBudgetInvocation{})
	local := &InferCall{Request: call.Request, Entry: &InferCatalogEntry{Kind: InferCatalogKindLocal}, Name: "local-model"}
	if gate.charging(reviewed, call) != nil || gate.charging(t.Context(), local) != nil {
		t.Fatal("a call counted elsewhere is counted here too")
	}

	// a run's own offer to raise starts from the cap the device holds the agent to, where it was opened with no budget
	for _, c := range []struct {
		raise *HarnessBudgetRaise
		want  uint64
	}{
		{raise: &HarnessBudgetRaise{AgentId: active, Period: "day", billingAgentId: &billing}, want: testBudgetUsd(5)},
		{raise: &HarnessBudgetRaise{AgentId: active, Period: "month"}, want: testBudgetUsd(50)},
		{raise: &HarnessBudgetRaise{AgentId: active, Period: "day", Budget: &HarnessBudget{DayNanoUsd: testBudgetUsd(2)}}, want: testBudgetUsd(2)},
		{raise: &HarnessBudgetRaise{AgentId: active, Period: "run"}},
	} {
		if got, err := host.BudgetCap(t.Context(), c.raise); err != nil || got != c.want {
			t.Fatalf("the cap to raise for the %s is %d, want %d: %v", c.raise.Period, got, c.want, err)
		}
	}

	// an evaluation asks for its exact total, which is a raise of the cap or refused before anybody is asked
	prior := computeBudgetRaiseEffectSource
	t.Cleanup(func() { computeBudgetRaiseEffectSource = prior })
	computeBudgetRaiseEffectSource = func(*ComputeClient, *StoredCanonicalAction) SidecarEffect { return &testComputeEffect{} }
	client, err := device.ComputeClient()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ asked, want uint64 }{
		{want: testBudgetUsd(20) * uint64(client.settings.BudgetRaiseCapMultiple)}, {asked: testBudgetUsd(31.50), want: testBudgetUsd(31.50)},
		{asked: testBudgetUsd(20)}, {asked: testBudgetUsd(3)}, {asked: 1<<62 + 1},
	} {
		request, err := host.BudgetRaise(t.Context(), &HarnessBudgetRaise{AgentId: active, Period: "run", Budget: &HarnessBudget{RunNanoUsd: testBudgetUsd(20)}, amountNanoUsd: c.asked})
		if c.want == 0 {
			if !errors.Is(err, ErrComputeBudgetRaiseInvalid) {
				t.Fatalf("a raise from 20 USD to %d nano: %v", c.asked, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if budget := request.Action.Action.GetBudget(); budget.GetAmount() != c.want || budget.GetCurrent() != testBudgetUsd(20) {
			t.Fatalf("asked for %d nano, the request says %d over %d", c.asked, budget.GetAmount(), budget.GetCurrent())
		}
	}
}
