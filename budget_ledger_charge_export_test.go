//go:build !ios_extension && !sidecar_http && !js

// What a model call was charged, as the device's own budgets count it.
package sidecar

import (
	"context"
	"errors"
	"slices"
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
}

// The device's budgets list each agent that works in its Harness under the id its charges count on and the name it was
// given, before any call of it: by the run's own id alone the listing named an agent no charge ever counted on.
func VerifyComputeBudgetsNameHarnessAgentsForTest(t *testing.T, device *Sidecar) {
	t.Helper()
	world := newHarnessTestWorld(t, nil, nil, nil)
	registered := NewId()
	inbox := world.agent(t, &HarnessAgentSpec{Name: "inbox", BillingAgentId: &registered})
	standing := device.compute.Load().(*sidecarComputeComponents)
	entries := slices.DeleteFunc(slices.Clone(standing.entries), func(entry *sidecarComputeEntry) bool {
		return entry.registration.name == harnessComponentName
	})
	device.compute.Store(&sidecarComputeComponents{entries: append(entries, testAreasEntry(harnessComponentName, &sidecarHarness{harness: world.harness}))})
	defer device.compute.Store(standing)
	rows, err := device.ComputeBudgets(nil)
	if err != nil {
		t.Fatal(err)
	}
	named := 0
	for _, row := range rows {
		if row.SubjectId == inbox.Id() {
			t.Fatalf("a budget no charge counts on is listed: %+v", row)
		}
		if row.Subject == ComputeBudgetNameAgent && row.SubjectId == registered && row.Name == "inbox" {
			named += 1
		}
	}
	if named != 2 {
		t.Fatalf("the agent's day and month are not listed by its name: %d of them", named)
	}
}

// An evaluation asks for its exact total, which is a raise of the cap or refused before anybody is asked.
func TestBudgetRaiseAmount(t *testing.T) {
	for _, c := range []struct {
		current, asked uint64
		want           int64
	}{
		{current: testBudgetUsd(20), want: 2 * int64(testBudgetUsd(20))},
		{current: testBudgetUsd(20), asked: testBudgetUsd(31.50), want: int64(testBudgetUsd(31.50))},
		{current: testBudgetUsd(20), asked: testBudgetUsd(20)}, {current: testBudgetUsd(20), asked: testBudgetUsd(3)},
		{current: testBudgetUsd(20), asked: 1<<62 + 1}, {asked: testBudgetUsd(3)},
	} {
		raise := &HarnessBudgetRaise{Period: "run", amountNanoUsd: c.asked}
		if got, err := raise.amount(c.current, 2); got != c.want || errors.Is(err, ErrComputeBudgetRaiseInvalid) != (c.want == 0) {
			t.Errorf("a raise from %d to %d nano-USD asks for %d: %v", c.current, c.asked, got, err)
		}
	}
}
