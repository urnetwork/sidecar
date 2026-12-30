//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// harness-run-budget-accounting's weak cap (harness_run_budget.go's turnCap; Q-HARN-32, D-HARN-28): on the
// signed-policy fixture's router through a Sidecar (harness_test.go), with a real budget ledger, a weak run whose
// run budget is enforced runs past strong's per-prompt cap until its budget refuses the next call at admission or the
// weak backstop ends it with max_turns; a weak run with no run budget, and a strong one, keep strong's cap; a cap the
// agent's spec names below the backstop holds. The run retains its cap and tally across policy updates.

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
)

const (
	// strong's per-prompt cap in these tests, below the weak backstop
	harnessRunBudgetWeakTestStrongCap = 2
	// the weak backstop in these tests
	harnessRunBudgetWeakTestBackstop = 4
)

// The strength world with strong's cap and the weak backstop small, the device's budget ledger, and direct and TEE paths
// that answer every call with one ls call charged half the weak model's worst case. Answers the world, the ledger, the
// weak model's worst case and each call's charge.
func newHarnessRunBudgetWeakWorld(t *testing.T) (*harnessStrengthTestWorld, *harnessTestRunBudgets, uint64, uint64) {
	t.Helper()
	settings := DefaultHarnessSettings()
	if settings.WeakMaxTurnCount != 1000 {
		t.Fatalf("the default weak backstop is %d, not Q-HARN-32's 1,000", settings.WeakMaxTurnCount)
	}
	// the calls are counted, and a guard's last message would be one more
	settings.EndFactsCount, settings.GuardAnswerCount = 0, 0
	settings.MaxTurnCount = harnessRunBudgetWeakTestStrongCap
	settings.WeakMaxTurnCount = harnessRunBudgetWeakTestBackstop
	world := newHarnessStrengthTestWorldWith(t, settings, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr]})
	budgets := newHarnessTestRunBudgets(t, newHarnessRunBudgetEmptyInstance(t), world.harness.clock)
	world.harness.runBudgets = budgets
	resolution, err := world.harness.modelEntry(t.Context(), harnessStrengthTestWeakModel)
	if err != nil {
		t.Fatal(err)
	}
	worstCase, priced := computeBudgetWorstCase(resolution.Entry)
	if !priced || worstCase < 2 || !harnessRunBudgetBinds(resolution.Entry) {
		t.Fatalf("the weak model's worst case %d, %v", worstCase, priced)
	}
	chargeNanoUsd := worstCase / 2
	callCount := atomic.Int64{}
	script := func(ctx context.Context, call *InferCall, emit InferEmit) error {
		// Distinct limits on one empty directory yield the same result without
		// repeating a call. The progress floor and the loop guard are independent.
		limit := callCount.Add(1)
		id := fmt.Sprintf("ls-%d", limit)
		name, args := "ls", fmt.Sprintf(`{"limit":%d}`, limit)
		if harnessToolsLoadDeclared(call.Request, harnessToolUr) != nil {
			name, args = harnessToolUr, fmt.Sprintf(`{"command":"ls --limit %d"}`, limit)
		}
		emit(&InferEvent{Kind: InferEventStart})
		emit(&InferEvent{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: id, Name: name}})
		emit(&InferEvent{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: id, Arguments: args}})
		emit(&InferEvent{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: id, Name: name, Arguments: args}})
		emit(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 3, OutputTokens: 1, ChargeNanoUsd: chargeNanoUsd}})
		return nil
	}
	world.check.direct.script, world.check.tee.script = script, script
	return world, budgets, worstCase, chargeNanoUsd
}

// An agent on model whose run budget is capNanoUsd, 0 for none, and whose spec names maxTurns, 0 for the default.
func harnessRunBudgetWeakTestAgent(t *testing.T, world *harnessStrengthTestWorld, model string, capNanoUsd uint64, maxTurns int) *harnessAgent {
	t.Helper()
	started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: model,
		Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: capNanoUsd}, MaxTurnCount: maxTurns})
	if err != nil {
		t.Fatal(err)
	}
	return started.(*harnessAgent)
}

// Prompts agent with a task that keeps working, every answer an ls call, and answers the stop reason, the error
// message and the provider calls the prompt made.
func harnessRunBudgetWeakTestRun(t *testing.T, world *harnessStrengthTestWorld, agent *harnessAgent, text string) (string, string, int) {
	t.Helper()
	called := func() int {
		return len(world.check.direct.called()) + len(world.check.tee.called())
	}
	before := called()
	stop, message := harnessRunBudgetPrompt(t, agent, harnessCollect(t, agent), text)
	return stop, message, called() - before
}

// A weak run with an enforced run budget runs past strong's cap: with room to spare it stops at the weak backstop with
// max_turns, and with less its budget refuses the call past the room at admission before the backstop; a weak run with
// no run budget, a strong run with one, and a weak run whose spec names a lower cap stop at their own cap, the spec's
// cap above the backstop giving way to it.
func TestHarnessRunBudgetWeakTurnCap(t *testing.T) {
	world, budgets, worstCase, chargeNanoUsd := newHarnessRunBudgetWeakWorld(t)
	ample := 1000 * worstCase

	roomy := harnessRunBudgetWeakTestAgent(t, world, harnessStrengthTestWeakModel, ample, 0)
	if !roomy.weakHarness() || roomy.maxTurns != harnessRunBudgetWeakTestStrongCap || roomy.turnCap() != harnessRunBudgetWeakTestBackstop {
		t.Fatalf("the budgeted weak agent: weak %v, strong cap %d, cap %d", roomy.weakHarness(), roomy.maxTurns, roomy.turnCap())
	}
	if stop, message, calls := harnessRunBudgetWeakTestRun(t, world, roomy, "Look around."); stop != HarnessStopMaxTurns ||
		calls != harnessRunBudgetWeakTestBackstop {
		t.Fatalf("the budgeted weak run stopped %q after %d calls: %s", stop, calls, message)
	}
	if room := budgets.room(roomy.run.Id(), ample); room != ample-harnessRunBudgetWeakTestBackstop*chargeNanoUsd || budgets.holds() != 0 {
		t.Fatalf("the budgeted weak run has %d left and %d holds", room, budgets.holds())
	}

	// room for three calls' worst cases in turn, not a fourth's: the budget ends the run, not a cap
	tight := worstCase + 2*chargeNanoUsd + chargeNanoUsd/2
	short := harnessRunBudgetWeakTestAgent(t, world, harnessStrengthTestWeakModel, tight, 0)
	stop, message, calls := harnessRunBudgetWeakTestRun(t, world, short, "Look around.")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) || calls != 3 {
		t.Fatalf("the tight weak run stopped %q after %d calls: %s", stop, calls, message)
	}
	if room := budgets.room(short.run.Id(), tight); room != tight-3*chargeNanoUsd || budgets.holds() != 0 {
		t.Fatalf("the tight weak run has %d left and %d holds", room, budgets.holds())
	}

	unbudgeted := harnessRunBudgetWeakTestAgent(t, world, harnessStrengthTestWeakModel, 0, 0)
	if stop, message, calls := harnessRunBudgetWeakTestRun(t, world, unbudgeted, "Look around."); stop != HarnessStopMaxTurns ||
		calls != harnessRunBudgetWeakTestStrongCap {
		t.Fatalf("the weak run with no run budget stopped %q after %d calls: %s", stop, calls, message)
	}

	strong := harnessRunBudgetWeakTestAgent(t, world, harnessStrengthTestStrongModel, uint64(1)<<50, 0)
	if strong.weakHarness() || strong.turnCap() != harnessRunBudgetWeakTestStrongCap {
		t.Fatalf("the budgeted strong agent: weak %v, cap %d", strong.weakHarness(), strong.turnCap())
	}
	if stop, message, calls := harnessRunBudgetWeakTestRun(t, world, strong, "Look around."); stop != HarnessStopMaxTurns ||
		calls != harnessRunBudgetWeakTestStrongCap {
		t.Fatalf("the budgeted strong run stopped %q after %d calls: %s", stop, calls, message)
	}

	named := harnessRunBudgetWeakTestAgent(t, world, harnessStrengthTestWeakModel, ample, 3)
	if stop, message, calls := harnessRunBudgetWeakTestRun(t, world, named, "Look around."); stop != HarnessStopMaxTurns || calls != 3 {
		t.Fatalf("the weak run naming 3 turns stopped %q after %d calls: %s", stop, calls, message)
	}
	past := harnessRunBudgetWeakTestAgent(t, world, harnessStrengthTestWeakModel, ample, 50)
	if past.turnCap() != harnessRunBudgetWeakTestBackstop {
		t.Fatalf("a spec's cap past the backstop took the weak cap to %d", past.turnCap())
	}

	// a plan's model and a local one spend nothing, so the backstop alone caps their weak runs, and a named lower cap
	// still binds
	for _, kind := range []InferCatalogKind{InferCatalogKindPlan, InferCatalogKindLocal} {
		entry := &InferCatalogEntry{Kind: kind}
		unbudgeted.spends, named.spends = harnessRunBudgetBinds(entry), harnessRunBudgetBinds(entry)
		if unbudgeted.turnCap() != harnessRunBudgetWeakTestBackstop || named.turnCap() != 3 {
			t.Fatalf("a weak run on a %s model has cap %d, and one naming 3 turns %d", kind, unbudgeted.turnCap(), named.turnCap())
		}
	}

	// with no ledger no budget is enforced, so a weak run keeps strong's cap (and its priced calls are refused)
	world.harness.runBudgets = nil
	if roomy.turnCap() != harnessRunBudgetWeakTestStrongCap {
		t.Fatalf("a weak run with no ledger has cap %d", roomy.turnCap())
	}
}

// Both prompts keep the weak backstop after a repin. The next call must fit the same remaining budget.
func TestHarnessRunBudgetWeakTallyKeepsThroughPolicyChange(t *testing.T) {
	world, budgets, worstCase, chargeNanoUsd := newHarnessRunBudgetWeakWorld(t)
	// room for two complete prompts and less than the next call's worst case
	capNanoUsd := worstCase + (2*harnessRunBudgetWeakTestBackstop-1)*chargeNanoUsd + chargeNanoUsd/2
	agent := harnessRunBudgetWeakTestAgent(t, world, harnessStrengthTestWeakModel, capNanoUsd, 0)
	runId := agent.run.Id()

	if stop, message, calls := harnessRunBudgetWeakTestRun(t, world, agent, "Look around."); stop != HarnessStopMaxTurns ||
		calls != harnessRunBudgetWeakTestBackstop {
		t.Fatalf("the weak prompt stopped %q after %d calls: %s", stop, calls, message)
	}
	spent := uint64(harnessRunBudgetWeakTestBackstop) * chargeNanoUsd

	world.check.policy.setPolicy(testInferHarnessStrengthReplacement(t), nil)
	if stop, message, calls := harnessRunBudgetWeakTestRun(t, world, agent, "Look further."); stop != HarnessStopMaxTurns ||
		calls != harnessRunBudgetWeakTestBackstop {
		t.Fatalf("the prompt after the policy change stopped %q after %d calls: %s", stop, calls, message)
	}
	if agent.contextStrength() != HarnessStrengthWeak || agent.turnCap() != harnessRunBudgetWeakTestBackstop {
		t.Fatalf("after the policy's change the run is %s with cap %d", agent.contextStrength(), agent.turnCap())
	}
	spent += harnessRunBudgetWeakTestBackstop * chargeNanoUsd
	if room := budgets.room(runId, capNanoUsd); room != capNanoUsd-spent || budgets.holds() != 0 {
		t.Fatalf("after the policy change the run has %d left, want %d, and %d holds", room, capNanoUsd-spent, budgets.holds())
	}

	stop, message, calls := harnessRunBudgetWeakTestRun(t, world, agent, "And again.")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) || calls != 0 {
		t.Fatalf("the call past the room stopped %q after %d calls: %s", stop, calls, message)
	}
	if room := budgets.room(runId, capNanoUsd); room != capNanoUsd-spent || budgets.holds() != 0 {
		t.Fatalf("the refused call took room: %d left, %d holds", room, budgets.holds())
	}
}
