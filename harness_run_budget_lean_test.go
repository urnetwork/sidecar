//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// harness-run-budget-accounting's lean cap (harness_run_budget.go's turnCap; Q-HARN-32, D-HARN-28): on the
// signed-policy fixture's router through a Sidecar (harness_mode_test.go), with a real budget ledger, a lean run whose
// run budget is enforced runs past guided's per-prompt cap until its budget refuses the next call at admission or the
// lean backstop ends it with max_turns; a lean run with no run budget, and a guided one, keep guided's cap; a cap the
// agent's spec names below the backstop holds. The cap follows the mode at each turn, and the tally carries through a
// policy's change of the run's mode. Synthetic values only.

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
)

const (
	// guided's per-prompt cap in these tests, below the lean backstop
	harnessRunBudgetLeanTestGuidedCap = 2
	// the lean backstop in these tests
	harnessRunBudgetLeanTestBackstop = 4
)

// The mode world with guided's cap and the lean backstop small, the device's budget ledger, and direct and TEE paths
// that answer every call with one ls call charged half the lean model's worst case. Answers the world, the ledger, the
// lean model's worst case and each call's charge.
func newHarnessRunBudgetLeanWorld(t *testing.T) (*harnessModeTestWorld, *harnessTestRunBudgets, uint64, uint64) {
	t.Helper()
	settings := DefaultHarnessSettings()
	if settings.LeanMaxTurnCount != 1000 {
		t.Fatalf("the default lean backstop is %d, not Q-HARN-32's 1,000", settings.LeanMaxTurnCount)
	}
	settings.MaxTurnCount = harnessRunBudgetLeanTestGuidedCap
	settings.LeanMaxTurnCount = harnessRunBudgetLeanTestBackstop
	world := newHarnessModeTestWorldWith(t, settings, nil)
	budgets := newHarnessTestRunBudgets(t, newHarnessRunBudgetEmptyInstance(t), world.harness.clock)
	world.harness.runBudgets = budgets
	resolution, err := world.harness.modelEntry(t.Context(), harnessModeTestLeanModel)
	if err != nil {
		t.Fatal(err)
	}
	worstCase, priced := computeBudgetWorstCase(resolution.Entry)
	if !priced || worstCase < 2 || !harnessRunBudgetBinds(resolution.Entry) {
		t.Fatalf("the lean model's worst case %d, %v", worstCase, priced)
	}
	chargeNanoUsd := worstCase / 2
	callCount := atomic.Int64{}
	script := func(ctx context.Context, call *InferCall, emit InferEmit) error {
		id := fmt.Sprintf("ls-%d", callCount.Add(1))
		emit(&InferEvent{Kind: InferEventStart})
		emit(&InferEvent{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: id, Name: "ls"}})
		emit(&InferEvent{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: id, Arguments: "{}"}})
		emit(&InferEvent{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: id, Name: "ls", Arguments: "{}"}})
		emit(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 3, OutputTokens: 1, ChargeNanoUsd: chargeNanoUsd}})
		return nil
	}
	world.check.direct.script, world.check.tee.script = script, script
	return world, budgets, worstCase, chargeNanoUsd
}

// An agent on model whose run budget is capNanoUsd, 0 for none, and whose spec names maxTurns, 0 for the default.
func harnessRunBudgetLeanTestAgent(t *testing.T, world *harnessModeTestWorld, model string, capNanoUsd uint64, maxTurns int) *harnessAgent {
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
func harnessRunBudgetLeanTestRun(t *testing.T, world *harnessModeTestWorld, agent *harnessAgent, text string) (string, string, int) {
	t.Helper()
	called := func() int {
		return len(world.check.direct.called()) + len(world.check.tee.called())
	}
	before := called()
	stop, message := harnessRunBudgetPrompt(t, agent, harnessCollect(t, agent), text)
	return stop, message, called() - before
}

// A lean run with an enforced run budget runs past guided's cap: with room to spare it stops at the lean backstop with
// max_turns, and with less its budget refuses the call past the room at admission before the backstop; a lean run with
// no run budget, a guided run with one, and a lean run whose spec names a lower cap stop at their own cap, the spec's
// cap above the backstop giving way to it.
func TestHarnessRunBudgetLeanTurnCap(t *testing.T) {
	world, budgets, worstCase, chargeNanoUsd := newHarnessRunBudgetLeanWorld(t)
	ample := 1000 * worstCase

	roomy := harnessRunBudgetLeanTestAgent(t, world, harnessModeTestLeanModel, ample, 0)
	if !roomy.leanMode() || roomy.maxTurns != harnessRunBudgetLeanTestGuidedCap || roomy.turnCap() != harnessRunBudgetLeanTestBackstop {
		t.Fatalf("the budgeted lean agent: lean %v, guided cap %d, cap %d", roomy.leanMode(), roomy.maxTurns, roomy.turnCap())
	}
	if stop, message, calls := harnessRunBudgetLeanTestRun(t, world, roomy, "Look around."); stop != HarnessStopMaxTurns ||
		calls != harnessRunBudgetLeanTestBackstop {
		t.Fatalf("the budgeted lean run stopped %q after %d calls: %s", stop, calls, message)
	}
	if room := budgets.room(roomy.run.Id(), ample); room != ample-harnessRunBudgetLeanTestBackstop*chargeNanoUsd || budgets.holds() != 0 {
		t.Fatalf("the budgeted lean run has %d left and %d holds", room, budgets.holds())
	}

	// room for three calls' worst cases in turn, not a fourth's: the budget ends the run, not a cap
	tight := worstCase + 2*chargeNanoUsd + chargeNanoUsd/2
	short := harnessRunBudgetLeanTestAgent(t, world, harnessModeTestLeanModel, tight, 0)
	stop, message, calls := harnessRunBudgetLeanTestRun(t, world, short, "Look around.")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) || calls != 3 {
		t.Fatalf("the tight lean run stopped %q after %d calls: %s", stop, calls, message)
	}
	if room := budgets.room(short.run.Id(), tight); room != tight-3*chargeNanoUsd || budgets.holds() != 0 {
		t.Fatalf("the tight lean run has %d left and %d holds", room, budgets.holds())
	}

	unbudgeted := harnessRunBudgetLeanTestAgent(t, world, harnessModeTestLeanModel, 0, 0)
	if stop, message, calls := harnessRunBudgetLeanTestRun(t, world, unbudgeted, "Look around."); stop != HarnessStopMaxTurns ||
		calls != harnessRunBudgetLeanTestGuidedCap {
		t.Fatalf("the lean run with no run budget stopped %q after %d calls: %s", stop, calls, message)
	}

	guided := harnessRunBudgetLeanTestAgent(t, world, harnessModeTestGuidedModel, uint64(1)<<50, 0)
	if guided.leanMode() || guided.turnCap() != harnessRunBudgetLeanTestGuidedCap {
		t.Fatalf("the budgeted guided agent: lean %v, cap %d", guided.leanMode(), guided.turnCap())
	}
	if stop, message, calls := harnessRunBudgetLeanTestRun(t, world, guided, "Look around."); stop != HarnessStopMaxTurns ||
		calls != harnessRunBudgetLeanTestGuidedCap {
		t.Fatalf("the budgeted guided run stopped %q after %d calls: %s", stop, calls, message)
	}

	named := harnessRunBudgetLeanTestAgent(t, world, harnessModeTestLeanModel, ample, 3)
	if stop, message, calls := harnessRunBudgetLeanTestRun(t, world, named, "Look around."); stop != HarnessStopMaxTurns || calls != 3 {
		t.Fatalf("the lean run naming 3 turns stopped %q after %d calls: %s", stop, calls, message)
	}
	past := harnessRunBudgetLeanTestAgent(t, world, harnessModeTestLeanModel, ample, 50)
	if past.turnCap() != harnessRunBudgetLeanTestBackstop {
		t.Fatalf("a spec's cap past the backstop took the lean cap to %d", past.turnCap())
	}

	// with no ledger no budget is enforced, so a lean run keeps guided's cap (and its priced calls are refused)
	world.harness.runBudgets = nil
	if roomy.turnCap() != harnessRunBudgetLeanTestGuidedCap {
		t.Fatalf("a lean run with no ledger has cap %d", roomy.turnCap())
	}
}

// The cap follows the run's mode at each turn and the tally carries through a policy's change of mode: the lean run
// stops at the backstop, a policy that measures no mode for its model moves it to guided, whose cap ends its next
// prompt, and the call after those is refused at admission with the room the six calls left.
func TestHarnessRunBudgetLeanTallyKeepsThroughModeChange(t *testing.T) {
	world, budgets, worstCase, chargeNanoUsd := newHarnessRunBudgetLeanWorld(t)
	// room for six calls' worst cases in turn, not a seventh's
	capNanoUsd := worstCase + 5*chargeNanoUsd + chargeNanoUsd/2
	agent := harnessRunBudgetLeanTestAgent(t, world, harnessModeTestLeanModel, capNanoUsd, 0)
	runId := agent.run.Id()

	if stop, message, calls := harnessRunBudgetLeanTestRun(t, world, agent, "Look around."); stop != HarnessStopMaxTurns ||
		calls != harnessRunBudgetLeanTestBackstop {
		t.Fatalf("the lean prompt stopped %q after %d calls: %s", stop, calls, message)
	}
	spent := uint64(harnessRunBudgetLeanTestBackstop) * chargeNanoUsd

	world.check.policy.setPolicy(testInferHarnessModeReplacement(t), nil)
	if stop, message, calls := harnessRunBudgetLeanTestRun(t, world, agent, "Look further."); stop != HarnessStopMaxTurns ||
		calls != harnessRunBudgetLeanTestGuidedCap {
		t.Fatalf("the prompt after the mode change stopped %q after %d calls: %s", stop, calls, message)
	}
	if agent.contextMode() != HarnessModeGuided || agent.turnCap() != harnessRunBudgetLeanTestGuidedCap {
		t.Fatalf("after the policy's change the run is %s with cap %d", agent.contextMode(), agent.turnCap())
	}
	spent += harnessRunBudgetLeanTestGuidedCap * chargeNanoUsd
	if room := budgets.room(runId, capNanoUsd); room != capNanoUsd-spent || budgets.holds() != 0 {
		t.Fatalf("after the mode change the run has %d left, want %d, and %d holds", room, capNanoUsd-spent, budgets.holds())
	}

	stop, message, calls := harnessRunBudgetLeanTestRun(t, world, agent, "And again.")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) || calls != 0 {
		t.Fatalf("the call past the room stopped %q after %d calls: %s", stop, calls, message)
	}
	if room := budgets.room(runId, capNanoUsd); room != capNanoUsd-spent || budgets.holds() != 0 {
		t.Fatalf("the refused call took room: %d left, %d holds", room, budgets.holds())
	}
}
