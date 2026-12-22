//go:build !ios_extension && !sidecar_http

// The Harness first-write rule and the Work plan content it requires (DESIGN-COMPUTE §33.6).
package sidecar

import (
	"errors"
	"strings"
)

// The strong prompt's paragraph on the person's intent (§33.6) and on what a final message says (§33.10). The first-write
// rule holds without it, but refuses only a plan that says nothing, never one that repeats the prompt.
const harnessIntentGuidance = "Before you write, say in the plan what the person wants, beyond their words, and what they would expect done with it. Prefer their words, their instructions and the record to guesses, and ask only what blocks you. In your final message say in a line each what was done and checked, what was decided for the person, and what you offer next."

// The model-facing refusal until it records what it understood.
var errHarnessIntentPlanRequired = errors.New("write what you understood first: work_plan's goal and done")

// Checks a call while the run has no authenticated intent plan for the current
// prompt. Use the checked dispatch for the originating batch and the tool's
// effective tier after the normal profile and tier checks.
func harnessCheckWriteWithoutIntent(dispatched *inferDispatchedCall, tier string, spec *HarnessToolSpec, tool HarnessTool) error {
	if tier != HarnessToolTierWrite {
		return nil
	}
	if dispatched != nil && dispatched.name != "" && dispatched.entry != nil &&
		dispatched.entry.HarnessStrength.effective() == HarnessStrengthWeak {
		return nil
	}
	work, isWorkTool := tool.(*harnessWorkTool)
	if isWorkTool && work != nil && work.name == AgentToolWorkPlan &&
		spec != nil && spec.BuiltIn && spec.Name == AgentToolWorkPlan {
		return nil
	}
	return errHarnessIntentPlanRequired
}

// Checks the content of an accepted native Work plan. The caller proves that
// its receipt committed on the current prompt before using this result.
func harnessWorkPlanHasIntent(goal string, intent *agentWorkIntent) bool {
	return intent != nil && strings.TrimSpace(goal) != "" && strings.TrimSpace(intent.Done) != ""
}
