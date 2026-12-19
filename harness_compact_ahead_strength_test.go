//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A prepared summary must use the strength that produced the run's prompt and tool set.

package sidecar

import "testing"

// A strong selection cannot prepare a summary of a weak context, even after it reaches the early trigger.
func TestHarnessCompactionAheadKeepsRunStrength(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.CompactionKeepTokenCount = 0
	settings.CompactionKeepFraction = 0
	world := newHarnessStrengthTestWorldWith(t, settings, nil)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	selection, err := world.harness.modelEntry(t.Context(), harnessStrengthTestStrongModel)
	if err != nil {
		t.Fatal(err)
	}
	if agent.contextStrength() != HarnessStrengthWeak || world.harness.selectionStrength(selection) != HarnessStrengthStrong {
		t.Fatal("expected a strong selection and a weak context")
	}
	msg := NewHarnessPiUserMessage("This turn belongs to the weak run and must survive the model change.", nil, world.harness.clock.Now().UnixMilli())
	if _, err := agent.journalMessage(t.Context(), msg, false, ""); err != nil {
		t.Fatal(err)
	}

	// Keep the run just below installation so even a completed fork would remain visible.
	tokens := agent.contextTokens()
	threshold := tokens + 1
	_, keep := harnessCompactionThresholds(settings, selection.Entry.ContextWindow)
	lead := harnessCompactionLeadOf(settings, agent.contextNodes, threshold)
	if tokens < threshold-threshold/5 || harnessCompactionCut(agent.contextNodes, keep) <= lead.pinned {
		t.Fatal("the context has no work ready for a summary")
	}
	if err := agent.compactAhead(t.Context(), selection, threshold, false); err != nil {
		t.Fatal(err)
	}
	if agent.ahead != nil || agent.contextTokens() != tokens || world.check.dispatched() != 0 {
		t.Fatal("a different strength forked a summary or changed the run")
	}
}
