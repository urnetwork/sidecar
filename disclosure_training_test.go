//go:build !ios_extension && !sidecar_http && !js

// FL-9 checks the words that reach a person and the acknowledgment of a changed training default.
// All policies and personal configuration here belong to the disclosure tests' synthetic world.

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// D-FL-6 applies to all six harnesses and both plans in the launch policy. Check the rendered words as well
// as the separate comparison of the source fixture against §2.8 and §30.13.
func TestComputeDisclosureTrainingTexts(t *testing.T) {
	texts := newTestDisclosureRegistry(t, &testDisclosureSource{policy: testDisclosurePolicy(t)}).HarnessTexts("en")
	claims := map[string][]string{
		"harness:claude":  {"Help Improve our AI models", "Settings › Privacy", "up to 5 years", "Team, Enterprise or an API key"},
		"harness:codex":   {"Improve the model for everyone", "Settings › Data controls", "by default on Free, Plus and Pro"},
		"harness:grok":    {"Improve the model", "Settings › Data Controls", "default not stated", "doesn't say where Grok Build's choice is"},
		"harness:agy":     {"Enable Telemetry", "Settings › Account", "doesn't say whether it starts on", "off for a business account"},
		"harness:gemini":  {"Gemini Code Assist Standard or Enterprise", "doesn't train", "free API key", "people may read them"},
		"harness:copilot": {"Allow GitHub to use my data for AI model training", "Disabled", "in your Copilot settings", "Enterprise aren't trained on"},
		"plan:chatgpt":    {"Improve the model for everyone", "Settings › Data controls", "as it is by default", "doesn't say whether that covers apps"},
		"plan:grok":       {"Improve the model", "Settings › Data Controls", "doesn't say whether that starts on", "whether it covers other apps that use your plan"},
	}
	for id, words := range claims {
		text, err := texts.Text(t.Context(), id, 1)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if strings.HasPrefix(id, "harness:") {
			words = append(words, "also reads your files, mail and history through ur's tools", "in any of its sessions")
			if strings.Contains(text, "With TEE only on") != testDisclosureHarnessTeeOnlyReady {
				t.Errorf("%s: the Private line does not match the floor's release", id)
			}
		}
		for _, phrase := range words {
			if !strings.Contains(text, phrase) {
				t.Errorf("%s does not say %q", id, phrase)
			}
		}
	}
}

// A raw draft cannot reach the signature step, even through a second locale the reader would drop.
func TestComputeDisclosureTrainingUnfilledChange(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	first := testAttestBuildFirst(t, builder)
	for _, translated := range []bool{false, true} {
		draft := testDisclosurePolicy(t).Disclosure("harness:claude")
		draft.SinceMs = 0
		if translated {
			draft.Locales = append(draft.Locales, &ComputePolicyDisclosureText{Locale: "de", Summary: "Test", Private: []string{"<training>"}})
		} else {
			draft.English().Exposed[1] = "<training>"
		}
		change := &ComputePolicyDisclosureChange{Change: ComputePolicyDisclosureFact, Disclosure: draft}
		_, err := builder.Build(&ComputePolicyBuildArgs{
			Previous: first.Policy,
			Changes:  &ComputePolicyChangeSet{Disclosures: []*ComputePolicyDisclosureChange{change}},
		})
		if !errors.Is(err, errComputePolicyBuildDisclosure) || !strings.Contains(err.Error(), "harness:claude") ||
			!strings.Contains(err.Error(), "<training>") {
			t.Fatalf("unfilled training, second locale %t: %v", translated, err)
		}
	}
}

// A change that starts training by default takes a new version and zero grace. No real signing key or
// release policy is needed to exercise the builder's change validation and the next run's refusal.
func TestComputeDisclosureTrainingDefaultChanges(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	const id = "harness:codex"
	ctx := t.Context()
	previous := world.source.policy
	entry := previous.Disclosure(id)
	before := entry.English().Exposed
	before[1] = strings.Replace(before[1], "as it is by default", "off by default", 1)
	if err := world.check.Require(ctx, id, ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("first task: %v", err)
	}
	if err := world.acks.Ack(ctx, testDisclosureConfirmed(id, 1)); err != nil {
		t.Fatal(err)
	}
	if err := world.check.Require(ctx, id, ""); err != nil {
		t.Fatal(err)
	}
	current := testDisclosurePolicy(t)
	update := current.Disclosure(id)
	if update.English().Exposed[1] == before[1] {
		t.Fatal("the synthetic old default must differ from the new one")
	}
	update.SinceMs, update.GraceDays = 0, 0
	change := &ComputePolicyDisclosureChange{Change: ComputePolicyDisclosureFact, Disclosure: update}
	builder := &ComputePolicyBuilder{}
	if _, err := builder.applyDisclosure(current, previous, change, world.clock.Now()); err == nil {
		t.Fatal("a changed fact kept version 1")
	}
	update.Version = 2
	if _, err := builder.applyDisclosure(current, previous, change, world.clock.Now()); err != nil {
		t.Fatal(err)
	}
	world.source.policy = current
	if err := world.check.Require(ctx, id, ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("next task was covered by the old default: %v", err)
	}
	if err := world.acks.Ack(ctx, testDisclosureConfirmed(id, 2)); err != nil {
		t.Fatal(err)
	}
	if err := world.check.Require(ctx, id, ""); err != nil {
		t.Fatal(err)
	}
}
