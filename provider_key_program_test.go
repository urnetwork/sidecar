//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Programs and schedules on a person's own provider key (DESIGN-THIRD-PASS §56.10): used only where the person picked that
// key's model for that program, and unattended only up to a limit they set, for a price somebody said.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A key's model is a personal one, whatever the person called the address; no other provider's is.
func TestProviderKeyProgramModels(t *testing.T) {
	for model, want := range map[string]bool{
		"anthropickey-claude-opus-5-5-high": true, "workkey-one": true, "openrouterkey-glm-5": true, "grok-example": true,
		"engy-claude-opus-5-5-high": false, "anthropickey": false, "anthropickey-": false, "local-monkey-3": false,
		// no provider may be called that, so it is held to the closer rule
		"key-one": true,
	} {
		if ProgramPlanModel(model) != want {
			t.Errorf("%s: personal is %v", model, !want)
		}
	}
	for _, definition := range ProviderKeyDefinitions() {
		if definition.Id == ProviderKeyCustom {
			continue
		}
		if programKeyCompanies[definition.RuleSlug()] != definition.Name {
			t.Errorf("a card calls %s %q", definition.RuleSlug(), programKeyCompanies[definition.RuleSlug()])
		}
		if id := providerKeyDisclosureIdOfSlug(definition.RuleSlug()); id != definition.DisclosureId() {
			t.Errorf("%s asks for %s", definition.RuleSlug(), id)
		}
	}
	if id := providerKeyDisclosureIdOfSlug("workkey"); id != "key:custom" {
		t.Errorf("an address asks for %s", id)
	}
}

// Only the person's own choice of that model for that agent lets a program use it.
func TestProviderKeyProgramNeedsThePick(t *testing.T) {
	program := testRunProgram(true)
	agent := &program.Agents[0]
	agent.Spec.Model = "anthropickey-claude-opus-5-5-high"
	if err := programPlanSelections(program, nil, RecordSourceApprover, nil); !errors.Is(err, ErrProgramPlanChoice) {
		t.Errorf("a key nobody picked: %v", err)
	}
	if err := programPlanSelections(program, nil, RecordSourceApprover, map[string]string{agent.Spec.Name: "anthropickey-claude-haiku-5-5"}); !errors.Is(err, ErrProgramPlanChoice) {
		t.Errorf("another model of the key: %v", err)
	}
	if err := checkProgramPlans(program); !errors.Is(err, ErrProgramPlanChoice) {
		t.Errorf("a run without the pick: %v", err)
	}
	if err := programPlanSelections(program, nil, RecordSourceApprover, map[string]string{agent.Spec.Name: agent.Spec.Model}); err != nil {
		t.Fatal(err)
	}
	if err := checkProgramPlans(program); err != nil {
		t.Errorf("a run with the pick: %v", err)
	}
	if models := programPlanModels(program); models[agent.Spec.Name] != agent.Spec.Model || len(models) != 1 {
		t.Errorf("what the run may use: %v", models)
	}
}

// The schedule's card says whose money it is, once for each key, and doesn't speak of a plan's terms.
func TestProviderKeyScheduleCard(t *testing.T) {
	card := &ProgramStandingApproval{Agents: []*ProgramStandingAgent{
		{Name: "one", Model: "anthropickey-claude-opus-5-5"}, {Name: "two", Model: "anthropickey-claude-haiku-5-5"}, {Name: "three", Model: "workkey-one"},
	}}
	lines := card.Lines()
	for _, line := range []string{
		"Nobody is watching these runs. They spend from your Anthropic key.",
		`Nobody is watching these runs. They spend from your "work" key.`,
	} {
		if strings.Count(strings.Join(lines, "\n"), line) != 1 {
			t.Errorf("not once: %q", line)
		}
	}
	if slices.Contains(lines, ProgramPlanScheduleWarning) {
		t.Error("a key's card speaks of a plan")
	}
}

// What ends an unattended run, in words that hold nothing the provider or the router said.
func TestProviderKeyScheduleStops(t *testing.T) {
	const model = "anthropickey-claude-opus-5-5"
	for name, test := range map[string]struct {
		err  error
		want error
	}{
		"the person's limit":   {err: &InferError{Code: InferErrorKeyLimit, Message: "private"}, want: ErrScheduledKeyLimit},
		"a refused key":        {err: &InferError{Code: InferErrorKeyRefused, Message: "private"}, want: ErrScheduledKeyEnded},
		"another country":      {err: &InferError{Code: InferErrorKeyRegion}, want: ErrScheduledKeyEnded},
		"a model that is gone": {err: &InferError{Code: InferErrorModelUnavailable}, want: ErrScheduledKeyEnded},
		"no price":             {err: &InferError{Code: InferErrorModelRefused, Reason: inferRefusedRuleKeyPriceUnknown}, want: ErrScheduledKeyUnbounded},
		"a rule":               {err: &InferError{Code: InferErrorModelRefused}, want: ErrScheduledKeyEnded},
		"no money left there":  {err: &InferError{Code: InferErrorKeyLimit, Reason: InferKeyLimitReasonProvider}, want: ErrScheduledKeyEnded},
		"a key not read yet":   {err: &InferError{Code: InferErrorModelRefused, Reason: inferRefusedRuleKeyUnread}},
		"a failed engine":      {err: &InferError{Code: InferErrorEngineFailed}},
		"a plan's limit":       {err: &InferError{Code: InferErrorPlanLimit}},
	} {
		if got := scheduledPlanError(model, test.err); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got := scheduledPlanError("chatgpt-example", &InferError{Code: InferErrorKeyLimit}); got != nil {
		t.Errorf("a plan's run ended as a key's: %v", got)
	}
}

// A schedule on a key runs only with a limit, a price and a copy of the key on this device, and asks the router without a
// prompt.
func TestProviderKeyScheduleCheck(t *testing.T) {
	priced, unpriced := testProviderKeyModel("claude-priced", testProviderKeyPrice(4_000_000_000)), testProviderKeyModel("claude-unpriced", nil)
	world, member, desktop, _ := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	tablet := testProviderKeyAnotherDevice(t, world, member)
	choose := func(noLimit bool) {
		t.Helper()
		if _, err := desktop.keys.SetChoices(ctx, "anthropickey", true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
			choices.NoLimit, choices.LimitNanoUsd = noLimit, 5_000_000_000
			if noLimit {
				choices.LimitNanoUsd = 0
			}
			choices.Models = []*ProviderKeyModel{priced, unpriced}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	choose(false)
	checks := 0
	run := func(device *testProviderKeyDevice, model string, answer error) error {
		return checkScheduledKeyCopy(ctx, ProgramScheduledModel{Model: model, Agent: "lead"}, func(ctx context.Context, request *InferRequest) error {
			checks += 1
			if request.Model != model || len(request.Messages) != 0 {
				t.Error("the check changed the model or sent a prompt")
			}
			return answer
		}, device.keys)
	}
	const good = "anthropickey-claude-priced"
	if err := run(desktop, good, nil); err != nil {
		t.Errorf("a limit, a price and a copy: %v", err)
	}
	if err := run(tablet, good, nil); err != ErrScheduledKeyEnded {
		t.Errorf("a device without a copy: %v", err)
	}
	if err := run(desktop, good, &InferError{Code: InferErrorKeyLimit}); err != ErrScheduledKeyLimit {
		t.Errorf("a limit reached: %v", err)
	}
	if err := run(desktop, good, &InferError{Code: InferErrorModelRefused, Reason: InferRefusedRuleConnection}); err != ErrScheduledModelAway {
		t.Errorf("a device that is offline: %v", err)
	}
	if err := run(desktop, good, errors.New("anything else")); err != ErrScheduledKeyEnded {
		t.Errorf("a check that failed: %v", err)
	}
	asked := checks
	if err := run(desktop, "anthropickey-claude-unpriced", nil); err != ErrScheduledKeyUnbounded {
		t.Errorf("a price nobody said: %v", err)
	}
	if err := run(desktop, "anthropickey-claude-other", nil); err != ErrScheduledKeyEnded {
		t.Errorf("a model that wasn't chosen: %v", err)
	}
	choose(true)
	if err := run(desktop, good, nil); err != ErrScheduledKeyUnbounded {
		t.Errorf("no limit: %v", err)
	}
	if err := desktop.keys.Refused(ctx, entry.RepoId, entry.Generation); err != nil {
		t.Fatal(err)
	}
	if err := run(desktop, good, nil); err != ErrScheduledKeyEnded {
		t.Errorf("a refused key: %v", err)
	}
	if checks != asked {
		t.Error("the router was asked about a key that can't be used")
	}
}
