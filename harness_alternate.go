//go:build !ios_extension && !sidecar_http

// Provider selection from the person's model-failure offer (§7.4, §34.9).
// The tool surface exposes neither this selection nor the mutation it can
// authorize. Keep the one-call choice off the agent's persistent model.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
)

const HarnessFailureAnotherProvider = "Another provider of this model"

// One confirmed route for the next attempt on this exact model.
type harnessProviderChoice struct {
	model string
	name  string
}

// Offer only callable providers of the same model and effort.
func (self *harnessAgent) offerProviders(ctx context.Context) []string {
	router := self.harness.turnRouter()
	if router == nil {
		return nil
	}
	checker, ok := router.checker.(*inferSourceChecker)
	if !ok {
		return nil
	}
	catalog := router.brokerCatalog(ctx)
	primary, err := catalog.Resolve(self.currentModel(), "")
	if err != nil || !primary.Entry.remote() || primary.Entry.Kind.personal() {
		return nil
	}
	facts := checker.read(ctx, true)
	names := []string{}
	for _, entry := range catalog.Entries() {
		if !entry.remote() || entry.Kind.personal() || entry.Provider == primary.Entry.Provider || entry.Model != primary.Entry.Model || entry.Label != primary.Entry.Label {
			continue
		}
		route := &inferAlternate{name: entry.Name(primary.Effort), once: true}
		if checker.alternateSelection(ctx, catalog, facts, primary, route) != nil {
			names = append(names, route.name)
		}
	}
	slices.Sort(names)
	return names
}

// A settings edit made only after a confirmed "always". Append to the
// current list inside the writer so a concurrent picker edit survives.
func (self *Sidecar) rememberAlternate(ctx context.Context, model, name string) error {
	change := &InferModelsChange{Alternates: map[string][]string{model: {name}}}
	checked, err := self.inferAlternateChange(ctx, change)
	if err != nil {
		return err
	}
	content, err := json.Marshal(change)
	if err != nil {
		return err
	}
	saving := &harnessSaving{save: HarnessSaveModels, content: content, facts: inferModelsFacts(change)}
	_, err = self.SetModelsKey(ctx, (&MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}).of(saving), func(key *HarnessModelsKey) error {
		previous := key.Alternates[model]
		if err := checked(key); err != nil {
			return err
		}
		if !slices.Contains(previous, name) {
			previous = append(previous, name)
		}
		key.Alternates[model] = previous
		return nil
	})
	return err
}

// Distinguish a one-time retry from an edit to the person's model settings.
func (self *harnessAgent) pickProvider(ctx context.Context, names []string) (bool, *harnessRunEnd) {
	model := self.currentModel()
	choose := func(title string, options []string, purpose HarnessUiPurpose, facts *HarnessUiFacts) string {
		if len(options) == 0 {
			return ""
		}
		answer, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{Method: HarnessUiSelect, Title: title, Options: options, Purpose: purpose, Facts: facts})
		if err != nil || answer.Cancelled || answer.Value == nil || !slices.Contains(options, *answer.Value) {
			return ""
		}
		return *answer.Value
	}
	name := choose(HarnessFailureAnotherProvider, names, HarnessUiPurposeProvider, &HarnessUiFacts{Model: model})
	if name == "" {
		return false, nil
	}
	switch choose("Use "+name+" for "+model+"?", []string{"once", "always"}, HarnessUiPurposeProviderScope, &HarnessUiFacts{Model: model, Provider: name}) {
	case "once":
	case "always":
		router, ok := self.harness.router.(*harnessSidecarRouter)
		if !ok {
			return false, nil
		}
		if end := self.rememberedProvider(model, name, router.sidecar.rememberAlternate(ctx, model, name)); end != nil {
			return false, end
		}
	default:
		return false, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.providerChoice = &harnessProviderChoice{model: model, name: name}
	return true, nil
}

// What came of remembering a provider that the person chose for always. One who then didn't confirm it with their
// browser's key has it for this once, and the run says that their settings stay as they are.
func (self *harnessAgent) rememberedProvider(model, name string, err error) *harnessRunEnd {
	switch {
	case err == nil:
	case errors.Is(err, ErrSidecarActPresence):
		// one of the Harness's own events, which emit's way refuses
		if _, err := self.harness.publishEvent(self.id, newHarnessEventOf(HarnessEventProviderOnce, "provider", name, "model", model), nil); err != nil {
			self.harness.log.Warningf("[harness]a provider used once wasn't said: %v", err)
		}
	default:
		return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
	}
	return nil
}

// Consume the pending selection once, even if the agent has changed models.
func (self *harnessAgent) takeProviderChoice(model string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	choice := self.providerChoice
	self.providerChoice = nil
	if choice == nil || model != choice.model {
		return ""
	}
	return choice.name
}
