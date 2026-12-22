//go:build !ios_extension && !sidecar_http

// A provider change the person approved for this exact model and effort (§34.9).
// Validate names at every key read, availability when saving, and access again at dispatch.

package sidecar

import (
	"context"
	"fmt"
	"maps"
	"slices"
)

// Read the exact ordered choices from the models key.
func (self *harnessModelsLimits) alternates(value []byte) (map[string][]string, error) {
	object, err := parseHarnessJsonObject(value, 0, len(value))
	if err != nil {
		return nil, fmt.Errorf("%w: alternates: %v", ErrModelsKeyInvalid, err)
	}
	alternates := map[string][]string{}
	for _, member := range object.members {
		var names []string
		if err := harnessModelsDecode(value[member.valueStart:member.valueEnd], &names, harnessModelsFieldAlternates); err != nil {
			return nil, err
		}
		alternates[member.key] = names
	}
	if err := self.checkAlternates(alternates); err != nil {
		return nil, err
	}
	return alternates, nil
}

// Check model entries in deterministic order and reject empty stored lists.
func (self *harnessModelsLimits) checkAlternates(alternates map[string][]string) error {
	for _, name := range slices.Sorted(maps.Keys(alternates)) {
		if len(alternates[name]) == 0 {
			return fmt.Errorf("%w: no alternate named for %s", ErrModelsKeyInvalid, name)
		}
		if err := self.checkAlternateNames(name, alternates[name]); err != nil {
			return err
		}
	}
	return nil
}

// Require distinct providers of the same canonical model and effort.
func (self *harnessModelsLimits) checkAlternateNames(name string, names []string) error {
	model, err := InferParseModelName(name, self.infer)
	if err != nil || model.IsAlias() || model.Provider == computeLocalProvider {
		return fmt.Errorf("%w: alternates require a canonical remote model name", ErrModelsKeyInvalid)
	}
	providers := map[string]bool{model.Provider: true}
	for _, alternate := range names {
		other, err := InferParseModelName(alternate, self.infer)
		if err != nil || other.Provider == computeLocalProvider || providers[other.Provider] || model.Model != other.Model || model.Effort != other.Effort {
			return fmt.Errorf("%w: each alternate must name a different remote provider of %s at the same effort", ErrModelsKeyInvalid, name)
		}
		providers[other.Provider] = true
	}
	return nil
}

// Resolve against the base catalog. A stopped primary may still have an approved
// alternate. Only the alternate needs to be callable for this selection.
func inferAlternateCall(catalog *InferCatalog, name string, alternate string) (*InferCall, error) {
	// The broker's catalog holds no subscription, so say why before a listed model is called unknown.
	for _, named := range []string{name, alternate} {
		if parsed, err := InferParseModelName(named, catalog.settings); err == nil && planLoginIdKnown(parsed.Provider) {
			return nil, fmt.Errorf("%w: %s is a subscription's model, which has one provider and takes no alternates", ErrModelsKeyInvalid, named)
		}
	}
	primary, err := catalog.Resolve(name, "")
	if err != nil {
		return nil, err
	}
	other, err := catalog.Resolve(alternate, "")
	if err != nil {
		return nil, err
	}
	if primary.Alias || other.Alias || !primary.Entry.remote() || primary.Entry.Kind == InferCatalogKindPlan ||
		!other.Entry.remote() || other.Entry.Kind == InferCatalogKindPlan ||
		primary.Entry.Provider == other.Entry.Provider || primary.Entry.Model != other.Entry.Model ||
		primary.Effort != other.Effort || primary.Entry.Label != other.Entry.Label {
		return nil, fmt.Errorf("%w: %s must be another provider of %s with the same label and effort", ErrModelsKeyInvalid, alternate, name)
	}
	return &InferCall{Entry: other.Entry, Name: other.Name, Effort: other.Effort}, nil
}

// Resolve and check the disclosure before entering the config writer. Re-evaluate
// the model gate inside each edit attempt against the key that would be saved,
// including changes to tee_only and allow in the same confirmation.
func (self *Sidecar) inferAlternateChange(ctx context.Context, change *InferModelsChange) (func(*HarnessModelsKey) error, error) {
	limits := &harnessModelsLimits{infer: self.settings.Infer}
	names := slices.Sorted(maps.Keys(change.Alternates))
	adding := false
	for _, name := range names {
		if err := limits.checkAlternateNames(name, change.Alternates[name]); err != nil {
			return nil, err
		}
		adding = adding || 0 < len(change.Alternates[name])
	}
	if !adding {
		return change.Apply, nil
	}
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return nil, err
	}
	checker, ok := infer.router.checker.(*inferSourceChecker)
	if !ok {
		return nil, fmt.Errorf("%w: the alternate provider's policy could not be checked", ErrModelsKeyInvalid)
	}
	return checker.alternateChange(ctx, infer.router.brokerCatalog(ctx), change)
}

// Validate the proposed choices before saving and again against any concurrent settings edit.
func (self *inferSourceChecker) alternateChange(ctx context.Context, catalog *InferCatalog, change *InferModelsChange) (func(*HarnessModelsKey) error, error) {
	facts := self.read(ctx, true)
	calls := []*InferCall{}
	for _, name := range slices.Sorted(maps.Keys(change.Alternates)) {
		for _, alternate := range change.Alternates[name] {
			call, err := inferAlternateCall(catalog, name, alternate)
			if err != nil {
				return nil, err
			}
			if call.Entry.Label == ComputeLabelNone {
				if facts.policy == nil {
					return nil, fmt.Errorf("%w: no current policy for %s", ErrModelsKeyInvalid, alternate)
				}
				if err := self.checkDisclosure(inferCheckWithoutAsking(ctx), call, facts.policy); err != nil {
					return nil, err
				}
			}
			calls = append(calls, call)
		}
	}
	return func(key *HarnessModelsKey) error {
		if err := change.Apply(key); err != nil {
			return err
		}
		candidate := *facts
		candidate.key = &HarnessModelsKeyRead{Key: key}
		for _, call := range calls {
			if _, _, _, refused := self.remoteRefusal(call, &candidate, false); refused != nil {
				return refused
			}
		}
		return nil
	}, nil
}
