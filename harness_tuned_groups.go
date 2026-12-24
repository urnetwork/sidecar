//go:build !ios_extension && !sidecar_http

// What a tuning reads of a model before it plays anything (DESIGN-THIRD-PASS entry 4, §55.4): the entry it measures and
// the groups of switches it tries on it.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// One group of switches a tuning tries together, each turned the other way from the release's.
type HarnessTunedGroup struct {
	// checks, reminders or lessons.
	Name     string
	Settings HarnessTunedSettings
}

// The groups worth trying on entry at effort, in the order they are tried. A switch that changes nothing for this model
// is left out: a reminder a weak model never gets, or a lesson the release doesn't have for it at this effort.
func HarnessTunedGroups(entry *InferCatalogEntry, effort InferEffort) []HarnessTunedGroup {
	strong := entry.HarnessStrength.effective() == HarnessStrengthStrong
	release := HarnessModelSettings{}
	if entry.HarnessSettings != nil {
		release = *entry.HarnessSettings
	}
	turned := func(value HarnessSwitch, fallback bool) HarnessSwitch {
		if value.enabled(fallback) {
			return HarnessSwitchOff
		}
		return HarnessSwitchOn
	}
	groups := []HarnessTunedGroup{{Name: "checks", Settings: HarnessTunedSettings{
		ParseGates:   turned(release.ParseGates, strong),
		FreshRetries: turned(release.FreshRetries, strong),
		Guards:       turned(release.Guards, strong),
	}}}
	if strong {
		groups = append(groups, HarnessTunedGroup{Name: "reminders", Settings: HarnessTunedSettings{BatchReminders: turned(release.BatchReminders, true)}})
	}
	lessons := HarnessTunedSettings{}
	if pack := entry.Amplifiers.TeacherPack.content(); pack != nil && pack.Effort == effort {
		lessons.TeacherPack = turned(release.TeacherPack, strong)
	}
	if entry.Amplifiers.TunedPrompt != "" {
		lessons.TunedPrompt = turned(release.TunedPrompt, strong)
	}
	if lessons != (HarnessTunedSettings{}) {
		groups = append(groups, HarnessTunedGroup{Name: "lessons", Settings: lessons})
	}
	return groups
}

// The settings with other's switches over them.
func (self HarnessTunedSettings) Join(other HarnessTunedSettings) HarnessTunedSettings {
	for name, value := range other.switches() {
		if *value != HarnessSwitchDefault {
			self, _ = self.With(name, *value == HarnessSwitchOn)
		}
	}
	return self
}

// The efforts a tuning tries on entry, from low up, with the release's among them even where it lies lower.
func HarnessTunedEfforts(entry *InferCatalogEntry) []InferEffort {
	low := slices.Index(inferEffortOrder, InferEffortLow)
	efforts := []InferEffort{}
	for rank, effort := range inferEffortOrder {
		if slices.Contains(entry.Efforts, effort) && (low <= rank || effort == entry.DefaultEffort) {
			efforts = append(efforts, effort)
		}
	}
	return efforts
}

// The name our own signed list has for a model, whoever serves it, or nothing where it isn't there. name is as a provider
// says it, with or without its maker's name before a slash. What a plan or a person's own key lists isn't our list.
func (self *Sidecar) HarnessListedModel(ctx context.Context, name string) (string, error) {
	router, err := self.InferRouter()
	if err != nil {
		return "", err
	}
	catalog, err := router.Catalog(ctx)
	if err != nil {
		return "", err
	}
	return harnessListedModel(catalog, name), nil
}

// HarnessListedModel in a catalog.
func harnessListedModel(catalog *InferCatalog, name string) string {
	bare := func(name string) string { return name[strings.LastIndexByte(name, '/')+1:] }
	for _, entry := range catalog.Entries() {
		switch entry.Kind {
		case InferCatalogKindLocal, InferCatalogKindTee, InferCatalogKindDirect:
			if strings.EqualFold(entry.Model, bare(name)) || entry.Remote != nil && strings.EqualFold(bare(entry.Remote.ProviderModelId), bare(name)) {
				return entry.Model
			}
		}
	}
	return ""
}

// The catalog's entry for a model named without its effort, a copy, as this device may call it now.
func (self *Sidecar) HarnessTunedEntry(ctx context.Context, model string) (*InferCatalogEntry, error) {
	router, err := self.InferRouter()
	if err != nil {
		return nil, err
	}
	catalog, err := inferCatalogForModel(ctx, router, model)
	if err != nil {
		return nil, err
	}
	resolution, err := catalog.Resolve(model, "")
	if err != nil {
		return nil, err
	}
	if HarnessTunedModel(resolution.Entry) != model {
		return nil, fmt.Errorf("%w: name the model without its effort", ErrHarnessTunedInvalid)
	}
	return resolution.Entry, nil
}
