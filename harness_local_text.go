//go:build !ios_extension && !sidecar_http

// What an agent gets where its model runs on this device (DESIGN-COMPUTE §60.7a, §61.7). Such a model has a small window and
// so the small set of tools, which gains ur_bash and evs_repos there (HarnessSettings.LocalToolNames), and a small one opens no skill to
// learn ur, so its system text says how (HarnessSettings.LocalStandingText, skill_standing_local.md). The text goes with
// ur_bash: an agent that may not call it isn't told of it. An agent on any other model has neither, and its requests stay
// as they were. A small model also looks around with scripts, so those may read before the run's first plan, and only their
// first change waits for it (harnessAgent.onDevice; harness_deadline_plan.go).

package sidecar

import "slices"

// The text's section in the system message, which comes after the skills' and before the person's own instructions.
const harnessLocalTextSection = "local_standing"

// The settings for an agent on entry's model.
func (self *HarnessSettings) localFor(entry *InferCatalogEntry) *HarnessSettings {
	if entry == nil || entry.Kind != InferCatalogKindLocal || len(self.LocalToolNames) == 0 {
		return self
	}
	settings := *self
	settings.SmallToolNames = slices.Clone(self.SmallToolNames)
	for _, name := range self.LocalToolNames {
		if !slices.Contains(settings.SmallToolNames, name) {
			settings.SmallToolNames = append(settings.SmallToolNames, name)
		}
	}
	return &settings
}

// Adds the text on ur to the set of an agent on entry's model.
func (self *harnessToolSet) localText(settings *HarnessSettings, entry *InferCatalogEntry) {
	if entry == nil || entry.Kind != InferCatalogKindLocal || settings.LocalStandingText == "" || !slices.Contains(self.names, HarnessToolUrBash) {
		return
	}
	self.skills = append(slices.Clone(self.skills), &HarnessToolSkill{Name: harnessLocalTextSection, Text: settings.LocalStandingText})
}

// Empties the text for a run that continues one that had it and has none itself.
func harnessLocalTextCleared(systems []*HarnessPiEntry, sections []*HarnessPiSection) []*HarnessPiSection {
	named := func(section *HarnessPiSection) bool { return section.Name == harnessLocalTextSection }
	if slices.ContainsFunc(sections, named) {
		return nil
	}
	held := false
	for _, entry := range systems {
		patch, _ := harnessPiSystemSections(entry.Message())
		if index := slices.IndexFunc(patch, named); 0 <= index {
			held = patch[index].Text != ""
		}
	}
	if !held {
		return nil
	}
	return []*HarnessPiSection{{Name: harnessLocalTextSection}}
}
