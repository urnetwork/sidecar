//go:build !ios_extension && !sidecar_http

// What a run taken up on another model takes back (DESIGN-COMPUTE §24.7, §7.4). A system message on a run's path adds
// its tools and sections to the ones before it, so a run continued on a model with a smaller window, a phone's of a
// run at ur.io or on a desktop, would declare every tool of the run it continues. Past the model's tool budget no call
// of it could be sent. There the new run's first system message names the tools its own set leaves out (toolsRemoved)
// and empties the sections its own leaves out. A run within its model's budget takes nothing back, so one that goes on
// with the model it had keeps the text its provider's cache holds.

package sidecar

import (
	"encoding/json"
	"slices"
)

// The member of a system message that names the tools it takes back, ahead of those it adds.
const harnessPiToolsRemovedMember = "toolsRemoved"

// The names of the tools a system message takes back, none for any other message.
func (self *HarnessPiMessage) toolsRemoved() []string {
	names := []string{}
	if self == nil || self.Role() != HarnessPiRoleSystem || !self.object.decode(harnessPiToolsRemovedMember, &names) {
		return nil
	}
	return names
}

// The tokens a request's tools and the skill sections of its system text take of the model's tool budget.
func harnessRenderedToolTokens(settings *HarnessSettings, tools []*InferTool, skillSectionByteCounts []int) int64 {
	tokens := int64(0)
	for _, byteCount := range skillSectionByteCounts {
		tokens += harnessEstimateTokens(settings, byteCount)
	}
	for _, tool := range tools {
		tokens += harnessEstimateTokens(settings, len(tool.Name)+len(tool.Description)+len(tool.Schema))
	}
	return tokens
}

// What a run that starts with entries after systems, the system messages in force where it hangs, takes back to hold
// to budget, 0 for none: the tools own leaves out, and the sections sections leaves out, each empty. Nothing where a
// message does not read, which the render then refuses and names.
func harnessContinuedTakeBack(settings *HarnessSettings, systems, entries []*HarnessPiEntry, own *harnessToolSet, sections []*HarnessPiSection, budget int64) ([]string, []*HarnessPiSection) {
	if budget <= 0 || len(systems) == 0 {
		return nil, nil
	}
	items := []*SessionRenderItem{}
	for _, entry := range slices.Concat(systems, entries) {
		item, err := json.Marshal(entry)
		if err != nil {
			return nil, nil
		}
		items = append(items, &SessionRenderItem{Item: item})
	}
	_, tools, skillSectionByteCounts, err := sessionHarnessSystem(items)
	if err != nil || harnessRenderedToolTokens(settings, tools, skillSectionByteCounts) <= budget {
		return nil, nil
	}
	removed := []string{}
	for _, tool := range tools {
		if !slices.Contains(own.names, tool.Name) {
			removed = append(removed, tool.Name)
		}
	}
	written := map[string]bool{}
	for _, section := range sections {
		written[section.Name] = true
	}
	emptied := []*HarnessPiSection{}
	for _, entry := range systems {
		held, _ := harnessPiSystemSections(entry.Message())
		for _, section := range held {
			if !written[section.Name] {
				written[section.Name] = true
				emptied = append(emptied, &HarnessPiSection{Name: section.Name})
			}
		}
	}
	return removed, emptied
}
