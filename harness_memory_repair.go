//go:build !ios_extension && !sidecar_http

// Evidence of a repair belongs to the same private vault as the checked task. A proposal by the
// model or the fact that a retry occurred cannot manufacture an earlier failed check.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// Every occurrence keeps the link back to its run and the original person's message.
type HarnessRepairSource struct {
	Run    Id     `json:"run"`
	Source string `json:"source"`
}

// Retain only the first independent failure and a description of the successful mutations since
// that check. Do not copy file contents, shell arguments or free-form model reasoning.
type harnessRepairHistory struct {
	failed string
	edits  []string
}

// A refused edit cannot support a lesson. A second change, including to the same file, prevents
// claiming that only one change caused the repair.
func (self *harnessRepairHistory) changed(path string) {
	if self.failed == "" || path == "" || len(self.edits) >= 2 {
		return
	}
	self.edits = append(self.edits, path)
}

// A task which changed nothing after a failure cannot supply a repair even when a flaky test passed.
func (self *harnessRepairHistory) entry(run Id, task harnessPersonMessage, check harnessOutcome, limit int) (HarnessMemoryEntry, bool) {
	if check.status != "passed" || run == (Id{}) || task.id == "" || limit <= 0 || len(self.edits) == 0 || strings.TrimSpace(task.text) == "" ||
		strings.TrimSpace(check.detail) == "" || strings.TrimSpace(self.failed) == "" {
		return HarnessMemoryEntry{}, false
	}

	lesson := "The check passed after changing " + self.edits[0] + "."
	if len(self.edits) > 1 {
		lesson = "There were several changes. The record can't tell which one mattered."
	}
	return HarnessMemoryEntry{Id: NewId(), Run: run, Source: task.id, Kind: harnessMemoryRepair, Text: task.text, Ambiguous: len(self.edits) > 1,
		Why: self.failed, How: lesson, PassedCheck: check.detail, RepairSources: []HarnessRepairSource{{Run: run, Source: task.id}}}, true
}

// Redact the whole message before applying a storage bound. A truncated match cannot establish
// that two separate repairs really had the same cause. cut is the store's.
func (self *HarnessMemoryEntry) boundRepair(limit int, cut func(text string, limit int) string) {
	if self.Kind != harnessMemoryRepair || limit <= 0 {
		return
	}
	for _, field := range []*string{&self.Text, &self.Why, &self.How, &self.PassedCheck} {
		if len(*field) > limit {
			self.Ambiguous = true
			*field = cut(*field, limit)
		}
	}
}

// A normalized comparison on redacted evidence. An edit of another file or a different failure is
// a different repair. Count each source run only once, even after a retried vault transaction.
func harnessJoinRepairs(entries []HarnessMemoryEntry, limit int) []HarnessMemoryEntry {
	if limit <= 0 {
		return nil
	}
	type key struct{ failure, lesson, passed string }
	normalize := func(value string) string { return strings.ToLower(strings.Join(strings.Fields(value), " ")) }
	positions := map[key]int{}
	out := make([]HarnessMemoryEntry, 0, min(limit, len(entries)))
	for _, entry := range entries {
		if entry.Kind == harnessMemoryRepair && !entry.Ambiguous && len(entry.RepairSources) > 0 {
			id := key{failure: normalize(entry.Why), lesson: normalize(entry.How), passed: normalize(entry.PassedCheck)}
			if index, found := positions[id]; found {
				prior := &out[index]
				for _, source := range entry.RepairSources {
					if len(prior.RepairSources) >= limit {
						break
					}
					if !slices.ContainsFunc(prior.RepairSources, func(value HarnessRepairSource) bool { return source.Run == value.Run }) {
						prior.RepairSources = append(prior.RepairSources, source)
					}
				}
				continue
			}
			positions[id] = len(out)
			entry.RepairSources = slices.Clone(entry.RepairSources)
		}
		// Preserve old independent notes and preferences, newest first. Drop older rows only after
		// scanning them for earlier occurrences of a retained repair.
		out = append(out, entry)
	}
	return out[:min(limit, len(out))]
}

// A reader always sees the actual uncertainty. Legacy checked successes keep their original text.
func (self HarnessMemoryEntry) recallText() string {
	text := strings.TrimSpace(strings.Join([]string{self.Text, self.Why, self.How}, " "))
	if self.Kind != harnessMemoryRepair || len(self.RepairSources) == 0 {
		return text
	}
	seen := "seen once"
	if count := len(self.RepairSources); count == 2 {
		seen = "seen twice"
	} else if count > 2 {
		seen = fmt.Sprintf("seen %d times", count)
	}
	return text + " Passing check: " + self.PassedCheck + " (" + seen + ")"
}

// Only the direct private run may read a matching note after a failed check. Re-read the current
// vault so clearing a note, disabling memory or switching accounts takes effect before a retry.
func (self *harnessAgent) matchingRepair(ctx context.Context, failure string) string {
	if !self.controls.Memory.enabled(!self.weakHarness()) || self.memory.vault == (Id{}) || !self.mayRemember() {
		return ""
	}
	source, ok := self.harness.network.(*harnessSidecarNetwork)
	if !ok {
		return ""
	}
	// a store that has not given this device the memory yet holds up no turn
	memory, err := source.sidecar.promptHarnessMemory(ctx)
	if err != nil || memory.Disabled || memory.Vault != self.memory.vault {
		return ""
	}
	settings := self.harness.settings
	var matches []HarnessMemoryEntry
	for _, entry := range memory.Entries {
		if entry.Kind == harnessMemoryRepair && len(entry.RepairSources) > 0 && strings.EqualFold(strings.Join(strings.Fields(failure), " "), strings.Join(strings.Fields(entry.Why), " ")) {
			matches = append(matches, entry)
		}
	}
	if len(matches) == 0 {
		return ""
	}
	model, err := self.harness.modelEntry(ctx, self.currentModel())
	if err != nil {
		return ""
	}
	budget, _ := harnessWorkingBudget(settings, model.Entry)
	room := int(max(0, budget-self.contextTokens()))*settings.TokenEstimateByteCount - len(failure)
	text := harnessMemorySection("checked repairs", matches, settings.MemoryRecallCount, room)
	if text == "" || len(text) > room || self.run.Mark(ctx, HarnessMarkPrivate) != nil {
		return ""
	}
	return "\n" + text
}
