//go:build !ios_extension && !sidecar_http && !js && !plan9 && !wasip1

// Prepares the Harness-authored situation entry for one new prompt (DESIGN-COMPUTE §33.8).

package sidecar

import (
	"context"
	"slices"
)

// A custom message, distinct from a person's words, tool output and the compaction instruction.
const harnessSituationCustomType = "ur-harness-situation"

// What the turn owner knows for this prompt. The input count includes the conversation, the pending words
// and images, system text, tool schemas and framing, excluding only the note's text. An unknown count
// withholds the note. The counter, where available, belongs to this selection.
type harnessSituationPrompt struct {
	selection   *InferCatalogResolution
	inputTokens int64
	settings    *HarnessSituationSettings
	countTokens func(string) (int64, error)
}

// Prepares a separate context entry on the current leaf, without changing the journal or the request.
// The turn owner must journal it before the prompt's first message and admit the same selection. A stale
// selection needs a fresh projection. A steer, retry or resume does not open another prompt.
func (self *harnessAgent) situationEntry(ctx context.Context, prompt *harnessSituationPrompt) *HarnessPiEntry {
	if ctx.Err() != nil || prompt == nil || prompt.selection == nil || prompt.selection.Entry == nil || prompt.inputTokens <= 0 {
		return nil
	}
	selection := *prompt.selection
	inputTokens := prompt.inputTokens
	entry := selection.Entry
	window, output := entry.ContextWindow, entry.MaxOutput
	mode, policy := entry.HarnessMode, entry.policyModel
	if entry.Kind != InferCatalogKindLocal && entry.Kind != InferCatalogKindTee && entry.Kind != InferCatalogKindDirect {
		return nil
	}
	if selection.Name == "" || selection.Name != entry.Name(selection.Effort) || !slices.Contains(entry.Efforts, selection.Effort) ||
		entry.Unavailable != "" || output <= 0 || window <= output {
		return nil
	}
	settings := self.harness.settings
	threshold, _ := harnessCompactionThresholds(settings, window)
	if threshold <= 0 || window < threshold {
		return nil
	}
	// Keep both the model's full answer and the compaction reserve available. A note alone must never
	// cause a compaction or displace even one token of the prompt.
	room := min(threshold, window-output)
	if room <= inputTokens {
		return nil
	}
	limits := prompt.settings.limits()
	limits.TokenCount = min(limits.TokenCount, room-inputTokens)
	if limits.TokenCount <= 0 || limits.ByteCount <= 0 {
		return nil
	}
	count := prompt.countTokens
	if count == nil {
		// Only the absence of a tokenizer permits an estimate. Never retry a failed counter as an estimate.
		count = func(text string) (int64, error) {
			return harnessEstimateTokens(settings, len(text)), nil
		}
	}
	position := func() (string, string, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.model, self.systemNodeId, self.leafNodeId
	}
	model, system, leaf := position()
	number := self.run.PromptCount()
	if number == 0 || model != selection.Name || system == "" || leaf == "" {
		return nil
	}
	text := self.harness.situationNote(ctx, self.id, self.run.Id(), &limits, count)
	current, currentSystem, currentLeaf := position()
	if text == "" || ctx.Err() != nil || current != model || currentSystem != system || currentLeaf != leaf ||
		number != self.run.PromptCount() || inputTokens != prompt.inputTokens || prompt.selection == nil || *prompt.selection != selection ||
		entry.ContextWindow != window || entry.MaxOutput != output || entry.HarnessMode != mode || entry.policyModel != policy ||
		entry.Unavailable != "" || entry.Name(selection.Effort) != model || !slices.Contains(entry.Efforts, selection.Effort) {
		return nil
	}
	return NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), harnessSituationCustomType, text, false)
}
