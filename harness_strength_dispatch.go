//go:build !ios_extension && !sidecar_http

// The signed selection fixes a new run's strength (§42.6). Calls, including compaction, still use the
// current provider pin and admission rules. Neither a policy refresh nor switching models changes the
// prompt, tools or reminders of an existing run. Reopen also reads pre-CO-96 transitions.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// A policy refresh caused this historical change of model or strength.
const HarnessModelChangedByPolicy = "policy"

// The model_change member naming the strength a run started with. An older record without it ran strong.
const harnessModelChangeStrengthMember = "harnessStrength"

// The Pi customType whose data names the last system entry a change in strength needs to take effect.
const harnessStrengthTransitionCustomType = "ur-harness-mode-transition"

// The last system entry a strength transition expects, and whether entry starts such a transition.
func harnessStrengthTransitionTail(entry *HarnessPiEntry) (string, bool) {
	if entry == nil || entry.Type() != HarnessPiEntryCustom || entry.object.str("customType") != harnessStrengthTransitionCustomType {
		return "", false
	}
	return entry.object.str("data"), true
}

// A router that admits a call only under the catalog selection its context was built from: INFER's own and a
// Sidecar's adapter to it. expected nil admits the call as Infer does; observed, where given, receives the dispatch.
type harnessSelectionRouter interface {
	inferObserved(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error)
}

// The strength at a new run’s start is the signed default or measurement where the router binds calls
// to that selection. A router that cannot bind the selection always uses the strong harness.
func (self *Harness) selectionStrength(selection *InferCatalogResolution) HarnessStrength {
	if selection == nil || selection.Entry == nil {
		return HarnessStrengthStrong
	}
	if _, binds := self.router.(harnessSelectionRouter); !binds {
		return HarnessStrengthStrong
	}
	return selection.Entry.HarnessStrength.effective()
}

// The strength a model_change records, strong where it names none.
func harnessModelChangeStrength(entry *HarnessPiEntry) HarnessStrength {
	if strength := entry.object.str(harnessModelChangeStrengthMember); strength != "" {
		return HarnessStrength(strength).effective()
	}
	if entry.object.str("harnessMode") == "lean" {
		return HarnessStrengthWeak
	}
	return HarnessStrengthStrong
}

// A model_change entry naming the strength the run started with.
func newHarnessStrengthChangeEntry(parentId string, now time.Time, change *HarnessPiModelChange, strength HarnessStrength) *HarnessPiEntry {
	entry := NewHarnessPiModelChangeEntry(NewHarnessPiEntryId(), parentId, now, change)
	entry.object.set(harnessModelChangeStrengthMember, string(strength.effective()))
	return entry
}

// The strength the agent's context was built for.
func (self *harnessAgent) contextStrength() HarnessStrength {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.strength.effective()
}

// Whether the agent's context is weak.
func (self *harnessAgent) weakHarness() bool {
	return self.contextStrength() == HarnessStrengthWeak
}

// A refusal of a model change for selection, saying why, which the failure choice offers alternatives to.
func harnessSelectionRefusal(selection *InferCatalogResolution, format string, a ...any) *InferError {
	return &InferError{Code: InferErrorModelRefused, Model: selection.Name, Message: fmt.Sprintf(format, a...)}
}

// Rechecks the rendered turn against the selection, including retained declarations from a reopened or continued run.
func (self *harnessAgent) checkRenderedToolBudget(selection *InferCatalogResolution, request *InferRequest) *InferError {
	if _, binds := self.harness.router.(harnessSelectionRouter); !binds {
		return nil
	}
	if 0 < len(request.Tools) && !selection.Entry.Tools {
		return harnessSelectionRefusal(selection, "the model calls no tools, and the run declares %d", len(request.Tools))
	}
	self.stateLock.Lock()
	strongSmall := self.strength.effective() == HarnessStrengthStrong && self.toolSet.small
	self.stateLock.Unlock()
	settings := self.harness.settings
	if strongSmall && !slices.ContainsFunc(request.Tools, func(tool *InferTool) bool {
		return !slices.Contains(settings.SmallToolNames, tool.Name)
	}) {
		return nil
	}
	var tokens int64
	for _, byteCount := range request.harnessSkillSectionByteCounts {
		tokens += harnessEstimateTokens(settings, byteCount)
	}
	for _, tool := range request.Tools {
		tokens += harnessEstimateTokens(settings, len(tool.Name)+len(tool.Description)+len(tool.Schema))
	}
	if budget := harnessToolBudget(settings, selection.Entry); budget < tokens {
		return harnessSelectionRefusal(selection, "the run's tools and skill take %d tokens, past the model's tool budget of %d", tokens, budget)
	}
	return nil
}

// Changes the model only if it can serve the run's existing tools and prompt within its budget.
// Only a new run can take the target model's default or measurement.
func (self *harnessAgent) changeSelection(ctx context.Context, selection *InferCatalogResolution, previous string, changedBy string) error {
	settings := self.harness.settings
	strength, tools, leaf := func() (HarnessStrength, *harnessToolSet, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.strength.effective(), self.toolSet, self.leafNodeId
	}()
	if len(tools.names) > 0 && !selection.Entry.Tools {
		return harnessSelectionRefusal(selection, "the model calls no tools, and the run declares %d", len(tools.names))
	}
	skill, err := self.harness.skill.Text(self.profile)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessSkillUnavailable, err)
	}
	tokens := tools.tokens(settings, harnessStrengthSkillText(strength, self.harness.withThreadGuidance(strength, self.controls, skill)))
	if budget := harnessToolBudget(settings, selection.Entry); !(strength == HarnessStrengthStrong && tools.small) && tokens > budget {
		return harnessSelectionRefusal(selection, "the run's tools and skill take %d tokens, past the model's tool budget of %d", tokens, budget)
	}
	change := newHarnessStrengthChangeEntry(leaf, self.harness.clock.Now(), &HarnessPiModelChange{
		Provider: selection.Entry.Provider, ModelId: selection.Name, PreviousModelId: previous, ChangedBy: changedBy,
	}, strength)
	cacheBreak := InferCacheBreakModelChange
	if self.effortChangeOnly(ctx, previous, selection) {
		cacheBreak = InferCacheBreakSettingChange
	}
	inBand := previous != selection.Name && cacheBreak == InferCacheBreakSettingChange && self.harness.apiForm(selection).changesSettingsInBand()
	if err := self.journalWith(ctx, change, nil, false, ""); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.model, self.spends = selection.Name, harnessRunBudgetBinds(selection.Entry)
	if !inBand {
		self.noteCacheBreakWithLock(cacheBreak)
	}
	return nil
}

// sections over earlier, by name, in order.
func harnessMergeSections(earlier []*HarnessPiSection, sections []*HarnessPiSection) []*HarnessPiSection {
	merged := slices.Clone(earlier)
	for _, section := range sections {
		index := slices.IndexFunc(merged, func(held *HarnessPiSection) bool { return held.Name == section.Name })
		if index < 0 {
			merged = append(merged, section)
		} else {
			merged[index] = section
		}
	}
	return merged
}

// The system message a branch hanging from a node before the newest strength change carries, so a compaction's call
// renders the prompt of the strength it is admitted in: the sections the strength changes gave. A compaction sends no tools.
func (self *harnessAgent) newStrengthPatch(parentId string) *HarnessPiEntry {
	sections := func() []*HarnessPiSection {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.strengthPatchSections)
	}()
	now := self.harness.clock.Now()
	return NewHarnessPiMessageEntry(NewHarnessPiEntryId(), parentId, now, NewHarnessPiSystemMessage(sections, nil, now.UnixMilli()))
}

// The strength a reopened run is in: its path's newest model_change's, strong where none names one.
func harnessRecordedStrength(path []*HarnessJournalNode) HarnessStrength {
	strength := HarnessStrengthStrong
	for _, node := range path {
		if node.Entry != nil && node.Entry.Type() == HarnessPiEntryModelChange {
			strength = harnessModelChangeStrength(node.Entry)
		}
	}
	return strength
}

// The model a reopened run runs on: its path's newest model_change's, else the registry's.
func harnessRecordedModel(path []*HarnessJournalNode, registered string) string {
	model := registered
	for _, node := range path {
		if node.Entry != nil && node.Entry.Type() == HarnessPiEntryModelChange {
			if name := node.Entry.object.str("modelId"); name != "" {
				model = name
			}
		}
	}
	return model
}
