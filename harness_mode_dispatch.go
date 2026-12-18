//go:build !ios_extension && !sidecar_http

// An agent's mode stays with the model selection each of its calls is admitted under (HARNESS-MODES's runtime
// contracts; DESIGN-COMPUTE §7.4, §6.4). A main turn and a compaction resolve the agent's model once, bring the context
// to that selection's mode, render, and send the request bound to the selection, so a signed same-name repin between
// the render and admission is refused before any provider sees the request (inferSelectionRefused), and the turn
// builds its context once more on the same model (harness_retry.go).
//
// The mode a run is in is recorded: each model_change names it in its harnessMode member, a run's first included, and a
// change of mode alone, a policy refresh's, is a model_change of the same name by policy. Where the mode changes the
// Harness journals a system message after it that gives the mode's skill section and adds the mode's tools, those past
// HarnessSettings.SystemToolByteCount in the system messages right after it, as a run's start does, so each stays
// within the session record's item; as at a start, every one of them is checked against that item before any of the
// change is written, so a declaration that cannot fit even on its own refuses the change whole (model_refused) and the
// run keeps its model and mode. A custom entry before a mode-changing selection names the last system message
// so Reopen can recover the previous path after an interruption. A later system message cannot take a tool back, so
// the run keeps declaring the tools it had. A genuine model change checks the declared tools and the skill against
// the new model's tool budget and tool support first, and refuses the change where they do not fit. Reopen reads the
// mode from the run's own record, and the next call records any change the current policy makes.
//
// Lean runs only on a router that admits a call under its selection (harnessSelectionRouter): elsewhere every model
// runs guided. A lean run whose run budget the Harness's ledger enforces takes that budget as its turn limit, with
// HarnessSettings.LeanMaxTurnCount as the backstop; one with no enforced run budget keeps guided's turn cap
// (harness_run_budget.go's turnCap).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Who changed a run's model or mode where the selected model's verified record did: a signed policy refresh that
// repinned the name or measured another mode.
const HarnessModelChangedByPolicy = "policy"

// The model_change member naming the mode the run is in from that change on. An older record without it ran guided.
const harnessModelChangeModeMember = "harnessMode"

// The Pi customType whose data names the last system entry a mode change needs to take effect.
const harnessModeTransitionCustomType = "ur-harness-mode-transition"

// The last system entry a mode transition expects, and whether entry starts such a transition.
func harnessModeTransitionTail(entry *HarnessPiEntry) (string, bool) {
	if entry == nil || entry.Type() != HarnessPiEntryCustom || entry.object.str("customType") != harnessModeTransitionCustomType {
		return "", false
	}
	return entry.object.str("data"), true
}

// A router that admits a call only under the catalog selection its context was built from: INFER's own and a
// Sidecar's adapter to it. expected nil admits the call as Infer does; observed, where given, receives the dispatch.
type harnessSelectionRouter interface {
	inferObserved(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error)
}

// The mode an agent runs selection in: the verified record's where the router binds calls to their selection, guided
// otherwise and wherever the record measures none.
func (self *Harness) selectionMode(selection *InferCatalogResolution) HarnessMode {
	if selection == nil || selection.Entry == nil {
		return HarnessModeGuided
	}
	if _, binds := self.router.(harnessSelectionRouter); !binds {
		return HarnessModeGuided
	}
	return selection.Entry.HarnessMode.effective()
}

// The mode a model_change records, guided where it names none.
func harnessModelChangeMode(entry *HarnessPiEntry) HarnessMode {
	return HarnessMode(entry.object.str(harnessModelChangeModeMember)).effective()
}

// A model_change entry naming the mode the run is in from it on.
func newHarnessModeChangeEntry(parentId string, now time.Time, change *HarnessPiModelChange, mode HarnessMode) *HarnessPiEntry {
	entry := NewHarnessPiModelChangeEntry(NewHarnessPiEntryId(), parentId, now, change)
	entry.object.set(harnessModelChangeModeMember, string(mode.effective()))
	return entry
}

// The mode the agent's context was built for.
func (self *harnessAgent) contextMode() HarnessMode {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.mode.effective()
}

// Whether the agent's context is lean.
func (self *harnessAgent) leanMode() bool {
	return self.contextMode() == HarnessModeLean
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
	guidedSmall := self.mode.effective() == HarnessModeGuided && self.toolSet.small
	self.stateLock.Unlock()
	settings := self.harness.settings
	if guidedSmall && !slices.ContainsFunc(request.Tools, func(tool *InferTool) bool {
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

// Brings the context to the current verified record of its own model before a call on it: a policy change of mode is
// recorded and applied as changeSelection says.
func (self *harnessAgent) alignSelection(ctx context.Context, selection *InferCatalogResolution) error {
	if self.harness.selectionMode(selection) == self.contextMode() {
		return nil
	}
	return self.changeSelection(ctx, selection, selection.Name, HarnessModelChangedByPolicy)
}

// Moves the agent to selection, previous being the model it ran on, as the file header says: checks that the
// declarations the run keeps fit selection, then journals the model_change and, where the mode changes, the system
// message of the new mode, then the system messages adding the tools past HarnessSettings.SystemToolByteCount. Answers
// model_refused where they do not fit the model or one of those system messages does not fit the session record's item,
// with nothing journaled, and a journal's error, which ends the run.
func (self *harnessAgent) changeSelection(ctx context.Context, selection *InferCatalogResolution, previous string, changedBy string) error {
	settings := self.harness.settings
	mode := self.harness.selectionMode(selection)
	current, toolSet, saltLine, headExtra := func() (HarnessMode, *harnessToolSet, string, []string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.mode.effective(), self.toolSet, self.saltLine, self.headExtra
	}()
	skillText, err := self.harness.skill.Text(self.profile)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessSkillUnavailable, err)
	}
	budget := harnessToolBudget(settings, selection.Entry)
	next := toolSet
	var sections []*HarnessPiSection
	var added []*HarnessPiTool
	if mode != current {
		var scheduled *programScheduledRun
		if self.run != nil {
			scheduled = self.run.schedule
		}
		target, err := scheduled.toolSet(settings, self.harness.tools, mode, self.profile, self.spec.Tools, skillText, budget)
		if err != nil {
			return harnessSelectionRefusal(selection, "the %s mode's tools do not fit the model: %v", mode, err)
		}
		next = toolSet.union(target)
		sections = []*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: inferCacheSaltText(saltLine, harnessModeSkillText(mode, self.harness.threadsTaught(), skillText))}}
		for _, skill := range next.skills {
			if !slices.Contains(toolSet.skills, skill) {
				sections = append(sections, &HarnessPiSection{Name: skill.Name, Text: skill.Text})
			}
		}
		for i, name := range next.names {
			// a tool the head already lists beyond the set, a child's parent's (harness_cache_affinity.go), is declared once
			if !slices.Contains(toolSet.names, name) && !slices.Contains(headExtra, name) {
				tool := next.tools[i]
				added = append(added, &HarnessPiTool{Name: name, Description: tool.Description(), Parameters: tool.Schema()})
			}
		}
	}
	if 0 < len(next.names) && !selection.Entry.Tools {
		return harnessSelectionRefusal(selection, "the model calls no tools, and the run declares %d", len(next.names))
	}
	// the guided small set is taken unchecked at a start, and so here
	if tokens := next.tokens(settings, harnessModeSkillText(mode, self.harness.threadsTaught(), skillText)); !(mode == HarnessModeGuided && next.small) && budget < tokens {
		return harnessSelectionRefusal(selection, "the run's tools and skill take %d tokens, past the model's tool budget of %d", tokens, budget)
	}
	leaf := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId
	}()
	modelChange := &HarnessPiModelChange{Provider: selection.Entry.Provider, ModelId: selection.Name,
		PreviousModelId: previous, ChangedBy: changedBy}
	now := self.harness.clock.Now()
	// the next call's prefix moves here: another model's cache, or the new mode's system text and tools, or the same
	// model's effort, a setting the prefix counts that this build's forms change only by a break (D-CACHE-27)
	cacheBreak := InferCacheBreakModelChange
	if previous == selection.Name || self.effortChangeOnly(ctx, previous, selection) {
		cacheBreak = InferCacheBreakSettingChange
	}
	if mode == current {
		inBand := previous != selection.Name && cacheBreak == InferCacheBreakSettingChange && self.harness.apiForm(selection).changesSettingsInBand()
		change := newHarnessModeChangeEntry(leaf, now, modelChange, mode)
		if err := self.journalWith(ctx, change, nil, false, ""); err != nil {
			return err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.model = selection.Name
		if !inBand {
			self.noteCacheBreakWithLock(cacheBreak)
		}
		return nil
	}
	transitionId := NewHarnessPiEntryId()
	change := newHarnessModeChangeEntry(transitionId, now, modelChange, mode)
	toolRuns := harnessPiToolRuns(added, settings.SystemToolByteCount)
	patches := harnessPiSystemEntries(change.Id(), sections, toolRuns, now)
	// every system message before any entry of the change, as journalStart checks a start's: a declaration the session
	// record refuses even on its own leaves no transition, model_change or partial chain behind
	if err := self.checkSystemEntries(patches, false); err != nil {
		if errors.Is(err, ErrSessionNodeRefused) {
			return harnessSelectionRefusal(selection, "the %s mode's system messages do not fit the session record: %v", mode, err)
		}
		return err
	}
	systemNodeId := patches[len(patches)-1].Id()
	tail, _ := json.Marshal(systemNodeId)
	transition := NewHarnessPiCustomEntry(transitionId, leaf, now, harnessModeTransitionCustomType, tail)
	for _, entry := range append([]*HarnessPiEntry{transition, change}, patches...) {
		if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.model = selection.Name
	self.mode = mode
	self.toolSet = next
	self.leafNodeId = systemNodeId
	self.systemNodeId = systemNodeId
	for _, node := range self.contextNodes {
		node.needsModePatch = true
	}
	self.modePatchSections = harnessMergeSections(self.modePatchSections, sections)
	if _, _, declared := next.tool(AgentToolWorkPlan); declared {
		self.workPlanReminder.toolNotDeclared = false
	}
	self.noteCacheBreakWithLock(cacheBreak)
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

// The system message a branch hanging from a node before the newest mode change carries, so a compaction's call
// renders the prompt of the mode it is admitted in: the sections the mode changes gave. A compaction sends no tools.
func (self *harnessAgent) newModePatch(parentId string) *HarnessPiEntry {
	sections := func() []*HarnessPiSection {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.modePatchSections)
	}()
	now := self.harness.clock.Now()
	return NewHarnessPiMessageEntry(NewHarnessPiEntryId(), parentId, now, NewHarnessPiSystemMessage(sections, nil, now.UnixMilli()))
}

// The mode a reopened run is in: its path's newest model_change's, guided where none names one.
func harnessRecordedMode(path []*HarnessJournalNode) HarnessMode {
	mode := HarnessModeGuided
	for _, node := range path {
		if node.Entry != nil && node.Entry.Type() == HarnessPiEntryModelChange {
			mode = harnessModelChangeMode(node.Entry)
		}
	}
	return mode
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
