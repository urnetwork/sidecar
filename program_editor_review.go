//go:build !ios_extension && !sidecar_http

// The editor's review and decision boundaries (QD-2058). Each transition consumes its exact prior token.
// A stopped process loses the tokens. No proposal, edit or discarded preview writes a program or archive.
package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// A live editor holds the frozen, scanned parent and its checked revision. Its candidate and citations
// are retained only until the review expires. A claimed slot still counts against the memory limit.
type programEditorHeld struct {
	parent      *programExportReview
	version     Id
	goalDigest  [sha256.Size]byte
	projected   [sha256.Size]byte
	goalRemoved map[string]int
	shown       ProgramEditorReview
	proposal    *Program
	citations   []ProgramEditorCitation
	untrusted   bool
	accepted    Id
	busy        bool
}

// Every choice applies to the same enrollment, signed source version and default model. A prior
// acknowledgment can be replaced by a new one for the displayed disclosure, never inferred from the press.
func (self *ProgramExport) editorCurrent(ctx context.Context, held *programEditorHeld, requireModel bool) bool {
	if !held.parent.current(ctx) || listenersSidecarTagged(self.host) {
		return false
	}
	source, err := self.read(ctx, held.shown.ProgramId)
	if err != nil || source == nil || source.program == nil || source.program.Id != held.shown.ProgramId ||
		source.version != held.version || source.scope == nil || source.scope.generation != held.parent.scope.generation {
		return false
	}
	if requireModel {
		live, err := self.model(ctx)
		shown := held.shown
		if err != nil || live == nil || live.AcknowledgmentRequired || live.Model != shown.Model || (shown.selection == nil) != (live.selection == nil) ||
			shown.selection != nil && (live.selection.Entry == nil || !inferModelSelectionMatches(shown.selection, live.selection)) ||
			live.DisclosureId != shown.DisclosureId || live.DisclosureVersion != shown.DisclosureVersion || live.Statement != shown.Statement {
			return false
		}
	}
	return held.parent.current(ctx)
}

// The first editor a person runs registers its agent, and that agent's repo is a new statement in the network's signed
// config, past the head their review was read under. Read the scope again under the config the registration left, once,
// where the enrollment and the source version are still the reviewed ones. Any later config is held to what
// programExportReview.current asks of the newest.
func (self *ProgramExport) editorRegistered(ctx context.Context, held *programEditorHeld) bool {
	source, err := self.read(ctx, held.shown.ProgramId)
	if err != nil || source == nil || source.version != held.version || source.scope == nil ||
		source.scope.host != held.parent.scope.host || source.scope.generation != held.parent.scope.generation {
		return false
	}
	held.parent.scope = source.scope
	return self.editorCurrent(ctx, held, true)
}

// Reserve a bounded slot and expire old, unused reviews. No model has run and no history has been read.
func (self *ProgramExport) retainEditor(held *programEditorHeld) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.host.settings.ClockOrReal().Now()
	for token, old := range self.editors {
		if !old.busy && !now.Before(old.shown.Expires) {
			delete(self.editors, token)
		}
	}
	if len(self.editors) >= self.limits.reviewMaxCount || !now.Before(held.shown.Expires) {
		return errProgramEditor
	}
	self.editors[held.shown.ReviewId] = held
	return nil
}

// Claim this exact version once. No callback or remote read runs under the map lock.
func (self *ProgramExport) claimEditor(token string, proposal bool) (*programEditorHeld, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.editors[token]
	if held == nil || held.busy || proposal != (held.proposal != nil) || held.accepted != (Id{}) ||
		!self.host.settings.ClockOrReal().Now().Before(held.shown.Expires) {
		return nil, errProgramEditor
	}
	held.busy = true
	return held, nil
}

// Remove a claimed slot. Only a successful transition publishes a fresh token.
func (self *ProgramExport) finishEditor(token string, held *programEditorHeld, next string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.editors[token] != held || !held.busy {
		return false
	}
	delete(self.editors, token)
	held.busy = false
	if next != "" {
		self.editors[next] = held
	}
	return true
}

// Show the model and its exact disclosure before the person chooses to start the editor. The goal is
// scanned now and the model receives only these reviewed words. The digest binds the original input.
func (self *ProgramExport) ReviewEditor(ctx context.Context, args *ProgramEditorArgs, confirmed bool) (*ProgramEditorReview, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if args == nil || args.ProgramId == (Id{}) || args.EditorReview != "" || strings.TrimSpace(args.Goal) == "" ||
		!programPlainText(args.Goal, true) || utf8.RuneCountInString(args.Goal) > self.host.settings.Program.DescriptionMaxCharCount {
		return nil, errProgramEditor
	}
	if listenersSidecarTagged(self.host) {
		return nil, ErrProgramTaggedSidecar
	}
	source, err := self.read(ctx, args.ProgramId)
	if err != nil {
		return nil, err
	}
	if source == nil || source.program == nil || source.program.Id != args.ProgramId || source.version == (Id{}) {
		return nil, errProgramEditor
	}
	frozen, _, err := self.host.reviewProgramExportDefinition(ctx, source.scope, source.program, source.created, self.limits)
	if err != nil {
		return nil, err
	}
	if !self.editorWords(ctx, frozen, frozen.definition, true) {
		return nil, errProgramEditor
	}
	removed := map[string]int{}
	goal, err := self.editorTextScan(ctx, frozen, args.Goal, removed)
	if err != nil || strings.TrimSpace(goal) == "" {
		return nil, errProgramEditor
	}
	model, err := self.model(ctx)
	if err != nil {
		return nil, err
	}
	if model == nil || model.Model == "" || !frozen.current(ctx) {
		return nil, errProgramEditor
	}
	shown := *model
	shown.Goal, shown.AllowHistory, shown.ProgramId = goal, args.AllowHistory, args.ProgramId
	shown.ReviewId, shown.Expires = rand.Text(), frozen.expires
	held := &programEditorHeld{parent: frozen, version: source.version, shown: shown, goalRemoved: removed, goalDigest: sha256.Sum256([]byte(args.Goal))}
	if err := self.retainEditor(held); err != nil {
		return nil, err
	}
	shown.selection = nil
	return &shown, nil
}

// Invoke the editor once after the separate model review. The person can withhold history without withholding
// the manifest. Reading history here confers no archive permission.
func (self *ProgramExport) Propose(ctx context.Context, args *ProgramEditorArgs, confirmed bool) (*ProgramEditorPreview, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if args == nil || args.EditorReview == "" {
		return nil, errProgramEditor
	}
	token := args.EditorReview
	held, err := self.claimEditor(token, false)
	if err != nil {
		return nil, err
	}
	defer self.finishEditor(token, held, "")
	if held.shown.ProgramId != args.ProgramId || held.shown.AllowHistory != args.AllowHistory ||
		sha256.Sum256([]byte(args.Goal)) != held.goalDigest || !self.editorCurrent(ctx, held, true) {
		return nil, errProgramEditor
	}
	held.shown.AcknowledgmentRequired = false
	caller := ctx
	tools := &programEditorTools{source: held.parent.definition, settings: &held.parent.settings, allowHistory: held.shown.AllowHistory,
		current: func(ctx context.Context) bool {
			// asked again before each model call and at each tool, in the editor's run, whose context isn't the caller's
			ctx = withMemberTeamScopeOf(ctx, caller)
			if !self.editorCurrent(ctx, held, true) || !self.editorWords(ctx, held.parent, held.parent.definition, false) {
				return false
			}
			goal, err := self.editorText(ctx, held.parent, held.shown.Goal)
			if err != nil || goal != held.shown.Goal {
				return false
			}
			if held.shown.AllowHistory {
				history, err := self.history(ctx, held.parent)
				if err != nil || history == nil || held.projected != programEditorProjection(history.words()) {
					return false
				}
			}
			return true
		}}
	tools.registered = func(ctx context.Context) bool { return self.editorRegistered(ctx, held) }
	if tools.allowHistory {
		if self.history == nil {
			return nil, ErrProgramExportHistoryUnavailable
		}
		history, err := self.history(ctx, held.parent)
		if err != nil {
			return nil, err
		}
		if history == nil {
			return nil, errProgramEditor
		}
		tools.history = history.words()
		held.projected = programEditorProjection(tools.history)
	}
	if err := self.runEditor(ctx, &held.shown, tools); err != nil {
		return nil, err
	}
	if tools.proposal == nil || !tools.current(ctx) {
		return nil, errProgramEditor
	}
	frozen, _, err := held.parent.scan(ctx, tools.proposal)
	if err != nil {
		return nil, err
	}
	if !self.editorWords(ctx, held.parent, frozen, true) {
		return nil, errProgramEditor
	}
	held.proposal, held.citations, held.untrusted = frozen, slices.Clone(tools.citations), tools.untrusted
	next := rand.Text()
	preview := held.preview(next)
	if !self.finishEditor(token, held, next) {
		return nil, errProgramEditor
	}
	return preview, nil
}

// A fresh, detached preview includes removals as well as the changes to retained agents.
func (self *programEditorHeld) preview(token string) *ProgramEditorPreview {
	candidate := self.proposal
	view := &ProgramEditorPreview{Proposal: token, ProgramId: candidate.Id, ParentId: self.shown.ProgramId,
		Model: self.shown.Model, Goal: self.shown.Goal, Name: candidate.Name, Description: candidate.Description, Entry: candidate.Entry,
		Edges: append([]ProgramEdge{}, candidate.Edges...), Citations: append([]ProgramEditorCitation{}, self.citations...), Untrusted: self.untrusted,
		Accepted: self.accepted != (Id{}), Expires: self.shown.Expires}
	after := map[string]string{}
	for _, agent := range candidate.Agents {
		spec := agent.Spec
		after[spec.Name] = spec.Instructions
		view.Agents = append(view.Agents, ProgramEditorAgent{Name: spec.Name, Model: spec.Model, PlanModel: programEditorNeedsPlan(&agent), Profile: string(spec.Profile), Role: agent.Role, Instructions: spec.Instructions})
	}
	for _, agent := range self.parent.definition.Agents {
		view.Diff = append(view.Diff, ProgramDiff{Agent: agent.Spec.Name, Before: agent.Spec.Instructions, After: after[agent.Spec.Name]})
	}
	return view
}

// Exactly one edit, acceptance or discard. Editing returns a new token and can never save. Only the
// newly accepted derived revision can supply the goal and selected citation set on the final review.
func (self *ProgramExport) Decide(ctx context.Context, args *ProgramEditorDecision, confirmed bool) (*ProgramEditorPreview, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if args == nil || args.Proposal == "" || args.Decision != "accept" && len(args.PlanModels) != 0 || (args.Decision == "edit") != (len(args.Instructions) != 0) {
		return nil, errProgramEditor
	}
	token := args.Proposal
	held, err := self.claimEditor(token, true)
	if err != nil {
		return nil, err
	}
	defer self.finishEditor(token, held, "")
	if !self.editorCurrent(ctx, held, false) {
		return nil, errProgramEditor
	}
	switch args.Decision {
	case "discard":
		return &ProgramEditorPreview{ParentId: held.shown.ProgramId, Discarded: true}, nil
	case "edit":
		for name, text := range args.Instructions {
			i := slices.IndexFunc(held.proposal.Agents, func(a ProgramAgent) bool { return a.Spec.Name == name })
			if i < 0 {
				return nil, errProgramEditor
			}
			held.proposal.Agents[i].Spec.Instructions = text
		}
		revised, _, err := held.parent.scan(ctx, held.proposal)
		if err != nil {
			return nil, err
		}
		if !self.editorWords(ctx, held.parent, revised, true) {
			return nil, errProgramEditor
		}
		held.proposal = revised
	case "accept":
		if _, removed, err := held.parent.scan(ctx, held.proposal); err != nil || len(removed) != 0 || !self.editorWords(ctx, held.parent, held.proposal, false) || !held.parent.current(ctx) {
			return nil, errProgramEditor
		}
		selected := maps.Clone(args.PlanModels)
		if !programEditorChoicesMatch(held.proposal, selected) {
			return nil, errProgramEditor
		}
		version, err := self.saveEditor(ctx, held.proposal, selected)
		if err != nil {
			return nil, err
		}
		if version == (Id{}) {
			return nil, errProgramEditor
		}
		held.accepted = version
	default:
		return nil, errProgramEditor
	}
	next := rand.Text()
	preview := held.preview(next)
	if !self.finishEditor(token, held, next) {
		return nil, errProgramEditor
	}
	return preview, nil
}

// Persist a derived definition only through the person's ordinary verified program store.
func (self *Sidecar) saveProgramEditor(ctx context.Context, program *Program, selected map[string]string) (Id, error) {
	if program == nil || program.Kind != ProgramKindDerived || program.Parent == nil || program.Trusted || listenersSidecarTagged(self) {
		return Id{}, errProgramEditor
	}
	store, err := self.ProgramStore()
	if err != nil {
		return Id{}, err
	}
	args := &ProgramPutArgs{Program: program, Source: RecordSourceApprover, Confirmed: true, NoPending: true, save: HarnessSaveProgram}
	if len(selected) != 0 {
		receiver, ok := any(args).(interface{ programEditorSelections(map[string]string) })
		if !ok {
			return Id{}, errProgramEditor
		}
		receiver.programEditorSelections(selected)
	}
	ref, err := store.Put(ctx, args)
	if err != nil {
		return Id{}, err
	}
	if ref == nil || ref.Spooled || ref.EntryId == (Id{}) {
		return Id{}, errProgramEditor
	}
	// The signed definition is already in this writer's journal. Make it available to the
	// separate verified review immediately where possible. That review still reads the vault.
	_ = store.record.Land(ctx, []*RecordEntryRef{ref})
	return ref.EntryId, nil
}

// Apply the owner's current list and the export secret scan before displaying the editor goal or
// passing any of its reviewed free text to the model. A missing personal projection refuses the call.
func (self *ProgramExport) editorText(ctx context.Context, review *programExportReview, text string) (string, error) {
	return self.editorTextScan(ctx, review, text, map[string]int{})
}

// Keep the rule counts from the person's original goal, separately from the masked disclosure.
func (self *ProgramExport) editorTextScan(ctx context.Context, review *programExportReview, text string, removed map[string]int) (string, error) {
	matcher, err := review.matcher()
	if err != nil {
		return "", err
	}
	defer clearProgramExportMatcher(matcher)
	scan := &programHistoryScan{matcher: matcher, project: self.project, remaining: self.limits.matchMaxCount, bytes: self.limits.definitionMaxByteCount}
	return scan.text(ctx, text, removed)
}

// Mask the displayed diff and the manifest together. Structural names cannot be changed by a
// projection. Any new match after review requires another preview.
func (self *ProgramExport) editorWords(ctx context.Context, review *programExportReview, program *Program, freeze bool) bool {
	matcher, err := review.matcher()
	if err != nil {
		return false
	}
	defer clearProgramExportMatcher(matcher)
	scan := &programHistoryScan{matcher: matcher, project: self.project, remaining: self.limits.matchMaxCount, bytes: self.limits.definitionMaxByteCount}
	field := func(target *string, structural bool) bool {
		clean, err := scan.text(ctx, *target, map[string]int{})
		if err != nil || (structural || !freeze) && clean != *target {
			return false
		}
		if freeze {
			*target = clean
		}
		return true
	}
	if !field(&program.Name, false) || !field(&program.Description, false) || !field(&program.Entry, true) {
		return false
	}
	for i := range program.Agents {
		agent := &program.Agents[i]
		if !field(&agent.Spec.Name, true) || !field(&agent.Spec.Model, true) || !field(&agent.Role, false) || !field(&agent.Spec.Instructions, false) {
			return false
		}
	}
	for i := range program.Inputs {
		if !field(&program.Inputs[i].Name, true) || !field(&program.Inputs[i].Prompt, false) {
			return false
		}
	}
	return program.Validate(&review.settings) == nil
}

// A derivation never inherits its parent's personal plan authorization (QD-2035). A host lacking
// the personal plan store recognizes the reserved names for review but refuses their save.
func programEditorNeedsPlan(agent *ProgramAgent) bool {
	if supports, ok := any(agent).(interface{ programEditorPlan() bool }); ok {
		return supports.programEditorPlan()
	}
	provider, model, ok := strings.Cut(agent.Spec.Model, "-")
	return ok && model != "" && (provider == "chatgpt" || provider == "grok")
}

// Require one affirmative choice for each reviewed personal model. A general acceptance, a changed
// model, a choice from a discarded edit or an extra grant cannot satisfy this check.
func programEditorChoicesMatch(program *Program, selected map[string]string) bool {
	matched := 0
	for _, agent := range program.Agents {
		if programEditorNeedsPlan(&agent) {
			model, ok := selected[agent.Spec.Name]
			if !ok || model != agent.Spec.Model {
				return false
			}
			matched++
		}
	}
	return matched == len(selected)
}
