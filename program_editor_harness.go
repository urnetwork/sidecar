//go:build !ios_extension && !sidecar_http

// The local program-editor Harness (QD-1512). It uses the person's ordinary selected model,
// billing, live redaction and run journal. No ordinary tools, threads, program recording,
// outbound actions, or open-run recovery are installed on this private Harness.
package sidecar

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
)

// The member's history projection and live pre-model check. A configuration without either refuses.
type programEditorRedactor interface {
	programHistoryProjector
	programEditorRedactions(args *HarnessArgs) bool
}

// Read the default from the member's current models key and its actual signed catalog entry. An
// unavailable acknowledgment is a refusal. Showing the statement never acknowledges it.
func (self *Sidecar) programEditorModel(ctx context.Context) (*ProgramEditorReview, error) {
	selected, err := self.ModelsKey(ctx)
	if err != nil || selected == nil || selected.Unreadable || selected.Key == nil || selected.Key.Default == "" {
		return nil, errProgramEditor
	}
	harness, err := self.Harness()
	if err != nil {
		return nil, err
	}
	choice, err := harness.modelEntry(ctx, selected.Key.Default)
	if err != nil || choice == nil || choice.Entry == nil || !choice.Entry.Tools || choice.Name == "" {
		return nil, errProgramEditor
	}
	review := &ProgramEditorReview{Model: choice.Name, selection: choice}
	check, err := self.ComputeDisclosureCheck()
	if err != nil {
		return nil, err
	}
	id := choice.Entry.DisclosureId()
	verdict, err := check.Check(ctx, id)
	if err != nil {
		return nil, err
	}
	if verdict != nil && verdict.Page != nil && !verdict.Covered {
		// the page on who reads a person's work comes first, in the app or `ur`
		return nil, verdict.Required("")
	}
	registry, err := self.ComputeDisclosureRegistry()
	if err != nil {
		return nil, err
	}
	disclosure, err := registry.Disclosure(id)
	if err != nil || disclosure == nil || verdict == nil || disclosure.Version() != verdict.Version || verdict.Asks && verdict.Scope != ComputeDisclosureScopePerson {
		return nil, errProgramEditor
	}
	wording := disclosure.Text("en")
	if wording == nil {
		return nil, errProgramEditor
	}
	lines := []string{wording.Summary}
	lines = append(lines, wording.Exposed...)
	lines = append(lines, wording.Private...)
	review.DisclosureId = id
	review.DisclosureVersion = verdict.Version
	review.Statement = strings.Join(lines, "\n")
	review.AcknowledgmentRequired = verdict.Asks && (!verdict.Covered || verdict.Acknowledged != verdict.Version || verdict.InGrace)
	return review, nil
}

// Keep registration and billing from the real skill. Instructions are compiled here, not read
// from an agent, supplied program or previous message.
type programEditorSkill struct{ HarnessSkill }

// This skill is private to the local profile.
func (self programEditorSkill) Text(profile HarnessProfile) (string, error) {
	if profile != HarnessProfileLocal {
		return "", errProgramEditor
	}
	return programEditorInstruction, nil
}

// Preserve selection binding and observation for the native router. Recheck scope, destination,
// model disclosure and exact tool set on every dispatch, including a retry.
type programEditorRouter struct {
	InferRouter
	selection *InferCatalogResolution
	model     string
	names     []string
	current   func(context.Context) bool
}

// Resolve the default through the same provider-specific catalog as the host.
func (self *programEditorRouter) catalogForModel(ctx context.Context, model string) (*InferCatalog, error) {
	if model != self.model {
		return nil, errProgramEditor
	}
	return inferCatalogForModel(ctx, self.InferRouter, model)
}

// A call without the catalog selection built for this turn cannot dispatch.
func (self *programEditorRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	return nil, errProgramEditor
}

// Only the selected host can admit a model call and account for it.
func (self *programEditorRouter) inferObserved(ctx context.Context, req *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error) {
	host, ok := self.InferRouter.(harnessSelectionRouter)
	if !ok || req == nil || req.Model != self.model || expected == nil || expected.Entry == nil || expected.Name != self.model || self.selection != nil && !inferModelSelectionMatches(self.selection, expected) || len(req.Tools) != len(self.names) {
		return nil, errProgramEditor
	}
	seen := map[string]bool{}
	for _, tool := range req.Tools {
		if tool == nil || seen[tool.Name] || !slices.Contains(self.names, tool.Name) {
			return nil, errProgramEditor
		}
		seen[tool.Name] = true
	}
	if !self.current(ctx) {
		return nil, errProgramEditor
	}
	return host.inferObserved(ctx, req, expected, observed)
}

// A native invocation takes its dependencies only from the current person's enrolled host.
func (self *Sidecar) runProgramEditor(ctx context.Context, review *ProgramEditorReview, tools *programEditorTools) error {
	host, err := self.Harness()
	if err != nil {
		return err
	}
	guards, ok := any(self).(programEditorRedactor)
	if !ok {
		return errProgramEditor
	}
	return host.runProgramEditor(ctx, review, tools, guards.programEditorRedactions)
}

// The editor's registry is passed to this Harness alone. A model in a weak harness, as every frontier
// model is, gets exactly the same small tool set. Neither an agent registration nor a journal entry
// installs these tools for other runs.
func (self *Harness) runProgramEditor(ctx context.Context, review *ProgramEditorReview, tools *programEditorTools, redactions func(*HarnessArgs) bool) error {
	if self.skill == nil || self.ui == nil || self.settings == nil || review.AcknowledgmentRequired ||
		tools.settings.EditorProposalMaxCount <= 0 || !tools.current(ctx) {
		return errProgramEditor
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	names := []string{"program_manifest", "program_propose"}
	if tools.allowHistory {
		names = append(names, "program_history")
	}
	settings := *self.settings
	settings.SmallToolNames, settings.SmallToolsInWeak = slices.Clone(names), true
	current := func(call context.Context) bool {
		return ctx.Err() == nil && call.Err() == nil && tools.current(call) && redactions(&HarnessArgs{})
	}
	router := &programEditorRouter{InferRouter: self.router, selection: review.selection, model: review.Model, names: names, current: func(ctx context.Context) bool {
		tools.stateLock.Lock()
		exhausted := tools.proposal != nil || tools.attempts >= tools.settings.EditorProposalMaxCount
		tools.stateLock.Unlock()
		return !exhausted && current(ctx)
	}}
	// what the run asked its person, which nobody is shown here: it ends the run, and the person reviews the model again
	var asked atomic.Pointer[HarnessUiRequest]
	ended := func(err error) error {
		request := asked.Load()
		if request == nil {
			return err
		}
		if self.log != nil {
			code := InferErrorCode("")
			if request.Facts != nil {
				code = request.Facts.Code
			}
			self.log.Infof("[harness]a program's editor asked its person, which ends it: method=%s purpose=%s code=%s", request.Method, request.Purpose, code)
		}
		return errProgramEditor
	}
	args := &HarnessArgs{
		Settings: &settings, SkillSettings: self.skillSettings, Clock: self.clock, Log: self.log,
		Skill: programEditorSkill{HarnessSkill: self.skill}, Router: router, Journal: self.journal,
		Runs: self.runs, RunBudgets: self.runBudgets, Foreground: self.foreground,
		WorkspaceParent: self.workspaceParent, WorkspaceByteCount: self.workspaceCap,
		Acks: self.ui.acks, Tools: tools.registrations(), TurnHooks: map[string]HarnessTurnHook{},
		Observer: func(id Id, event *HarnessEvent) {
			tools.observeProposal(event)
			// A new disclosure or a change of model during this call needs another review.
			if event.Type == HarnessEventUiRequest {
				asked.CompareAndSwap(nil, event.UiRequest())
				cancel()
			}
			if self.observer != nil {
				self.observer(id, event)
			}
		},
	}
	if !redactions(args) || !tools.current(ctx) {
		return errProgramEditor
	}
	private, err := NewHarness(args)
	if err != nil {
		return err
	}
	defer private.Close()
	agent, err := private.NewAgent(ctx, &HarnessAgentSpec{Name: "program-editor", Model: review.Model, Profile: HarnessProfileLocal, Tools: names})
	if err != nil {
		return err
	}
	tools.run = agent.Run()
	tools.stop = agent.Abort
	if tools.registered != nil && !tools.registered(ctx) {
		return errProgramEditor
	}
	detach := private.ui.AttachPerson(tools.run.Id())
	defer detach()
	if !current(ctx) {
		return errProgramEditor
	}
	if err := agent.Prompt(ctx, review.Goal, nil); err != nil {
		return ended(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		agent.Abort()
		return ended(err)
	}
	if !current(ctx) {
		return errProgramEditor
	}
	tools.stateLock.Lock()
	defer tools.stateLock.Unlock()
	if tools.proposal == nil {
		return errProgramEditor
	}
	tools.untrusted = tools.untrusted || tools.run.Tainted()
	return nil
}
