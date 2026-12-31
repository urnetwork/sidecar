//go:build !ios_extension && !sidecar_http

// An owner can change one eval recipient (QD-2161). The setting binds
// the installed release and its active schedule. It has no workspace.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"

	"google.golang.org/protobuf/proto"
)

// A routing hint on the owner's personal program page. Neither the
// model nor the entry supplied by a caller establishes any authority.
type ProgramTemplateDraftSettings struct {
	ProgramId  Id     `json:"program_id"`
	EntryId    Id     `json:"entry_id"`
	Repository string `json:"repository"`
	Version    string `json:"version"`
	DraftModel string `json:"draft_model,omitempty"`
	// The library it teaches or the skill it practices, which a change of the model keeps, "" for none.
	Library  string `json:"library,omitempty"`
	Practice string `json:"practice,omitempty"`
}

// Only an unmodified installed eval release can use this short review.
func (self *Program) canChangeTemplateDrafts() bool {
	return self != nil && self.Kind == ProgramKindTemplate && self.Trusted && self.Source == "" &&
		self.Template != nil && self.Template.Id == "evals" && self.Template.Selection != nil &&
		self.matchesTemplateRelease(releaseTemplate("evals"))
}

// Whether the program's page offers this review. Its schedule is idle and active, or it waits for the approval of just
// such a change, which gives way to a newer one.
func (self *ProgramListSchedule) offersTemplateDrafts(program *Program) bool {
	if self == nil || self.ProgramId != program.Id || !templateDraftIdle(self.LastOutcome) || !program.canChangeTemplateDrafts() {
		return false
	}
	return !self.Paused && self.WaitsOn == "" || self.unapproved && program.Template.Selection.DraftChange
}

// A running, waiting or unknown outcome is never evidence of an idle schedule.
func templateDraftIdle(outcome string) bool {
	switch outcome {
	case "", ProgramScheduleCompleted, ProgramScheduleStopped, ProgramScheduleInterrupted, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded,
		ProgramScheduleSkippedLate, ProgramScheduleSkippedLimit:
		return true
	}
	return false
}

// The same definition with drafts by model, "" for none, as the review of that preview is saved.
func (self *Program) withTemplateDrafts(model, previewSha256 string) *Program {
	changed := self.clone()
	selected := changed.Template.Selection
	selected.DraftChange = true
	selected.DraftModel = model
	selected.PreviewSha256 = previewSha256
	selected.Original = changed.templateOrigin()
	return changed
}

// Whether this is approved with another choice of its drafts and no other change.
func (self *Program) changesDraftsOf(approved *Program) bool {
	if self.Template == nil || self.Template.Selection == nil || approved.Template == nil || approved.Template.Selection == nil {
		return false
	}
	selected := self.Template.Selection
	drafted, err := ProgramManifestSha256(approved.withTemplateDrafts(selected.DraftModel, selected.PreviewSha256))
	digest, digestErr := ProgramManifestSha256(self)
	return err == nil && digestErr == nil && digest == drafted
}

// A verified private receipt reader is distinct from the workspace
// opener. Reading it cannot prepare a file, launch a task or make a PR.
func (self *Program) checkedTemplateReceipt(ctx context.Context, repo *ProgramTemplateRepository) error {
	if repo == nil || repo.Installed == nil {
		return ErrProgramTemplateUnavailable
	}
	selected := self.Template.Selection
	receipt, err := repo.Installed(ctx, self.Id, selected.ScheduleId, self.Template.Sha256)
	if err != nil {
		return err
	}
	branch := self.Template.Prefix + "install"
	if selected.Update {
		branch = self.Template.Prefix + "update"
	}
	if receipt == nil || receipt.Program != self.Id || receipt.Schedule != selected.ScheduleId || receipt.DraftChange ||
		receipt.Branch != branch || receipt.Pending != "" || receipt.Draft && (receipt.Parked || selected.Update) {
		return ErrProgramStandingNotCovered
	}
	return ctx.Err()
}

// The only changes to the installed definition are this choice, its
// reviewed digest and the recomputed origin. Keep every installed path.
type programTemplateDraftChange struct {
	request   ProgramTemplateRequest
	preview   *ProgramTemplatePreview
	version   *ProgramVersion
	proposed  *Program
	selection programScheduleSelection
	prior     *ProgramStandingApproval
	canonical []byte
	saved     bool
	// The version it follows is itself a change of the drafts, or comes after one, that nobody approved. The schedule
	// runs nothing until an approval covers the program, and this change takes that one's place.
	unapproved bool
}

// Follow the verified chain through ordinary outcome records to the
// exact activation. Never select an action by wall time or by a guess.
func (self *programScheduleCatalog) draftActivation(head *programScheduleVersion) *programScheduleVersion {
	byId := map[Id]*programScheduleVersion{}
	for _, item := range self.versions {
		byId[item.entryId] = item
	}
	for item := head; item != nil; item = byId[recordIdOf(item.body.GetReplaces())] {
		if !bytes.Equal(item.body.GetApprovalId(), head.body.GetApprovalId()) {
			return nil
		}
		if len(item.actionId) != 0 {
			return item
		}
		if len(item.body.GetReplaces()) == 0 {
			return nil
		}
	}
	return nil
}

// The approval that a change of programId's drafts rests on: the schedule version it wrote, as the selection's
// predecessor, and the schedule's newest version. What the runner records of a run of that approval changes nothing of
// it, however long the person takes to answer. No run may be under way, and the person took back nothing of what they
// approved. A schedule that the runner paused because no approval covers the program is selected too: once a change of
// the drafts is saved, it waits for just that approval (owner decision 1256).
func (self *programScheduleCatalog) selectDrafts(programId, device, vaultId Id) (programScheduleSelection, *programScheduleVersion, *programScheduleVersion, error) {
	selection, head, err := self.selectProgram(programId, device, vaultId)
	if err != nil {
		return selection, nil, nil, err
	}
	if head == nil || !templateDraftIdle(head.body.GetLastOutcome()) || head.withdrawn() {
		return selection, nil, nil, ErrProgramStandingNotCovered
	}
	activation := self.draftActivation(head)
	if activation == nil {
		return selection, nil, nil, ErrProgramStandingNotCovered
	}
	selection.predecessor = activation.entryId
	return selection, head, activation, nil
}

// The complete program history must be a single line up to the named
// predecessor. A retry may have exactly one already saved replacement.
func (self *programStandingView) draftVersion(request *ProgramTemplateRequest) (*ProgramVersion, error) {
	id := *request.EntryId
	if self.current == nil || self.unproved(id) != "" {
		return nil, ErrProgramStandingHistoryUnproved
	}
	remaining := len(self.versions)
	for v := self.current; v != nil; v = self.versions[*v.Replaces] {
		remaining--
		if v.Replaces == nil || remaining <= 0 {
			break
		}
	}
	if remaining != 0 {
		return nil, ErrProgramVersionConflict
	}
	if self.current.EntryId != id {
		if request.Pending == nil || *request.Pending == (Id{}) || request.PreviewSha256 == "" || self.current.Replaces == nil ||
			*self.current.Replaces != id || self.current.Source != RecordSourceApprover {
			return nil, ErrProgramVersionConflict
		}
	} else if request.Pending != nil {
		return nil, ErrProgramVersionConflict
	}
	return self.versions[id], nil
}

// The version that the person approved as scope says, where version is that one or differs from it in nothing but the
// choice of its drafts, and whether any change of that choice came since, which nobody approved. A health-only successor
// carries the exact same approved manifest. No other change, skipped or missing program may intervene.
func (self *programStandingView) approvedDrafts(version *ProgramVersion, scope *ProgramStandingSchedule) (*ProgramVersion, bool, error) {
	keeps := func(program *Program) bool {
		digest, err := ProgramManifestSha256(program)
		return err == nil && digest == scope.ManifestSha256
	}
	approved := self.versions[scope.ProgramEntryId]
	if approved == nil || !approved.Program.canChangeTemplateDrafts() || !keeps(approved.Program) {
		return nil, false, ErrProgramStandingNotCovered
	}
	unapproved := false
	for current := version; current.EntryId != approved.EntryId; {
		if current.Replaces == nil || !current.Program.canChangeTemplateDrafts() {
			return nil, false, ErrProgramStandingNotCovered
		}
		if !keeps(current.Program) {
			unapproved = true
			if !current.Program.changesDraftsOf(approved.Program) {
				return nil, false, ErrProgramStandingNotCovered
			}
		}
		if current = self.versions[*current.Replaces]; current == nil {
			return nil, false, ErrProgramStandingHistoryUnproved
		}
	}
	return approved, unapproved, nil
}

// Whether version is the program that a schedule was approved for by manifest, or that one with another choice of its
// drafts and nothing else.
func (self *programStandingView) keepsSuite(version *ProgramVersion, manifest []byte) bool {
	approved := version
	for range self.versions {
		digest, err := ProgramManifestSha256(approved.Program)
		if err != nil {
			return false
		}
		if bytes.Equal(digest[:], manifest) {
			return approved == version || version.Program.changesDraftsOf(approved.Program)
		}
		if approved.Replaces == nil {
			return false
		}
		if approved = self.versions[*approved.Replaces]; approved == nil {
			return false
		}
	}
	return false
}

// Whether the schedule's own form may file review of a suite whose drafts were changed. Its card names no files, since
// that change installed none, so the program must be the one its schedule was approved for last, its drafts apart. The
// time, the runner and the limits are the person's to choose there, as for any program.
func (self *ProgramStanding) keepsDraftedSuite(ctx context.Context, review *ProgramStandingReview) (bool, error) {
	if review.selection == nil {
		return false, nil
	}
	record, store, err := self.open()
	if err != nil {
		return false, err
	}
	keeps := false
	err = self.settle(ctx, func() error {
		catalog, err := programScheduleVersions(ctx, record, review.selection.vaultId)
		if err != nil {
			return err
		}
		view, err := store.standingView(ctx, review.Version.Program.Id)
		if err != nil {
			return err
		}
		for _, version := range catalog.versions {
			if version.entryId == review.selection.predecessor {
				keeps = view.keepsSuite(review.Version, version.body.GetManifestSha256())
			}
		}
		return nil
	})
	return keeps, err
}

// Authenticate the idle schedule independently of the definition's
// current recipient. Turning drafts off must not need a new quote for
// the model the person is removing. Its time is the one approved last,
// which the person may have set anew since the installation.
func (self *ProgramStanding) draftScope(ctx context.Context, change *programTemplateDraftChange, view *programStandingView, record *SidecarRecord, vault Id) error {
	catalog, err := programScheduleVersions(ctx, record, vault)
	if err != nil {
		return err
	}
	program := change.version.Program
	selection, head, activation, err := catalog.selectDrafts(program.Id, record.writer.sidecarId, vault)
	if err != nil {
		return err
	}
	selected := program.Template.Selection
	approval := recordIdOf(head.body.GetApprovalId())
	runner := recordIdOf(head.body.GetRunnerSidecarId())
	if runner == (Id{}) || approval == (Id{}) || recordIdOf(head.body.GetScheduleId()) != selected.ScheduleId {
		return ErrProgramStandingNotCovered
	}
	canonical, err := self.program.TemplateHost.TemplateDecision(ctx, runner, activation.entryId, approval)
	if err != nil {
		return err
	}
	action := ApprovalActionId(approval, canonical)
	if !bytes.Equal(action[:], activation.actionId) {
		return ErrProgramStandingNotCovered
	}
	prior, err := ParseProgramScheduleAction(canonical, &self.actions)
	if err != nil {
		return err
	}
	scope := prior.Schedule
	approved, unapproved, err := view.approvedDrafts(change.version, &scope)
	if err != nil {
		return err
	}
	if programStandingCovers(approval, prior, head.running()) != "" || scope.ProgramId != program.Id ||
		scope.PauseLimitMinutes != head.body.GetPauseLimitMinutes() || scope.CatchUpMinutes != head.body.GetCatchUpMinutes() ||
		!approved.Program.matchesTemplateApproval(prior.Template) ||
		head.body.GetState() != programScheduleStateActive && !change.saved && !unapproved {
		return ErrProgramStandingNotCovered
	}
	change.unapproved = unapproved
	change.selection = selection
	change.prior = prior
	change.canonical = bytes.Clone(canonical)
	change.preview = &ProgramTemplatePreview{
		DraftChange: true, ProgramId: &program.Id, PreviousEntryId: &change.version.EntryId, ScheduleId: &scope.ScheduleId,
		ScheduleEntryId: &selection.predecessor, PriorAction: fmt.Sprintf("%x", action[:]),
		Template: "evals", Name: program.Name, Version: program.Template.Version, Sha256: program.Template.Sha256, Task: program.Template.Task,
		Repository: selected.Repository, Base: selected.Base, Trigger: scope.Trigger, Zone: scope.Zone, RunnerId: runner, Runner: scope.RunnerName,
		Model: selected.Model, RunNanoUsd: prior.RunBudget.Amount, MonthNanoUsd: prior.MonthBudget.Amount,
	}
	return ctx.Err()
}

// Carry signed limits and current per-agent terms into a fresh review.
// Never substitute a worker's disclosure for the drafting recipient's.
func (self *ProgramStanding) reviewTemplateDrafts(ctx context.Context, request *ProgramTemplateRequest) (*programTemplateDraftChange, error) {
	if request.Template != "evals" || !request.DraftChange || request.Update || request.ProgramId == nil || *request.ProgramId == (Id{}) ||
		request.EntryId == nil || *request.EntryId == (Id{}) || request.ReviewerModel != "" || request.ReviewerQuote != "" ||
		request.Trigger != "" || request.Zone != "" || request.Repository != "" || request.Library != "" || request.Practice != "" || request.CodeOwner != "" {
		return nil, ErrProgramInvalid
	}
	if self.program.TemplateHost == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	record, store, err := self.open()
	if err != nil {
		return nil, err
	}
	vault, err := store.readableVault()
	if err != nil {
		return nil, err
	}
	view, err := store.standingView(ctx, *request.ProgramId)
	if err != nil {
		return nil, err
	}
	version, err := view.draftVersion(request)
	if err != nil {
		return nil, err
	}
	program := version.Program
	if !program.canChangeTemplateDrafts() {
		return nil, ErrProgramStandingNotCovered
	}
	change := &programTemplateDraftChange{request: *request, version: version, saved: view.current.EntryId != version.EntryId}
	if err := self.draftScope(ctx, change, view, record, vault); err != nil {
		return nil, err
	}
	preview := change.preview
	repo, err := self.program.TemplateHost.TemplateRepository(ctx, preview.Repository, preview.Task)
	if err != nil {
		return nil, err
	}
	if repo == nil || repo.RunnerId != preview.RunnerId || repo.Runner != preview.Runner {
		return nil, ErrProgramTemplateUnavailable
	}
	if err := program.checkedTemplateReceipt(ctx, repo); err != nil {
		return nil, err
	}
	library, skill := program.Template.Selection.Library, program.Template.Selection.Practice
	if !templateLibraryChoiceFits(preview.Template, library, request.DraftModel) || !templatePracticeChoiceFits(preview.Template, skill, library, request.DraftModel) {
		// a skill needs a model to write it, and its practice one to draft the tasks
		return nil, ErrProgramInvalid
	}
	preview.Drafts, err = self.quoteDrafts(repo, preview.Template, request.DraftModel, library, skill)
	if err != nil {
		return nil, err
	}
	preview.Teach, err = self.previewTeach(repo, library, request.DraftModel, preview.RunNanoUsd)
	if err != nil {
		return nil, err
	}
	preview.Practice, err = self.previewPractice(repo, skill, request.DraftModel, preview.RunNanoUsd)
	if err != nil {
		return nil, err
	}
	terms := *change.prior
	template := *terms.Template
	template.Drafts = preview.Drafts
	terms.Template = &template
	checked, err := self.resolvedReviewers(ctx, view.current, &terms, programReviewFile, nil)
	if err != nil {
		return nil, err
	}
	preview.Reviewers = map[string]ProgramStandingReviewer{}
	for _, agent := range checked.Agents {
		preview.Reviewers[agent.Name] = agent.Reviewer
	}
	preview.CanInstall = change.unapproved || request.DraftModel != program.Template.Selection.DraftModel || !reflect.DeepEqual(preview.Drafts, change.prior.Template.Drafts)
	if err := self.hashTemplatePreview(preview); err != nil {
		return nil, err
	}
	proposed := program.withTemplateDrafts(request.DraftModel, preview.PreviewSha256)
	if proposed.Validate(&self.program) != nil || !proposed.canChangeTemplateDrafts() {
		return nil, ErrProgramInvalid
	}
	if change.saved && (!self.sameDraftProgram(view.current.Program, proposed) || request.PreviewSha256 != preview.PreviewSha256) {
		return nil, ErrProgramVersionConflict
	}
	if err := store.checkReadVault(ctx, vault); err != nil {
		return nil, err
	}
	change.proposed = proposed
	return change, ctx.Err()
}

// Compare the complete sealed definition, including private preferences,
// with a single representation for omitted empty lists.
func (self *ProgramStanding) sameDraftProgram(left, right *Program) bool {
	if left == nil || right == nil {
		return false
	}
	a, err := programBodyOf(left, nil, &self.program)
	if err != nil {
		return false
	}
	b, err := programBodyOf(right, nil, &self.program)
	return err == nil && proto.Equal(a, b)
}

// Compare every signed term except the new identity, the explicit draft
// card and the human-readable description of the changed manifest.
func (self *programTemplateDraftChange) covers(standing *ProgramStanding, review *ProgramStandingReview) bool {
	approval := *review.Approval
	expected := self.proposed.templateApproval()
	expected.Drafts = self.preview.Drafts
	digest, err := ProgramManifestSha256(self.proposed)
	if err != nil || !reflect.DeepEqual(expected, approval.Template) || digest != approval.Schedule.ManifestSha256 ||
		review.selection == nil || *review.selection != self.selection || !standing.sameDraftProgram(review.Version.Program, self.proposed) {
		return false
	}
	approval.Schedule.ProgramEntryId = self.prior.Schedule.ProgramEntryId
	approval.Schedule.ManifestSha256 = self.prior.Schedule.ManifestSha256
	approval.Template = self.prior.Template
	approval.Widens = self.prior.Widens
	action, err := NewProgramScheduleAction(&approval, &standing.actions)
	return err == nil && bytes.Equal(action.Bytes, self.canonical)
}

// The gate can only replace the idle schedule selected above. Its ordinary
// effect preserves the last run, outcome, time and the next due clock.
func (self *ProgramStanding) changeTemplateDrafts(ctx context.Context, request *ProgramTemplateRequest) (*ProgramTemplateResult, error) {
	change, err := self.reviewTemplateDrafts(ctx, request)
	if err != nil {
		return nil, err
	}
	if request.PreviewSha256 != change.preview.PreviewSha256 || !change.preview.CanInstall {
		return nil, ErrProgramVersionConflict
	}
	if !change.saved {
		record, store, err := self.open()
		if err != nil {
			return nil, err
		}
		if err := store.checkReadVault(ctx, change.selection.vaultId); err != nil {
			return nil, err
		}
		ref, err := store.Put(ctx, &ProgramPutArgs{Program: change.proposed, Replaces: &change.version.EntryId, Source: RecordSourceApprover, Confirmed: true, NoPending: true, save: HarnessSaveProgram})
		if err != nil {
			return nil, err
		}
		if err := record.Land(ctx, []*RecordEntryRef{ref}); err != nil {
			return nil, err
		}
	}
	review, err := self.Rereview(ctx, change.canonical)
	if err != nil {
		return nil, err
	}
	review.selection = &change.selection
	review.draftChange = change
	if request.Pending != nil {
		review.pending = *request.Pending
	}
	result := &ProgramTemplateResult{DraftChange: true, Program: change.proposed.Id, Schedule: change.prior.Schedule.ScheduleId}
	if _, err := self.File(ctx, review); err != nil {
		if pending := (*ApprovalPendingError)(nil); errors.As(err, &pending) {
			if review.pending != (Id{}) && pending.ApprovalId != review.pending {
				return nil, ErrProgramVersionConflict
			}
			result.Pending = pending.ApprovalId.String()
			return result, nil
		}
		return nil, err
	}
	return result, nil
}
