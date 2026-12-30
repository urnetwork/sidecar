//go:build !ios_extension && !sidecar_http

// Recover the one model-free installation from the original schedule and the
// runner's own decision reader. No caller-selected command or credential travels
// with an entry id. A replacement schedule never inherits this authority.
package sidecar

import (
	"bytes"
	"context"
	"reflect"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The exact signed schedule, selected definition and reconstruction of its preview.
type programTemplateActivation struct {
	preview    *ProgramTemplatePreview
	schedule   *protocol.ProgramScheduleBody
	approvalId Id
	canonical  []byte
}

// Reads the member's verified current history, including a local signed journal.
// Nothing but the outcomes of its own runs may follow an activation, never another approval or a narrowed scope.
// The schedule, its approval, the program and its reviewers are one answer, from one read of the vault.
func (self *ProgramStanding) templateActivation(ctx context.Context, scheduleId, entryId Id) (*programTemplateActivation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, end := withinRecordSyncOnce(ctx)
	defer end()
	host := self.program.TemplateHost
	if host == nil || entryId == (Id{}) || scheduleId == (Id{}) {
		return nil, ErrProgramTemplateUnavailable
	}
	record, store, err := self.open()
	if err != nil {
		return nil, err
	}
	// the approved enclave proves the same activation from its own admission to the member's vault
	store.scheduleReader = record.writer.sidecarId
	vault, err := store.readableVault()
	if err != nil {
		return nil, err
	}
	catalog, err := programScheduleVersions(ctx, record, vault)
	if err != nil {
		return nil, err
	}
	history, err := catalog.history()
	if err != nil {
		return nil, err
	}
	head := history.heads[scheduleId]
	if head == nil || head.body.GetState() != programScheduleStateActive || len(head.body.GetNarrowedScopeJson()) != 0 {
		return nil, ErrProgramStandingNotCovered
	}
	// A run that comes due before the installation ends adds its outcome to the same approved schedule.
	current, err := history.activation(head)
	if err != nil {
		return nil, err
	}
	if current.entryId != entryId {
		return nil, ErrProgramStandingNotCovered
	}
	body := head.body
	approvalId, err := IdFromBytes(body.GetApprovalId())
	if err != nil || approvalId == (Id{}) {
		return nil, ErrProgramStandingNotCovered
	}
	runnerId, err := IdFromBytes(body.GetRunnerSidecarId())
	if err != nil || runnerId == (Id{}) {
		return nil, ErrProgramStandingNotCovered
	}
	canonical, err := host.TemplateDecision(ctx, runnerId, entryId, approvalId)
	if err != nil {
		return nil, err
	}
	actionId := ApprovalActionId(approvalId, canonical)
	if !bytes.Equal(actionId[:], current.actionId) {
		return nil, ErrProgramStandingNotCovered
	}
	start, err := self.Check(ctx, approvalId, canonical, body)
	if err != nil {
		return nil, err
	}
	if start.Verdict != ProgramStandingProceed {
		return nil, start.refused(ErrProgramStandingNotCovered)
	}
	if start.Scope == nil || start.Version == nil || start.Scope.Template == nil ||
		start.Scope.Schedule.ProgramEntryId != start.Version.EntryId || start.Version.Program == nil || start.Version.Program.Template == nil {
		return nil, ErrProgramStandingNotCovered
	}
	grant := start.Scope
	program := start.Version.Program
	if !program.Trusted || program.Source != "" || program.Template.Selection == nil || !program.matchesTemplateRelease(releaseTemplate(program.Template.Id)) {
		return nil, ErrProgramStandingNotCovered
	}
	selected := program.Template.Selection
	if selected.DraftChange || grant.Template.DraftChange || selected.ScheduleId != scheduleId || selected.Schedule != grant.Schedule.Trigger || selected.Zone != grant.Schedule.Zone {
		return nil, ErrProgramStandingNotCovered
	}
	request := &ProgramTemplateRequest{DraftModel: selected.DraftModel, Library: selected.Library, Practice: selected.Practice, Template: grant.Template.Id, Repository: selected.Repository, Trigger: selected.Schedule, Zone: selected.Zone, CodeOwner: selected.CodeOwner, Update: selected.Update, PreviewSha256: selected.PreviewSha256}
	// The approval names one commit, model and enclave. A push to main, another recommendation or a new enclave since
	// is none of its choices, so the preview is rebuilt from what the person read.
	approved := &programTemplateApproved{Base: selected.Base, Model: selected.Model, RunnerId: runnerId, Runner: grant.Schedule.RunnerName}
	preview, _, _, err := self.planTemplate(approved.bind(ctx), request, start)
	if err != nil {
		return nil, err
	}
	if !preview.matchesReviewers(grant) || !reflect.DeepEqual(preview.Drafts, grant.Template.Drafts) || !preview.CanInstall || preview.Sha256 != grant.Template.Sha256.String() || preview.Version != grant.Template.Version ||
		!slices.Equal(preview.installPaths(), grant.Template.Files) || preview.PreviewSha256 != selected.PreviewSha256 || preview.Base != selected.Base ||
		preview.RunnerId != runnerId || preview.Runner != grant.Schedule.RunnerName || preview.Prefix != grant.Template.Prefix ||
		preview.RunNanoUsd != grant.RunBudget.Amount || preview.MonthNanoUsd != grant.MonthBudget.Amount || preview.Model != selected.Model {
		return nil, ErrProgramStandingNotCovered
	}
	if err := store.checkReadVault(ctx, vault); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &programTemplateActivation{preview: preview, schedule: body, approvalId: approvalId, canonical: bytes.Clone(canonical)}, nil
}

// The original installation uses its exact reviewed branch. An update remains a
// separate changes-to-checks proposal awaiting its own pull request decision.
func (self *ProgramTemplatePreview) branch() string {
	if self.Previous != "" {
		return self.Prefix + "update"
	}
	return self.Prefix + "install"
}

// A durable workspace is recovered by schedule entry id. Rechecking on both
// sides of the checks must agree, including after a restart or a lost response.
func (self *ProgramStanding) ResumeTemplate(ctx context.Context, scheduleId, entryId Id) (*ProgramTemplateResult, error) {
	activation, err := self.templateActivation(ctx, scheduleId, entryId)
	if err != nil {
		return nil, err
	}
	preview := activation.preview
	workspace, err := self.program.TemplateHost.TemplateWorkspace(ctx, preview.RunnerId, preview.Repository, preview.Base, entryId)
	if err != nil {
		return nil, err
	}
	if workspace == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	defer workspace.Close()
	result := &ProgramTemplateResult{Program: recordIdOf(activation.schedule.GetProgramId()), Schedule: scheduleId, Branch: preview.branch()}
	recheck := func() error {
		current, err := self.templateActivation(ctx, scheduleId, entryId)
		if err != nil {
			return err
		}
		if current.approvalId != activation.approvalId || !bytes.Equal(current.canonical, activation.canonical) ||
			current.preview.PreviewSha256 != preview.PreviewSha256 || current.preview.branch() != result.Branch {
			return ErrProgramStandingNotCovered
		}
		return nil
	}
	receipt, err := workspace.Receipt(ctx)
	if err != nil {
		return nil, err
	}
	if receipt != nil {
		if receipt.Program != result.Program || receipt.Schedule != scheduleId || receipt.Branch != result.Branch ||
			receipt.Pending != "" || receipt.Draft && (!preview.Hosted || receipt.Parked || preview.Previous != "") {
			return nil, ErrProgramStandingNotCovered
		}
		if err := recheck(); err != nil {
			return nil, err
		}
		return receipt, nil
	}
	if err := self.program.firstTemplateRun(ctx, workspace, preview, result, recheck); err != nil {
		return nil, err
	}
	return result, nil
}
