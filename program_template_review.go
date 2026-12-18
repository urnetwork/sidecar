//go:build !ios_extension && !sidecar_http

// Only the person's program view can request private checks or an eval
// report. A reviewed finding and a resume each have one entry-bound action.
package sidecar

import (
	"context"
)

// Read the authenticated result from the same member vault as the program.
// The writer checks the predecessor again under the record write lock and
// verifies the exact one-tap transition before replacing kind 58. No raw
// journal fields, authority or checker output travel in the request.
type templateReviewHost interface {
	readChecks(context.Context, *ProgramStore, *ProgramVersion) (*templateCheckSnapshot, error)
	readReport(context.Context, *ProgramStore, *ProgramVersion) (*templateEvalSnapshot, error)
	replaceHealth(context.Context, *ProgramStore, *ProgramTemplateCheckRequest, bool, []byte) error
}

// Keep the verified store and opened member together for the whole read.
type templateReview struct {
	store *ProgramStore
	host  templateReviewHost
	get   func(context.Context, Id) (*ProgramVersion, error)
	limit int
}

// The app supplies a program id only. No fallback to another member or a
// public release benchmark is permitted when the private view is unavailable.
func (self *ProgramStanding) openTemplateReview() (*templateReview, error) {
	host, ok := self.program.TemplateHost.(templateReviewHost)
	if !ok {
		return nil, ErrProgramTemplateUnavailable
	}
	_, store, err := self.open()
	if err != nil {
		return nil, err
	}
	return &templateReview{store: store, host: host, get: store.Get, limit: self.program.TemplateMaxByteCount}, nil
}

// A concurrent edit, key loss or cancelled read invalidates the result.
func (self *templateReview) current(ctx context.Context, id Id, entry Id) (*ProgramVersion, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if id == (Id{}) {
		return nil, ErrProgramInvalid
	}
	version, err := self.get(ctx, id)
	if err != nil {
		return nil, err
	}
	if version == nil || version.Program == nil || version.Program.Id != id || version.Program.Kind != ProgramKindTemplate || version.Program.Template == nil ||
		version.EntryId == (Id{}) || entry != (Id{}) && entry != version.EntryId {
		return nil, ErrProgramVersionConflict
	}
	return version, nil
}

// A read-only view. No run, approval or host action is started.
func (self *ProgramStanding) TemplateChecks(ctx context.Context, id Id) (*ProgramTemplateChecksView, error) {
	review, err := self.openTemplateReview()
	if err != nil {
		return nil, err
	}
	return review.checks(ctx, id)
}

// Recheck the vault after loading the host's privately stored detail.
func (self *templateReview) checks(ctx context.Context, id Id) (*ProgramTemplateChecksView, error) {
	version, err := self.current(ctx, id, Id{})
	if err != nil {
		return nil, err
	}
	snapshot, err := self.host.readChecks(ctx, self.store, version)
	if err != nil {
		return nil, err
	}
	view, err := snapshot.view(version, self.limit)
	if err != nil {
		return nil, err
	}
	if _, err := self.current(ctx, id, version.EntryId); err != nil {
		return nil, err
	}
	return view, nil
}

// Compare the private rule and any drafts. This never asks a model for a new run.
func (self *ProgramStanding) TemplateReport(ctx context.Context, id Id) (*ProgramTemplateReportView, error) {
	review, err := self.openTemplateReview()
	if err != nil {
		return nil, err
	}
	return review.report(ctx, id)
}

// No private task is returned until both reads agree on the installed entry.
func (self *templateReview) report(ctx context.Context, id Id) (*ProgramTemplateReportView, error) {
	version, err := self.current(ctx, id, Id{})
	if err != nil {
		return nil, err
	}
	if version.Program.Template.Id != "evals" {
		return nil, ErrProgramInvalid
	}
	snapshot, err := self.host.readReport(ctx, self.store, version)
	if err != nil {
		return nil, err
	}
	view, err := snapshot.view(version)
	if err != nil {
		return nil, err
	}
	if _, err := self.current(ctx, id, version.EntryId); err != nil {
		return nil, err
	}
	return view, nil
}

// Record the person's Not useful on a finding in the current window.
func (self *ProgramStanding) TemplateFinding(ctx context.Context, request *ProgramTemplateCheckRequest, confirmed bool) error {
	return self.changeTemplateCheck(ctx, request, false, confirmed)
}

// The program's CI job is unchanged. The person resumes reporting for one rule.
func (self *ProgramStanding) ResumeTemplateCheck(ctx context.Context, request *ProgramTemplateCheckRequest, confirmed bool) error {
	return self.changeTemplateCheck(ctx, request, true, confirmed)
}

// Neither a background reader nor a runner may perform an implicit tap.
func (self *ProgramStanding) changeTemplateCheck(ctx context.Context, request *ProgramTemplateCheckRequest, resume, confirmed bool) error {
	if !confirmed {
		return ErrProgramConfirmationRequired
	}
	review, err := self.openTemplateReview()
	if err != nil {
		return err
	}
	return review.change(ctx, request, resume)
}

// Only the exact version remains eligible, even for a repeated submission.
func (self *templateReview) change(ctx context.Context, request *ProgramTemplateCheckRequest, resume bool) error {
	if request == nil || request.EntryId == (Id{}) || request.Rule == "" || resume != (request.FindingId == nil) {
		return ErrProgramInvalid
	}
	version, err := self.current(ctx, request.ProgramId, request.EntryId)
	if err != nil {
		return err
	}
	snapshot, err := self.host.readChecks(ctx, self.store, version)
	if err != nil {
		return err
	}
	if snapshot == nil || !snapshot.canEdit || snapshot.program != request.ProgramId || snapshot.entry != request.EntryId {
		return ErrProgramPersonAct
	}
	next, err := request.change(version, snapshot.health, resume, true, self.limit)
	if err != nil {
		return err
	}
	raw, err := next.encode(version.Program.Template, self.limit)
	if err != nil {
		return err
	}
	if err := snapshot.health.checkReplacement(version.Program.Template, next, raw, self.limit); err != nil {
		return err
	}
	if _, err := self.current(ctx, request.ProgramId, request.EntryId); err != nil {
		return err
	}
	return self.host.replaceHealth(ctx, self.store, request, resume, raw)
}
