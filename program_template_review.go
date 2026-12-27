//go:build !ios_extension && !sidecar_http

// Only the person's program view can request private checks or an eval
// report. A reviewed finding and a resume each have one entry-bound action.
package sidecar

import (
	"context"
	"errors"
	"reflect"
)

// Read the authenticated result from the same member vault as the program.
// The writer checks the predecessor again under the record write lock and
// verifies the exact one-tap transition before replacing kind 58. No raw
// journal fields, authority or checker output travel in the request.
type templateReviewHost interface {
	readChecks(context.Context, *ProgramStore, *ProgramVersion) (*templateCheckSnapshot, error)
	readReport(context.Context, *ProgramStore, *ProgramVersion, string) (*templateEvalSnapshot, error)
}

// The member's own sealed rule window is available on a second device
// even if the private run details are only on the runner. It contains no
// measured report, last-run costs, findings text or authority to edit.
type templateVaultReview struct {
	checks ProgramTemplateCheckReader
	report ProgramTemplateReportReader
}

// Read only one verified, unambiguous tip. A personal store cannot be
// substituted by the sponsor view provided to an enrolled runner.
func (self *ProgramStore) templateSummaryVersion(ctx context.Context, id Id) (*ProgramVersion, error) {
	if self == nil || self.record == nil || self.scheduleReader != (Id{}) {
		return nil, ErrProgramTemplateUnavailable
	}
	// the version and its proof from one sync: another's could begin before a second look at the vault, and be cut off
	view := &programDefinitionView{}
	scope, history, err := self.syncedProgramHistory(ctx, view)
	if err != nil {
		return nil, err
	}
	if view.log == nil || history.unavailable[id] {
		return nil, ErrProgramStandingHistoryUnproved
	}
	newest, unchecked := history.checkedPrograms(&id)
	if unchecked[id] != nil {
		return nil, ErrProgramUnchecked
	}
	version := newest[id]
	if version == nil {
		return nil, ErrProgramNotFound
	}
	if !history.currentHealthVersion(history.entries[version.EntryId]) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	return version, self.checkReadVault(ctx, scope.vaultId)
}

// Missing private details leave only the sealed, read-only summary.
func (self templateVaultReview) readChecks(ctx context.Context, store *ProgramStore, version *ProgramVersion) (*templateCheckSnapshot, error) {
	scope, err := store.templateReadScope(version)
	if err != nil {
		return nil, err
	}
	if self.checks == nil {
		return &templateCheckSnapshot{program: version.Program.Id, entry: version.EntryId, health: version.health}, ctx.Err()
	}
	detail, err := self.checks.ReadTemplateChecks(ctx, scope)
	if err == errTemplateDetailAbsent {
		if err := store.checkTemplateRead(ctx, scope, version); err != nil {
			return nil, err
		}
		return &templateCheckSnapshot{program: version.Program.Id, entry: version.EntryId, health: version.health}, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if err := store.checkTemplateRead(ctx, scope, version); err != nil {
		return nil, err
	}
	edit := store.templatePersonalWrite(programVaultScope{memberId: scope.MemberId, vaultId: scope.VaultId})
	return detail.snapshot(scope, version, edit)
}

// The bounded signed window cannot stand in for a private evaluation.
func (self templateVaultReview) readReport(ctx context.Context, store *ProgramStore, version *ProgramVersion, rule string) (*templateEvalSnapshot, error) {
	if self.report == nil || version.Program.Template.Id != "evals" {
		return nil, ErrProgramTemplateUnavailable
	}
	scope, err := store.templateReadScope(version)
	if err != nil {
		return nil, err
	}
	scope.Rule = rule
	report, err := self.report.ReadTemplateReport(ctx, scope)
	if err != nil {
		return nil, err
	}
	if err := store.checkTemplateRead(ctx, scope, version); err != nil {
		return nil, err
	}
	return report.snapshot(scope)
}

// Keep the verified store and opened member together for the whole read.
type templateReview struct {
	replace func(context.Context, *ProgramTemplateCheckRequest, bool, []byte) error
	store   *ProgramStore
	host    templateReviewHost
	get     func(context.Context, Id) (*ProgramVersion, error)
	limit   int
}

// The app supplies a program id only. No fallback to another member or a
// public release benchmark is permitted when the private view is unavailable.
func (self *ProgramStanding) openTemplateReview() (*templateReview, error) {
	if self == nil || self.record == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	_, store, err := self.open()
	if err != nil {
		return nil, err
	}
	checks, _ := self.program.TemplateHost.(ProgramTemplateCheckReader)
	reports, _ := self.program.TemplateHost.(ProgramTemplateReportReader)
	host := templateVaultReview{checks: checks, report: reports}
	review := &templateReview{store: store, host: host, get: store.templateSummaryVersion, limit: self.program.TemplateMaxByteCount}
	if checks != nil {
		review.replace = store.replaceTemplateHealth
	}
	return review, nil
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
	view, err := review.checks(ctx, id)
	if err != nil {
		return nil, err
	}
	last, delivered, proposed, err := self.templateLastResult(ctx, id)
	if err != nil {
		return nil, err
	}
	view.Last = last
	if view.Open == nil {
		view.Open = delivered.status()
	}
	if view.Changes == nil {
		view.Changes = proposed.status()
	}
	return view, nil
}

// The last finished run's result and where the program's own two pull requests,
// the fix's and that of its changes to checks, stood last, from the program's own schedule in the person's vault. A
// schedule that can't be proved shows neither.
func (self *ProgramStanding) templateLastResult(ctx context.Context, id Id) (*ProgramTemplateRunResult, *ProgramTemplateRunDelivery, *ProgramTemplateRunDelivery, error) {
	record, store, err := self.open()
	if err != nil {
		return nil, nil, nil, err
	}
	view, err := readProgramScheduleView(ctx, record, store)
	if errors.Is(err, ErrProgramStandingHistoryUnproved) {
		return nil, nil, nil, ctx.Err()
	}
	if err != nil {
		return nil, nil, nil, err
	}
	var last *programScheduleVersion
	for _, head := range view.history.heads {
		if recordIdOf(head.body.GetProgramId()) == id && (last == nil || last.body.GetLastTimeMillis() < head.body.GetLastTimeMillis()) {
			last = head
		}
	}
	proposed, _ := view.history.templateProposed(last, &self.program)
	return view.history.templateResult(last, &self.program), view.history.templateDelivered(last, &self.program), proposed, nil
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
	if snapshot == nil || !reflect.DeepEqual(snapshot.health, version.health) {
		return nil, ErrProgramStandingHistoryUnproved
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
	return self.TemplateRuleReport(ctx, id, "")
}

// The newest report on one rule, by the name the view's own list has for it.
func (self *ProgramStanding) TemplateRuleReport(ctx context.Context, id Id, rule string) (*ProgramTemplateReportView, error) {
	review, err := self.openTemplateReview()
	if err != nil {
		return nil, err
	}
	return review.report(ctx, id, rule)
}

// No private task is returned until both reads agree on the installed entry.
func (self *templateReview) report(ctx context.Context, id Id, rule string) (*ProgramTemplateReportView, error) {
	version, err := self.current(ctx, id, Id{})
	if err != nil {
		return nil, err
	}
	if version.Program.Template.Id != "evals" {
		return nil, ErrProgramInvalid
	}
	snapshot, err := self.host.readReport(ctx, self.store, version, rule)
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
	if snapshot == nil || self.replace == nil || !snapshot.canEdit || snapshot.program != request.ProgramId || snapshot.entry != request.EntryId {
		return ErrProgramPersonAct
	}
	if !reflect.DeepEqual(snapshot.health, version.health) {
		return ErrProgramStandingHistoryUnproved
	}
	shown, err := snapshot.view(version, self.limit)
	if err != nil {
		return err
	}
	if !shown.offers(request, resume) {
		return ErrProgramPersonAct
	}
	next, err := request.change(version, version.health, resume, true, self.limit)
	if err != nil {
		return err
	}
	raw, err := next.encode(version.Program.Template, self.limit)
	if err != nil {
		return err
	}
	if err := snapshot.health.checkPersonalReplay(version, raw, self.limit); err != nil {
		return err
	}
	if _, err := self.current(ctx, request.ProgramId, request.EntryId); err != nil {
		return err
	}
	return self.replace(ctx, request, resume, raw)
}

// Only a button present on this verified page can change the sealed window.
func (self *ProgramTemplateChecksView) offers(request *ProgramTemplateCheckRequest, resume bool) bool {
	for _, row := range self.Rows {
		if row.Health.Rule != request.Rule {
			continue
		}
		if resume {
			return row.CanResume
		}
		for _, finding := range row.Findings {
			if request.FindingId != nil && finding.Id == *request.FindingId {
				return finding.CanMark
			}
		}
	}
	return false
}
