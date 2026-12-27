//go:build !ios_extension && !sidecar_http

// An install can be recovered only by its original approval and exact
// schedule entry. A lost response is resolved by reading its durable receipt.
package sidecar

import (
	"context"
	"crypto/sha256"
	"maps"
	"reflect"
)

// The approved plan, detached from any mutable workspace supplied by the guest.
type programTemplateInstall struct {
	programTemplateGuest
	private ProgramTemplateInstaller
	preview *ProgramTemplatePreview
	base    map[string]string
	// The checks a first run reads, in their order.
	reads     []ProgramTemplateCheck
	prepared  bool
	checked   int
	baseline  templateBaseline
	files     map[string]string
	delivered bool
}

// Resolve the installed release and its entry from the signed member
// history. Reopening uses the same idempotency key even on another device.
func (self *programTemplateHost) TemplateWorkspace(ctx context.Context, runner Id, repository, base string, entry Id) (ProgramTemplateWorkspace, error) {
	if runner == (Id{}) || entry == (Id{}) || !templatePath(repository) || base == "" {
		return nil, ErrProgramStandingNotCovered
	}
	s, err := self.session(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.current(ctx, runner); err != nil {
		return nil, err
	}
	catalog, err := programScheduleVersions(ctx, s.record, s.owner.VaultId)
	if err != nil {
		return nil, err
	}
	history, err := catalog.history()
	if err != nil {
		return nil, err
	}
	row := history.entries[entry]
	if row == nil || row.body == nil {
		return nil, ErrProgramStandingNotCovered
	}
	schedule := recordIdOf(row.body.GetScheduleId())
	active, err := self.standing.templateActivation(ctx, schedule, entry)
	if err != nil {
		return nil, err
	}
	preview := active.preview
	grant, err := ParseProgramScheduleAction(active.canonical, &self.standing.actions)
	if err != nil || grant.Template == nil || preview.RunnerId != runner || preview.Repository != repository || preview.Base != base {
		return nil, ErrProgramStandingNotCovered
	}
	approved := &programTemplateApproved{Base: base, Model: preview.Model, RunnerId: runner, Runner: preview.Runner}
	offer, err := s.offer(approved.bind(ctx), repository, preview.Task)
	if err != nil {
		return nil, err
	}
	snap := offer.snapshot
	if snap.RunnerId != runner || snap.Base != base || snap.Model != preview.Model || snap.Runner != preview.Runner ||
		snap.Hosted != preview.Hosted || snap.Actions != preview.Actions || snap.Connection != preview.Connection {
		return nil, ErrProgramStandingNotCovered
	}
	target := ProgramTemplateCheckout{Owner: s.owner, Revision: snap.Revision, InstallEntryId: entry, Template: preview.Template, ReleaseSha256: preview.Sha256,
		Scope: ProgramTemplateRunScope{RunnerId: runner, ProgramId: grant.Schedule.ProgramId, EntryId: grant.Schedule.ProgramEntryId, ScheduleId: schedule, ApprovalId: active.approvalId, Repository: repository, Base: base, Model: preview.Model}}
	recheck := func(ctx context.Context, observed Id) error {
		if observed != (Id{}) {
			return ErrProgramStandingNotCovered
		}
		if err := offer.current(ctx); err != nil {
			return err
		}
		next, err := self.standing.templateActivation(ctx, schedule, entry)
		if err != nil {
			return err
		}
		if next.approvalId != active.approvalId || next.preview.PreviewSha256 != preview.PreviewSha256 || next.preview.branch() != preview.branch() {
			return ErrProgramStandingNotCovered
		}
		return s.current(ctx, runner)
	}
	if err := recheck(ctx, Id{}); err != nil {
		return nil, err
	}
	private, err := s.at(repository).OpenTemplateInstall(ctx, target)
	if err != nil || private == nil {
		if private != nil {
			_ = private.Close()
		}
		return nil, templateRefused(err)
	}
	work := &programTemplateInstall{private: private, preview: preview, base: snap.Files, reads: templateReadChecks(preview.Checks), programTemplateGuest: programTemplateGuest{
		target: target, guest: private, settings: &self.standing.program, checks: preview.Checks, pins: maps.Clone(preview.ToolPins), recheck: recheck}}
	if err := work.current(ctx, Id{}); err != nil {
		_ = work.Close()
		return nil, err
	}
	return work, nil
}

// A read after a lost response cannot start a second delivery.
func (self *programTemplateInstall) Receipt(ctx context.Context) (*ProgramTemplateResult, error) {
	if err := self.current(ctx, Id{}); err != nil {
		return nil, err
	}
	receipt, err := self.private.Receipt(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, err
	}
	if receipt == nil {
		return nil, nil
	}
	result := *receipt
	if result.Program != self.target.Scope.ProgramId || result.Schedule != self.target.Scope.ScheduleId ||
		result.Pending != "" || result.Branch != self.preview.branch() || result.DraftChange || result.Findings < 0 ||
		result.Draft != (!result.Parked && self.preview.Hosted) || self.preview.Previous != "" && self.preview.Hosted && !result.Parked {
		return nil, ErrProgramStandingNotCovered
	}
	self.delivered = true
	return &result, nil
}

// A file adopted from the base is not a write.
func (self *programTemplateInstall) planned() map[string]string {
	files := map[string]string{}
	for _, change := range self.preview.Files {
		if change.Action != "adopt" {
			files[change.Path] = change.After
		}
	}
	return files
}

// Even unplanned private edits must fit inside the same checkout. The
// baseline is exclusively written by the verifier, never by a guest.
func (self *programTemplateInstall) paths(files map[string]string) bool {
	baseline := self.preview.Baseline
	if _, ok := files[baseline]; ok {
		return false
	}
	return templateGuestPaths(self.base, files, map[string]string{baseline: ""})
}

// No check runs until every declared tool was read and verified.
func (self *programTemplateInstall) Prepare(ctx context.Context, files map[string]string) error {
	if self.delivered || self.prepared || !self.ready() || !maps.Equal(self.planned(), files) || !self.paths(files) {
		return ErrProgramStandingNotCovered
	}
	if err := self.current(ctx, Id{}); err != nil {
		return err
	}
	if err := self.private.Prepare(ctx, maps.Clone(files)); err != nil {
		return err
	}
	self.prepared = true
	self.baseline = templateBaseline{}
	return self.current(ctx, Id{})
}

// Record every parsed result independently for the eventual baseline.
func (self *programTemplateInstall) Check(ctx context.Context, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if self.delivered || !self.prepared || self.checked >= len(self.reads) || !reflect.DeepEqual(self.reads[self.checked], check) {
		return nil, 0, ErrProgramStandingNotCovered
	}
	if err := self.command(ctx, check, pin, env); err != nil {
		return nil, 0, err
	}
	data, exit, err := self.private.Check(ctx, templateGuestCheck(check), pin, maps.Clone(env))
	data, exit, err = self.output(ctx, data, exit, err)
	if err != nil {
		return nil, 0, err
	}
	found, err := templateReadCheck(check.Reader, data, exit)
	if err != nil {
		return nil, 0, err
	}
	if self.preview.Template == "ci-gate" && len(found) != 0 {
		return nil, 0, ErrProgramInvalid
	}
	self.baseline.add(check, found)
	self.checked++
	return data, exit, nil
}

// The checkout returns a complete changed path set, not a patch supplied
// by a model or a list filtered to the approved locations.
func (self *programTemplateInstall) Changes(ctx context.Context) (map[string]string, error) {
	if self.delivered || !self.prepared || self.checked != len(self.reads) || self.files != nil {
		return nil, ErrProgramStandingNotCovered
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, err
	}
	files, err := self.private.Changes(ctx)
	if err != nil {
		return nil, templateRefused(err)
	}
	if files == nil || !self.paths(files) {
		return nil, ErrProgramTemplateUnavailable
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, err
	}
	self.files = maps.Clone(files)
	return maps.Clone(files), nil
}

// A lockfile expansion must preserve every existing dependency. Extra
// writes can only remain private. Compare the exact host-produced baseline.
func (self *programTemplateInstall) validate(delivery *ProgramTemplateDelivery) error {
	if delivery == nil || self.delivered || self.files == nil || self.checked != len(self.reads) {
		return ErrProgramStandingNotCovered
	}
	preview := self.preview
	if !self.paths(self.files) {
		return ErrProgramInvalid
	}
	expected := self.planned()
	for name, before := range preview.baseLocks {
		after, ok := self.files[name]
		if ok && len(after) <= self.settings.TemplateMaxByteCount && preview.Lockfiles[name] == sha256.Sum256([]byte(before)) && templateLockAddsOnly(name, before, after) {
			expected[name] = after
		}
	}
	parked := !maps.Equal(expected, self.files) || preview.Hosted && preview.Previous != ""
	files := maps.Clone(self.files)
	baseline, err := self.baseline.text()
	if err != nil {
		return err
	}
	files[preview.Baseline] = baseline
	result := ProgramTemplateResult{Program: self.target.Scope.ProgramId, Schedule: self.target.Scope.ScheduleId,
		Branch: preview.branch(), Parked: parked, Draft: preview.Hosted && !parked, Findings: self.baseline.count}
	title := "Install " + preview.Name + " " + preview.Version
	if preview.Previous != "" {
		title = "Changes checks: " + preview.Name + " " + preview.Version
	}
	if delivery.Result != result || delivery.Branch != result.Branch || delivery.Parked != result.Parked ||
		delivery.Draft != result.Draft || delivery.Title != title || delivery.Body != preview.body(&self.baseline) || !maps.Equal(delivery.Files, files) {
		return ErrProgramStandingNotCovered
	}
	return nil
}

// Never retry a write after an ambiguous result. A fresh ResumeTemplate
// asks the authenticated workspace for the same committed receipt.
func (self *programTemplateInstall) Deliver(ctx context.Context, delivery *ProgramTemplateDelivery) error {
	if err := self.validate(delivery); err != nil {
		return err
	}
	if err := self.current(ctx, Id{}); err != nil {
		return err
	}
	copy := *delivery
	copy.Files = maps.Clone(delivery.Files)
	self.delivered = true
	if err := self.private.Commit(ctx, self.target, &copy); err != nil {
		return err
	}
	receipt, err := self.Receipt(ctx)
	if err != nil {
		return err
	}
	if receipt == nil || *receipt != delivery.Result {
		return ErrProgramStandingHistoryUnproved
	}
	return nil
}
