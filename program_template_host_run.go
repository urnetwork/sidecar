//go:build !ios_extension && !sidecar_http

// Only a scheduler with an authenticated active occurrence can open a
// checking workspace. Its guest never receives personal approval authority.
package sidecar

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"sync"
	"time"
)

// Private scheduler data. An agent or RPC cannot populate this key.
type programTemplateRunKey struct{}

// The same reviewed release and verified approval drive every check.
type programTemplateRunAccess struct {
	start   *ProgramScheduledStart
	preview *ProgramTemplatePreview
}

// A health observation moves the program tip. Only the verified direct
// successor recording this same occurrence is eligible for retention.
func (self *ProgramScheduler) currentTemplateReview(ctx context.Context, start *ProgramScheduledStart, observed Id) error {
	return programProved(ctx, func(ctx context.Context) error { return self.currentTemplateReviewOnce(ctx, start, observed) })
}

// One such proof.
func (self *ProgramScheduler) currentTemplateReviewOnce(ctx context.Context, start *ProgramScheduledStart, observed Id) error {
	if _, err := self.checkTemplateStart(ctx, start); err != nil {
		return err
	}
	if observed == (Id{}) {
		return self.currentTemplate(ctx, start)
	}
	record, store, err := self.openRunner()
	if err != nil {
		return err
	}
	view, err := self.read(ctx, record, store)
	if err != nil {
		return err
	}
	proof, err := view.healthOrigin(start, self.RunnerId)
	if err != nil {
		return err
	}
	active := view.history.entries[proof.ActivationId]
	if active == nil {
		return ErrProgramStandingHistoryUnproved
	}
	result := &ProgramScheduleResult{RunId: start.RunId, Due: start.Due}
	current, err := self.checked(ctx, proof.ScheduleId, result, active)
	if err != nil {
		return err
	}
	v := current.Version
	if current.ApprovalId != start.ApprovalId || !reflect.DeepEqual(current.Approval, start.Approval) || v == nil ||
		v.EntryId != observed || v.Replaces == nil || *v.Replaces != start.Version.EntryId || v.health == nil || !v.health.Observed.valid() {
		return ErrProgramStandingHistoryUnproved
	}
	saved := v.health.Observed
	if saved.ScheduleId != proof.ScheduleId || saved.ActivationId != proof.ActivationId || saved.ApprovalId != proof.ApprovalId ||
		saved.ClaimId != proof.ClaimId || saved.RunId != proof.RunId {
		return ErrProgramStandingHistoryUnproved
	}
	if !start.Deadline.IsZero() && !clockOrReal(self.Clock).Now().Before(start.Deadline) {
		return ErrProgramSchedulePausedTimeout
	}
	return ctx.Err()
}

// Require the local authenticated scheduler, not merely the same public
// program id. The approved installation must already exist at this release.
func (self *programTemplateOffer) openRun(ctx context.Context, scope ProgramTemplateRunScope) (ProgramTemplateRunWorkspace, error) {
	access, ok := ctx.Value(programTemplateRunKey{}).(*programTemplateRunAccess)
	origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	_, bounded := ctx.Deadline()
	if !ok || access == nil || access.preview == nil || origin == nil || origin.templateScheduler == nil || !bounded {
		return nil, ErrProgramStandingNotCovered
	}
	scheduler := origin.templateScheduler
	s, v, start := self.session, self.snapshot, access.start
	if scheduler.runner != s.host.device || scheduler.Standing != s.host.standing || scope.RunnerId != s.owner.DeviceId || scope.RunnerId != v.RunnerId {
		return nil, ErrProgramStandingNotCovered
	}
	program, err := scheduler.checkTemplateStart(ctx, start)
	if err != nil {
		return nil, err
	}
	expected := ProgramTemplateRunScope{RunId: start.RunId, ProgramId: program.Id, EntryId: start.Version.EntryId, RunnerId: scheduler.RunnerId,
		ApprovalId: start.ApprovalId, ScheduleId: start.Approval.Schedule.ScheduleId, Repository: v.Repository, Base: v.Base, Model: v.Model}
	if expected != scope || v.Task != program.Template.Task || scope.Repository != program.Template.Selection.Repository || scope.Model != program.Template.Selection.Model {
		return nil, ErrProgramStandingNotCovered
	}
	target := ProgramTemplateCheckout{Scope: scope, Owner: s.owner, Revision: v.Revision, Template: program.Template.Id, ReleaseSha256: program.Template.Sha256}
	recheck := func(ctx context.Context, observed Id) error {
		if err := self.current(ctx); err != nil {
			return err
		}
		if err := scheduler.currentTemplateReview(ctx, start, observed); err != nil {
			return err
		}
		return s.current(ctx, scope.RunnerId)
	}
	if err := recheck(ctx, Id{}); err != nil {
		return nil, err
	}
	guest, err := s.at(scope.Repository).OpenTemplateRun(ctx, target)
	if err != nil || guest == nil {
		if guest != nil {
			_ = guest.Close()
		}
		return nil, templateRefused(err)
	}
	work := &programTemplateRun{private: guest, files: maps.Clone(v.Files), limit: start.Approval.RunBudget.Amount, clock: scheduler.Clock,
		programTemplateGuest: programTemplateGuest{target: target, guest: guest, settings: &s.host.standing.program,
			checks: access.preview.Checks, pins: maps.Clone(access.preview.ToolPins), recheck: recheck}}
	if err := work.current(ctx, Id{}); err != nil {
		_ = work.Close()
		return nil, err
	}
	return work, nil
}

// The checkout's repository for this run's delivery, nil where its guest answers no objects or before its base was
// read. The objects are held to their ids, so the guest decides nothing by answering them (§41.12).
func (self *programTemplateRun) deliveryObjects(settings *ProgramTemplateDeliverySettings) *templateObjects {
	guest, ok := self.private.(ProgramTemplateRepositoryGuest)
	if !ok || self.guard == nil {
		return nil
	}
	return &templateObjects{guest: guest, checkout: self.target, settings: settings}
}

// Has the run start from the program's own open branch instead of the base commit's tree: every check, fix and witness
// after this is held to it. Its checks' own files must be the base's.
func (self *programTemplateRun) takeUp(tree map[string]string) error {
	if self.guard == nil || self.retained || self.attempts != 0 || len(tree) == 0 || !templateGuestPaths(self.guard.base, tree) {
		return ErrProgramStandingNotCovered
	}
	for name := range tree {
		if self.guard.controlled(name) && tree[name] != self.guard.base[name] {
			return ErrProgramStandingNotCovered
		}
	}
	for name := range self.guard.base {
		if _, stands := tree[name]; !stands && self.guard.controlled(name) {
			return ErrProgramStandingNotCovered
		}
	}
	self.guard.base = maps.Clone(tree)
	return nil
}

// The outer verifier is the sole serial caller. Only a candidate which
// came from this guest may cross into a private review.
type programTemplateRun struct {
	programTemplateGuest
	private   ProgramTemplateChecker
	files     map[string]string
	guard     *templateGuard
	candidate map[string]string
	// What the guest returned and the person's answers put on it, nil and none where candidate is the guest's own.
	source map[string]string
	grants []templateSuppression
	// What the checks' own tools made of each file before any agent worked here (program_template_tool_fix.go).
	tooled   map[string]map[string]bool
	limit    uint64
	turns    int
	attempts int
	// When an evaluation's authority was last proved, on the scheduler's clock (program_template_eval_host.go).
	clock Clock
	// held while a proof is read, before proofLock, which guards the fields after it
	proveLock sync.Mutex
	proofLock sync.Mutex
	proved    time.Time
	renewing  bool
	witnessed bool
	finished  bool
	retained  bool
}

// See templateFixer.
func (self *programTemplateRun) Fixes() bool {
	fixer, ok := self.private.(templateFixer)
	return !ok || fixer.Fixes()
}

// Capture an immutable snapshot and require the exact model, task cell,
// base identity, release hash and file paths from the enrolled reader.
func (self *programTemplateRun) Base(ctx context.Context) (*ProgramTemplateRunBase, error) {
	if self.guard != nil || self.retained {
		return nil, ErrProgramStandingNotCovered
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, err
	}
	base, err := self.private.Base(ctx)
	if err != nil {
		return nil, err
	}
	if base == nil || base.Cell.Template != self.target.Template || base.Cell.Manifest != self.target.ReleaseSha256 ||
		base.Cell.Model != self.target.Scope.Model {
		return nil, ErrProgramStandingNotCovered
	}
	guard, err := base.guard(self.target.Scope, self.files)
	if err != nil {
		return nil, err
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, err
	}
	self.guard = &guard
	copy := *base
	copy.Files = maps.Clone(base.Files)
	copy.Controls = slices.Clone(base.Controls)
	copy.Suppressions = slices.Clone(base.Suppressions)
	return &copy, nil
}

// Neither a refreshed offer nor a runner reconnect can refill a run's meter.
func (self *programTemplateRun) Meter(ctx context.Context, scope ProgramTemplateRunScope) (uint64, int, error) {
	if self.retained || scope != self.target.Scope {
		return 0, 0, ErrProgramStandingNotCovered
	}
	if err := self.current(ctx, Id{}); err != nil {
		return 0, 0, err
	}
	amount, turns, err := self.private.Meter(ctx)
	if err != nil {
		return 0, 0, err
	}
	if amount == 0 || amount > self.limit || turns <= 0 || self.turns > 0 && turns > self.turns {
		return 0, 0, ErrProgramStandingNotCovered
	}
	if err := self.current(ctx, Id{}); err != nil {
		return 0, 0, err
	}
	self.limit, self.turns = amount, turns
	return amount, turns, nil
}

// The measured guest takes a fresh scratch copy with the base controls
// restored. It cannot decline a test or replace a rule with a local file.
func (self *programTemplateRun) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if self.retained || self.guard == nil {
		return nil, 0, ErrProgramStandingNotCovered
	}
	if err := self.command(ctx, check, pin, env); err != nil {
		return nil, 0, err
	}
	source := self.guard.base
	if self.candidate != nil {
		source = self.candidate
	}
	expected := self.guard.checked(source, check)
	if !maps.Equal(tree, expected) {
		return nil, 0, ErrProgramStandingNotCovered
	}
	data, exit, err := self.private.CheckTree(ctx, expected, templateGuestCheck(check), pin, maps.Clone(env))
	return self.output(ctx, data, exit, err)
}

// The repository's own objects, for what its history says of a finding. Nil where the guest answers none.
func (self *programTemplateRun) history() templateObjectReader {
	read := templateObjectsOf(self.guest, self.target)
	if read == nil {
		return nil
	}
	return func(ctx context.Context, oid string) (string, []byte, error) {
		if self.retained || self.closed {
			return "", nil, ErrProgramStandingNotCovered
		}
		return read(ctx, oid)
	}
}

// A model never selects its own identity, price, deadline or checkout.
// The outer release reader supplied the exact instructions and failures.
func (self *programTemplateRun) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	deadline, ok := ctx.Deadline()
	if !ok || !request.Deadline.Equal(deadline) || self.retained || !self.ready() || self.guard == nil || request.Attempt != self.attempts+1 ||
		request.RemainingNanoUsd != self.limit || request.Turns != self.turns || request.Turns <= 0 || request.Failure == "" {
		return nil, ErrProgramStandingNotCovered
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, err
	}
	self.attempts = request.Attempt
	self.witnessed, self.finished = false, false
	self.source, self.grants, self.candidate = nil, nil, nil
	candidate, err := self.private.Fix(ctx, request)
	if err != nil {
		return nil, err
	}
	if len(candidate) == 0 || !templateGuestPaths(self.guard.base, candidate) {
		return nil, ErrProgramInvalid
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, err
	}
	self.candidate = nil
	if !maps.Equal(candidate, self.guard.base) {
		// an attempt that changed nothing leaves no work to witness or keep
		self.candidate = maps.Clone(candidate)
	}
	return maps.Clone(candidate), nil
}

// Regression witnesses and final evidence cover the same immutable pair.
func (self *programTemplateRun) pair(ctx context.Context, base, candidate map[string]string) error {
	if self.retained || self.candidate == nil || self.guard == nil || !maps.Equal(base, self.guard.base) || !maps.Equal(candidate, self.candidate) ||
		self.reviewed(candidate) != nil || templateEditRoom(base, candidate, self.settings.templateDelivery().LineMaxCount) != nil {
		return ErrProgramStandingNotCovered
	}
	return self.current(ctx, Id{})
}

// A regression test must have been observed failing against the base.
func (self *programTemplateRun) RegressionFailures(ctx context.Context, base, candidate map[string]string) (map[string]bool, error) {
	if err := self.pair(ctx, base, candidate); err != nil {
		return nil, err
	}
	failed, err := self.private.RegressionFailures(ctx, maps.Clone(base), maps.Clone(candidate))
	if err != nil {
		return nil, err
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, err
	}
	self.witnessed = true
	return maps.Clone(failed), nil
}

// The ordinary verifier still decides whether this returned evidence
// satisfies the template-specific requirements.
func (self *programTemplateRun) FinishEvidence(ctx context.Context, base, candidate map[string]string) (ProgramTemplateFinishEvidence, error) {
	if !self.witnessed {
		return ProgramTemplateFinishEvidence{}, ErrProgramStandingNotCovered
	}
	if err := self.pair(ctx, base, candidate); err != nil {
		return ProgramTemplateFinishEvidence{}, err
	}
	evidence, err := self.private.FinishEvidence(ctx, maps.Clone(base), maps.Clone(candidate))
	if err != nil {
		return ProgramTemplateFinishEvidence{}, err
	}
	if err := self.current(ctx, Id{}); err != nil {
		return ProgramTemplateFinishEvidence{}, err
	}
	self.finished = true
	return evidence, nil
}

// See templateOwnEvidence. The pair is held as FinishEvidence holds it, and the enclave is asked nothing.
func (self *programTemplateRun) ownEvidence(ctx context.Context, base, candidate map[string]string) error {
	if !self.witnessed {
		return ErrProgramStandingNotCovered
	}
	if err := self.pair(ctx, base, candidate); err != nil {
		return err
	}
	self.finished = true
	return nil
}

// After a successful observation the original program entry is no longer
// the head. Require its precise signed successor, never a general newer tip.
func (self *programTemplateRun) Retain(ctx context.Context, scope ProgramTemplateRunScope, review *ProgramTemplateRunReview) error {
	if self.retained || scope != self.target.Scope || review == nil || self.guard == nil || !self.ready() ||
		review.Attempts != self.attempts || len(review.Findings) > 0 && review.ObservedEntryId == (Id{}) ||
		!maps.Equal(review.Candidate, self.candidate) || self.candidate != nil && !self.finished {
		return ErrProgramStandingNotCovered
	}
	observed := review.ObservedEntryId
	if err := self.current(ctx, observed); err != nil {
		return err
	}
	copy := *review
	copy.Candidate = maps.Clone(review.Candidate)
	copy.Revisions = maps.Clone(review.Revisions)
	copy.Findings = slices.Clone(review.Findings)
	copy.Written = maps.Clone(review.Written)
	copy.Result = review.Result.clone()
	copy.Paused = slices.Clone(review.Paused)
	self.retained = true
	if err := self.private.Retain(ctx, self.target, &copy); err != nil {
		return err
	}
	return self.current(ctx, observed)
}
