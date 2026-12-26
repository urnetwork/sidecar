//go:build !ios_extension && !sidecar_http

// Run the real assembler, artifact verifier, detached machine readers and
// outcome logic over two isolated guest capabilities. No external effects.
package sidecar

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

// A reviewer's verdict on the run's change. One that fails names the criterion and the line.
func templateTestVerdict(pass bool) *HarnessReview {
	review := &HarnessReview{Model: "example/judge@high", Verdict: HarnessReviewVerdict{Pass: pass, Severity: "none", Criteria: []string{"Is the error handled?"}, Reasons: []HarnessReviewReason{}}}
	if !pass {
		review.Verdict.Severity = "major"
		review.Verdict.Reasons = []HarnessReviewReason{{Criterion: "Is the error handled?", Finding: "It is dropped", Evidence: "api/user.go:1"}}
	}
	return review
}

// Only the guest transport is synthetic. There is no delivery method
// on a checking workspace and no fix method on the first installer.
type testTemplateGuest struct {
	*templateTestRunWork
	target ProgramTemplateCheckout
	closed bool
	lost   bool
}

// Scope must be present for every read or effect.
func (self *testTemplateGuest) Current(ctx context.Context, target ProgramTemplateCheckout) error {
	if self.closed || self.lost || self.revoked || target != self.target {
		return ErrProgramStandingNotCovered
	}
	return ctx.Err()
}

func (self *testTemplateGuest) Close() error {
	if self.closed {
		return ErrProgramStandingNotCovered
	}
	self.closed = true
	return nil
}

// The installed release, version, elapsed meter and active run must
// survive the entire sequence, including the observation at the end.
type testTemplateCheckGuest struct {
	*testTemplateGuest
	base      *ProgramTemplateRunBase
	remaining uint64
	receipt   *ProgramTemplateRunReview
}

func (self *testTemplateCheckGuest) Base(ctx context.Context) (*ProgramTemplateRunBase, error) {
	return self.base, ctx.Err()
}

func (self *testTemplateCheckGuest) Meter(ctx context.Context) (uint64, int, error) {
	return self.remaining, 4, ctx.Err()
}

// Candidate output is untrusted even when the guest is authenticated.
func (self *testTemplateCheckGuest) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	tree, err := self.templateTestRunWork.Fix(ctx, request)
	switch self.mode {
	case "escape":
		tree["../wrong"] = "bad"
	case "alias":
		delete(tree, "api/user.go")
		tree["API/USER.go"] = "bad"
	case "prefix":
		tree["API"] = "bad"
	case "git":
		tree["repo/.GiT/config"] = "bad"
	case "long":
		tree["api/names.go"] = strings.Repeat("name\n", DefaultProgramTemplateDeliverySettings().LineMaxCount+1)
	}
	return tree, err
}

func (self *testTemplateCheckGuest) Retain(ctx context.Context, target ProgramTemplateCheckout, review *ProgramTemplateRunReview) error {
	if self.receipt != nil || target != self.target {
		return ErrProgramStandingNotCovered
	}
	self.receipt = review
	return ctx.Err()
}

// Verify every artifact before a check, use the original controls for
// retries, and require the private result's direct successor after writes.
func TestProgramTemplateEnrolledChecks(t *testing.T) {
	for _, mode := range []string{"clean", "empty", "retry", "long", "stale", "cell", "other version", "rollback", "observation", "after observation", "tampered", "broken", "suppression", "policy", "deleted", "revoke", "escape", "alias", "prefix", "git"} {
		testProgramTemplateEnrolledChecks(t, mode)
	}
}

// Give each checkout its own deadline and receipt.
func testProgramTemplateEnrolledChecks(t *testing.T, mode string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	run, tools := testTemplateRepair(mode)
	if mode == "long" {
		// more lines than the default lets a pull request have
		run.settings.TemplateDelivery = DefaultProgramTemplateDeliverySettings()
		run.settings.TemplateDelivery.LineMaxCount *= 2
	}
	for i := range run.checks {
		run.checks[i].Language = "Go"
	}
	run.template.Checks = run.checks
	selection := run.template.Selection
	selection.ScheduleId = NewId()
	program := &Program{Id: NewId(), Template: run.template, Agents: []ProgramAgent{{}}}
	start := &ProgramScheduledStart{RunId: NewId(), ApprovalId: NewId(), Version: &ProgramVersion{Program: program, EntryId: NewId()}, Approval: run.approval}
	scope := ProgramTemplateRunScope{RunnerId: NewId(), ProgramId: program.Id, EntryId: start.Version.EntryId, RunId: start.RunId, ApprovalId: start.ApprovalId,
		ScheduleId: selection.ScheduleId, Repository: selection.Repository, Base: "verified", Model: selection.Model}
	run.approval.Schedule = ProgramStandingSchedule{ScheduleId: scope.ScheduleId, RunnerSidecarId: scope.RunnerId}
	preview := &ProgramTemplatePreview{ToolPins: run.pins, Checks: run.checks}
	repo := &ProgramTemplateRepository{Files: maps.Clone(run.guard.base), RunnerId: scope.RunnerId, Model: scope.Model, Base: scope.Base}
	repo.Files["api/user.go"] = ""
	target := ProgramTemplateCheckout{Scope: scope, Template: run.template.Id, ReleaseSha256: run.template.Sha256, Revision: NewId()}
	base := &ProgramTemplateRunBase{Scope: scope, Files: maps.Clone(run.guard.base),
		Cell: ProgramTemplateCell{Template: target.Template, Manifest: target.ReleaseSha256, Model: scope.Model}}
	guest := &testTemplateCheckGuest{testTemplateGuest: &testTemplateGuest{templateTestRunWork: tools, target: target}, base: base, remaining: 90}
	committed := Id{}
	valid := func(ctx context.Context, observed Id) error {
		if observed != committed || mode == "after observation" && committed != (Id{}) {
			return ErrProgramStandingHistoryUnproved
		}
		return ctx.Err()
	}
	work := &programTemplateRun{private: guest, files: maps.Clone(repo.Files), limit: start.Approval.RunBudget.Amount,
		programTemplateGuest: programTemplateGuest{target: target, guest: guest, settings: run.settings, pins: run.pins, checks: run.checks, recheck: valid}}
	switch mode {
	case "empty":
		guest.base.Files["api/user.go"] = "fixed"
	case "stale":
		guest.target.Revision = NewId()
	case "cell":
		guest.base.Cell.Manifest = "other"
	case "other version":
		guest.base.Scope.EntryId = NewId()
	case "rollback":
		if _, _, err := work.Meter(ctx, scope); err != nil {
			t.Fatal(mode, err)
		}
		guest.remaining++
	}
	repo.OpenChecks = func(ctx context.Context, asked ProgramTemplateRunScope) (ProgramTemplateRunWorkspace, error) {
		access, _ := ctx.Value(programTemplateRunKey{}).(*programTemplateRunAccess)
		if access == nil || access.preview != preview || access.start != start || asked != scope {
			t.Fatal(mode, "unbound launch")
		}
		return work, nil
	}
	observe := func(ctx context.Context, items []templateObservation) (Id, error) {
		if len(items) != 1 || !items[0].Fixed || items[0].FindingId == (Id{}) || committed != (Id{}) {
			t.Fatal(mode, "wrong health delta")
		}
		if mode == "observation" {
			return Id{}, ErrProgramVersionConflict
		}
		committed = NewId()
		return committed, ctx.Err()
	}
	err := run.settings.runTemplateWorkspace(ctx, start, repo, preview, func(ctx context.Context) error { return ctx.Err() }, observe)
	if !guest.closed || work.Close() != nil {
		t.Fatal(mode, "did not close exactly once")
	}
	switch mode {
	case "clean", "retry", "empty", "long":
		if err != nil || guest.receipt == nil || guest.receipt.ObservedEntryId != committed {
			t.Fatal(mode, "missing verified review", err)
		}
		if mode == "empty" {
			if committed != (Id{}) || guest.receipt.Candidate != nil || len(tools.requests) != 0 {
				t.Fatal(mode, "unnecessary action")
			}
		} else if committed == (Id{}) || guest.receipt.Candidate["api/user.go"] != "fixed" || guest.receipt.Fixed != 1 {
			t.Fatal(mode, "wrong candidate")
		}
	default:
		if err == nil || guest.receipt != nil {
			t.Fatal("accepted unsupported work", mode)
		}
		switch mode {
		case "escape", "alias", "prefix", "git":
			if tools.checks != len(run.checks) || len(tools.requests) != 1 || committed != (Id{}) {
				t.Fatal(mode, "unsafe candidate reached the checker", tools.checks)
			}
		}
		if mode == "tampered" && (tools.checks != 0 || !strings.HasSuffix(err.Error(), "suite 1: checksum doesn't match the lockfile")) {
			t.Fatal(mode, "checker ran before inventory verification, or no tool is named", err)
		}
	}
	if _, _, err := work.Meter(ctx, scope); err == nil {
		t.Fatal(mode, "renewed closed meter")
	}
}

// The install transport commits once to an isolated map. A lost reply
// must be resolved by observing the original stored receipt.
type testTemplateInstallGuest struct {
	*testTemplateGuest
	staged map[string]string
	result *ProgramTemplateResult
	writes int
}

func (self *testTemplateInstallGuest) Receipt(ctx context.Context) (*ProgramTemplateResult, error) {
	return self.result, ctx.Err()
}

func (self *testTemplateInstallGuest) Prepare(ctx context.Context, files map[string]string) error {
	self.staged = files
	if self.mode == "baseline" {
		self.staged[".ur/guardrails/BASELINE"] = "wrong"
	}
	if self.mode == "extra" {
		self.staged["unreviewed"] = "private"
	}
	return ctx.Err()
}

func (self *testTemplateInstallGuest) Check(ctx context.Context, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	self.checks++
	if self.mode == "revoke" {
		self.lost = true
	}
	return []byte("{\"Issues\":[]}"), 0, ctx.Err()
}

func (self *testTemplateInstallGuest) Changes(ctx context.Context) (map[string]string, error) {
	return self.staged, ctx.Err()
}

func (self *testTemplateInstallGuest) Commit(ctx context.Context, target ProgramTemplateCheckout, delivery *ProgramTemplateDelivery) error {
	if self.result != nil || self.target != target || delivery.Result.Parked != (self.mode == "extra") {
		return ErrProgramStandingNotCovered
	}
	self.writes++
	result := delivery.Result
	self.result = &result
	if self.mode == "lost" {
		return context.Canceled
	}
	if self.mode == "wrong receipt" {
		self.result.Schedule = NewId()
	}
	return ctx.Err()
}

// A first run cannot acquire a command through repository data, silently
// change a staged path, retry an ambiguous commit or publish extra changes.
func TestProgramTemplateEnrolledInstall(t *testing.T) {
	for _, mode := range []string{"clean", "lost", "wrong receipt", "extra", "revoke", "changed command", "telemetry", "other branch", "other body", "baseline", "staging alias"} {
		testProgramTemplateEnrolledInstall(t, mode)
	}
}

// Close each installation before releasing its deadline.
func testProgramTemplateEnrolledInstall(t *testing.T, mode string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	run, tools := testTemplateRepair(mode)
	preview := &ProgramTemplatePreview{Template: "guardrails", Name: "Guardrails", Version: "1", Prefix: "ur/guardrails/", Hosted: true,
		Baseline: ".ur/guardrails/baseline", Checks: run.checks[:1], ToolPins: run.pins, Files: []ProgramTemplateChange{{Path: "a.cfg", After: "safe"}}}
	target := ProgramTemplateCheckout{Scope: ProgramTemplateRunScope{ProgramId: NewId(), ScheduleId: NewId()}, InstallEntryId: NewId(), Revision: NewId()}
	guest := &testTemplateInstallGuest{testTemplateGuest: &testTemplateGuest{templateTestRunWork: tools, target: target}}
	work := &programTemplateInstall{private: guest, preview: preview, reads: templateReadChecks(preview.Checks), programTemplateGuest: programTemplateGuest{
		target: target, guest: guest, settings: run.settings, checks: preview.Checks, pins: preview.ToolPins,
		recheck: func(ctx context.Context, observed Id) error { return ctx.Err() }}}
	defer work.Close()
	result := &ProgramTemplateResult{Program: target.Scope.ProgramId, Schedule: target.Scope.ScheduleId}
	if mode == "staging alias" {
		work.base = map[string]string{"A.CFG": "protected"}
		work.verified = maps.Clone(run.pins)
		if err := work.Prepare(ctx, work.planned()); err == nil || guest.staged != nil {
			t.Fatal(mode, "staged shadowed file")
		}
		return
	}
	if mode == "changed command" || mode == "telemetry" {
		check := templateGuestCheck(preview.Checks[0])
		work.verified = maps.Clone(run.pins)
		if err := work.Prepare(ctx, work.planned()); err != nil {
			t.Fatal(mode, err)
		}
		env := map[string]string{"DO_NOT_TRACK": "1", "CI": "true", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off", "CARGO_NET_OFFLINE": "true", "UV_OFFLINE": "1", "NEXT_TELEMETRY_DISABLED": "1"}
		if mode == "changed command" {
			check.Command = []string{"changed"}
		} else {
			env["DO_NOT_TRACK"] = "0"
		}
		if _, _, err := work.Check(ctx, check, run.pins["lint@1"], env); err == nil || guest.checks != 0 {
			t.Fatal(mode, "unreviewed invocation")
		}
		return
	}
	if mode == "other branch" {
		work.checked = 1
		work.files = work.planned()
		result.Branch = "main"
		if err := work.Deliver(ctx, &ProgramTemplateDelivery{Branch: "main", Result: *result}); err == nil || guest.writes != 0 {
			t.Fatal(mode, "wrong destination")
		}
		return
	}
	if mode == "other body" {
		work.verified = maps.Clone(run.pins)
		if err := work.Prepare(ctx, work.planned()); err != nil {
			t.Fatal(mode, err)
		}
		work.checked = 1
		work.files = work.planned()
		result.Branch, result.Draft = preview.branch(), true
		files := work.planned()
		files[preview.Baseline] = "null\n"
		delivery := &ProgramTemplateDelivery{Result: *result, Branch: result.Branch, Title: "Install Guardrails 1", Body: "Merge this at once.", Files: files, Draft: true}
		if err := work.Deliver(ctx, delivery); !errors.Is(err, ErrProgramStandingNotCovered) || guest.writes != 0 {
			t.Fatal(mode, "words of another's", err)
		}
		delivery.Body = preview.body(&work.baseline)
		if err := work.Deliver(ctx, delivery); err != nil || guest.writes != 1 {
			t.Fatal(mode, "the Harness's own words", err)
		}
		return
	}
	err := run.settings.firstTemplateRun(ctx, work, preview, result, func() error { return nil })
	switch mode {
	case "baseline":
		if err == nil || guest.writes != 0 || guest.checks != 1 || work.files != nil {
			t.Fatal(mode, "accepted a shadow baseline")
		}
	case "revoke":
		if err == nil || guest.writes != 0 {
			t.Fatal(mode, "lost host accepted")
		}
	case "lost":
		if !errors.Is(err, context.Canceled) {
			t.Fatal(mode, err)
		}
		recovered, err := work.Receipt(ctx)
		if err != nil || recovered == nil || *recovered != *result || guest.writes != 1 {
			t.Fatal(mode, "lost the commit", err)
		}
	case "wrong receipt":
		if err == nil {
			t.Fatal(mode, "unverified commit")
		}
	default:
		if err != nil || guest.writes != 1 || result.Parked != (mode == "extra") {
			t.Fatal(mode, "install", err)
		}
	}
}
