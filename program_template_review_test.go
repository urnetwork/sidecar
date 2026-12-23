//go:build !ios_extension && !sidecar_http

// The private reader can lose an installation or its permission at any point.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// An in-memory signed-view stand-in. The record admission tests own the
// writer's separate authority and replay requirements.
type testTemplateReviewHost struct {
	version  *ProgramVersion
	snapshot *templateCheckSnapshot
	eval     *templateEvalSnapshot
	reads    int
	reject   int
	written  []byte
}

// Simulate an edit on the other device while reading the sealed result.
func (self *testTemplateReviewHost) get(ctx context.Context, id Id) (*ProgramVersion, error) {
	self.reads++
	version := *self.version
	if self.reads == self.reject {
		version.EntryId = NewId()
	}
	return &version, nil
}

// Only the requested program's private findings.
func (self *testTemplateReviewHost) readChecks(context.Context, *ProgramStore, *ProgramVersion) (*templateCheckSnapshot, error) {
	return self.snapshot, nil
}

// Only a previously measured report.
func (self *testTemplateReviewHost) readReport(context.Context, *ProgramStore, *ProgramVersion, string) (*templateEvalSnapshot, error) {
	return self.eval, nil
}

// Capture the exact prospective field, without manufacturing any credentials.
func (self *testTemplateReviewHost) replaceHealth(ctx context.Context, request *ProgramTemplateCheckRequest, resume bool, raw []byte) error {
	if request.EntryId != self.version.EntryId || !resume || request.FindingId != nil || self.written != nil {
		return ErrProgramInvalid
	}
	self.written = raw
	return nil
}

// Exercise the full read and edit path, including the second vault lookup.
func TestProgramTemplateReviewPrivate(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	version := &ProgramVersion{health: run.health, EntryId: NewId(), Program: &Program{Kind: ProgramKindTemplate, Id: NewId(), Template: run.template}}
	id := version.Program.Id
	host := &testTemplateReviewHost{version: version, snapshot: &templateCheckSnapshot{program: id, entry: version.EntryId, health: run.health}}
	service := &templateReview{host: host, get: host.get, replace: host.replaceHealth, limit: run.settings.TemplateMaxByteCount}
	request := &ProgramTemplateCheckRequest{ProgramId: id, EntryId: version.EntryId, Rule: "Go/lint"}
	standing := &ProgramStanding{}
	if err := standing.ResumeTemplateCheck(t.Context(), request, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatal("unconfirmed resume", err)
	}
	if err := standing.TemplateFinding(t.Context(), request, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatal("unconfirmed mark", err)
	}
	if _, err := standing.TemplateChecks(t.Context(), id); !errors.Is(err, ErrProgramTemplateUnavailable) {
		t.Fatal("missing private reader", err)
	}
	if _, err := standing.TemplateReport(t.Context(), id); !errors.Is(err, ErrProgramTemplateUnavailable) {
		t.Fatal("missing private report", err)
	}
	if err := service.change(t.Context(), request, true); !errors.Is(err, ErrProgramPersonAct) {
		t.Fatal("read-only viewer", err)
	}
	host.snapshot.canEdit = true
	host.snapshot.health = nil
	if _, err := service.checks(t.Context(), id); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
		t.Fatal("missing sealed health was displayed", err)
	}
	if err := service.change(t.Context(), request, true); !errors.Is(err, ErrProgramStandingHistoryUnproved) || host.written != nil {
		t.Fatal("missing sealed health allowed a tap", err)
	}
	host.snapshot.health = run.health
	host.reject = host.reads + 2
	if _, err := service.checks(t.Context(), id); !errors.Is(err, ErrProgramVersionConflict) {
		t.Fatal("stale review", err)
	}
	view, err := service.checks(t.Context(), id)
	if err != nil || view.EntryId != version.EntryId || !view.Rows[0].CanResume {
		t.Fatal("missing review", err)
	}
	host.reject = host.reads + 2
	if err := service.change(t.Context(), request, true); !errors.Is(err, ErrProgramVersionConflict) || host.written != nil {
		t.Fatal("stale edit", err)
	}
	if err := service.change(t.Context(), request, true); err != nil || len(host.written) == 0 {
		t.Fatal("missing resume", err)
	}
	updated, err := readTemplateHealth(host.written, run.template, service.limit)
	if err != nil || updated.Rules[0].Paused || !run.health.Rules[0].Paused {
		t.Fatal("altered history", err)
	}
	if _, err := service.report(t.Context(), id, ""); err == nil {
		t.Fatal("lint report became a measurement")
	}
	version.Program.Template = &ProgramTemplate{Id: "evals"}
	plan := testTemplateEvalPlan(t, 36, false, "model")
	report, err := plan.evaluate(t.Context(), &testTemplateEvalWorker{mode: "gain"}, 6480, nil)
	if err != nil {
		t.Fatal(err)
	}
	host.eval = &templateEvalSnapshot{entry: version.EntryId, program: id, plan: plan, report: report}
	host.reject = host.reads + 2
	if _, err := service.report(t.Context(), id, ""); !errors.Is(err, ErrProgramVersionConflict) {
		t.Fatal("stale evaluation", err)
	}
	if result, err := service.report(t.Context(), id, ""); err != nil || result.Report.Verdict != "helps" {
		t.Fatal("lost measured verdict", err)
	}
}

// T14 offers read-only navigation to the owner of an installed program.
// A display label is never enough to classify a template or expose a result.
func TestProgramTemplateReviewActions(t *testing.T) {
	program := &Program{Kind: ProgramKindTemplate, Trusted: true, Template: &ProgramTemplate{Id: "evals"}}
	assertActions := func(tagged, checks, report bool) {
		t.Helper()
		actions := programActions(program, tagged)
		if slices.Contains(actions, "template_checks") != checks || slices.Contains(actions, "template_report") != report {
			t.Fatalf("wrong review targets %v", actions)
		}
	}
	assertActions(false, false, true)
	assertActions(true, false, false)
	program.Template = &ProgramTemplate{Id: "guardrails", Checks: []ProgramTemplateCheck{{Tool: "lint", Language: "Go"}}}
	assertActions(false, true, false)
	assertActions(true, false, false)
	program.Trusted = false
	assertActions(false, false, false)
	program.Trusted = true
	program.Kind = ProgramKindPrompt
	assertActions(false, false, false)
}
