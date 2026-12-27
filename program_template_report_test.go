//go:build !ios_extension && !sidecar_http

// T53 must show the private paired comparison and disjoint drafts exactly as
// measured. A stale or changed result cannot produce a new suggestion.
package sidecar

import (
	"context"
	"testing"
)

// The rule, tasks and power are frozen before the first measurement.
func TestProgramTemplateReportView(t *testing.T) {
	plan := testTemplateEvalPlan(t, 36, false, "model")
	report, err := plan.evaluate(t.Context(), &testTemplateEvalWorker{mode: "harm"}, 6480, nil)
	if err != nil {
		t.Fatal(err)
	}
	version := &ProgramVersion{EntryId: NewId(), Program: &Program{Id: NewId(), Kind: ProgramKindTemplate, Template: &ProgramTemplate{Id: "evals"}}}
	input := &templateEvalSnapshot{entry: version.EntryId, program: version.Program.Id, plan: plan, report: report, removal: &ProgramTemplatePullStatus{Pull: "10", Ci: "pending"}}
	view, err := input.view(version)
	if err != nil || view.Report.Verdict != "hurts" || view.Report.Preview.MinimumPoints != 9 || view.Removal.Pull != "10" {
		t.Fatalf("incomplete paired result %+v %v", view, err)
	}
	input.removal.Pull = "11"
	report.Arms[0].TaskMeans[0] = 0
	if view.Removal.Pull != "10" || view.Report.Arms[0].TaskMeans[0] != 1 {
		t.Fatal("review changed after presentation")
	}
	if _, err := input.view(version); err == nil {
		t.Fatal("altered task mean")
	}
	report.Arms[0].TaskMeans[0] = 1
	report.Preview.MinimumPoints = 1
	if _, err := input.view(version); err == nil {
		t.Fatal("altered planning threshold")
	}
	report.Preview = plan.preview
	report.Verdict = "helps"
	input.removal = nil
	if _, err := input.view(version); err == nil {
		t.Fatal("altered verdict")
	}
	report.Verdict = "hurts"
	version.EntryId = NewId()
	if _, err := input.view(version); err == nil {
		t.Fatal("stale report")
	}
}

// A rule that hurts, or costs more for nothing, can carry the pull request
// that proposes its removal. A rule that helps, or whose effect the tasks
// could not detect at the same cost, cannot (§41.19).
func TestProgramTemplateReportRemoval(t *testing.T) {
	for _, row := range []struct {
		mode    string
		verdict string
		removes bool
	}{{mode: "harm", verdict: "hurts", removes: true}, {mode: "cost", verdict: "costs more for nothing", removes: true}, {mode: "neutral", verdict: "no detectable difference", removes: false}, {mode: "gain", verdict: "helps", removes: false}} {
		plan := testTemplateEvalPlan(t, 36, false, "model")
		report, err := plan.evaluate(t.Context(), &testTemplateEvalWorker{mode: row.mode}, 6480, nil)
		if err != nil || report.Verdict != row.verdict {
			t.Fatalf("%s: %+v %v", row.mode, report, err)
		}
		version := &ProgramVersion{EntryId: NewId(), Program: &Program{Id: NewId(), Kind: ProgramKindTemplate, Template: &ProgramTemplate{Id: "evals"}}}
		view, err := (&templateEvalSnapshot{entry: version.EntryId, program: version.Program.Id, plan: plan, report: report, removal: &ProgramTemplatePullStatus{Pull: "10", Ci: "pending"}}).view(version)
		if row.removes != (err == nil) || row.removes && (view.Removal == nil || view.Removal.Pull != "10") {
			t.Errorf("%s: its removal showed %+v, %v", row.verdict, view, err)
		}
	}
}

// Measure actual disjoint arms and attach the helping draft's own review.
func TestProgramTemplateReportDraft(t *testing.T) {
	original := testTemplateEvalPlan(t, 36, false, "model")
	report, err := original.evaluate(t.Context(), &testTemplateEvalWorker{mode: "neutral"}, 6480, nil)
	if err != nil {
		t.Fatal(err)
	}
	cell := templateEvalCell{Family: "checks", Model: "model", CliVersion: "1.0", Settings: ProgramSha256{1}, Runs: 3}
	plan, err := newProgramEvalDraftPlan(original.tasks, testEvalRule(original.arms[1]), "draft-model", nil, cell, &templateEvalPilot{cell: cell, verified: true, taskDeviation: .19})
	if err != nil {
		t.Fatal(err)
	}
	drafts, err := plan.Drafts(t.Context(), &ProgramEvalDraftSources{
		AdmitSpend: func(context.Context, ProgramEvalDraftPreview) error { return nil },
		AsWritten: func(ctx context.Context, task ProgramEvalTask, index int) (*ProgramEvalTrajectory, error) {
			return &ProgramEvalTrajectory{Run: NewId(), Snapshot: testEvalSnapshot(task), Private: true, Read: func(context.Context) (string, string, error) {
				return "source only", "patch", nil
			}}, nil
		},
		Cross: func(context.Context, Id, string) error { return nil },
		Draft: func(ctx context.Context, ask *ProgramEvalDraftAsk) (*ProgramEvalDraftAnswer, error) {
			return &ProgramEvalDraftAnswer{Text: "draft " + ask.Scope}, nil
		},
	})
	if err != nil || len(drafts) != 2 {
		t.Fatal("drafts", err)
	}
	version := &ProgramVersion{EntryId: NewId(), Program: &Program{Id: NewId(), Kind: ProgramKindTemplate, Template: &ProgramTemplate{Id: "evals"}}}
	input := &templateEvalSnapshot{entry: version.EntryId, program: version.Program.Id, plan: original, report: report}
	for i, draft := range drafts {
		result := templateDraftResult{draft: draft}
		for _, task := range plan.held {
			arm := func(count int) []ProgramEvalGrade {
				var grades []ProgramEvalGrade
				for index := range 3 {
					grades = append(grades, ProgramEvalGrade{Snapshot: testEvalSnapshot(task), Passed: index < count, NanoUsd: 4})
				}
				return grades
			}
			result.grades = append(result.grades, ProgramEvalDraftGrade{Task: task.Name, AsWritten: arm(2), Wordings: [][]ProgramEvalGrade{arm(2)}, Draft: arm(i + 2)})
		}
		if i == 1 {
			result.pull = &ProgramTemplatePullStatus{Pull: "12", Ci: "pending"}
		}
		input.drafts = append(input.drafts, result)
	}
	view, err := input.view(version)
	if err != nil || len(view.Drafts) != 2 {
		t.Fatal("missing draft", err)
	}
	first, second := view.Drafts[0], view.Drafts[1]
	if first.Pull != nil || first.Report.Verdict != "no detectable difference" || second.Report.Verdict != "helps" ||
		second.Pull.Pull != "12" || second.Change.Before != "written" || second.Change.After != drafts[1].Text() ||
		len(second.Report.Preview.DraftedFrom) != 9 || len(second.Report.Preview.MeasuredOn) != 27 ||
		second.Before.PassAll != 0 || second.After.PassAll != 1 || second.Before.NanoUsdPerPass != 6 || second.After.NanoUsdPerPass != 4 {
		t.Fatalf("incorrect held-out figures %+v %+v", first, second)
	}
	input.drafts[0].pull = input.drafts[1].pull
	if _, err := input.view(version); err == nil {
		t.Fatal("attached a proposal to a neutral draft")
	}
	input.drafts[0].pull = nil
	plan.source[0].BaseCommit = "other"
	if _, err := input.view(version); err == nil {
		t.Fatal("accepted a different base")
	}
}
