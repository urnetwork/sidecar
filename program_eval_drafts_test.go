//go:build !ios_extension && !sidecar_http

// A synthetic repository for HIMP-7 and HIMP-8. No repository, server or checkout is accessed.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A task's base without a remote or later history. Each arm owns a fresh isolated guest.
func testEvalSnapshot(task ProgramEvalTask) ProgramEvalSnapshot {
	return ProgramEvalSnapshot{Guest: NewId(), BaseCommit: task.BaseCommit, DependenciesReady: true, RemoteRemoved: true, LaterHistoryRemoved: true, Egress: "none", Tainted: true}
}

// A rule file every run reads, with this text.
func testEvalRule(text string) ProgramEvalRule {
	return ProgramEvalRule{Path: "AGENTS.md", Text: text}
}

// Drafting gets no test and no task from the measurement population. Only a helping
// proposal reaches the report's suggested change, and the original rule is immutable.
func TestProgramEvalDraftsHeldOutAndApproval(t *testing.T) {
	var tasks []ProgramEvalTask
	byName := map[string]ProgramEvalTask{}
	for i := range 36 {
		name := fmt.Sprintf("task-%02d", i)
		task := ProgramEvalTask{Name: name, Module: fmt.Sprintf("module-%d", i%4), BaseCommit: "base-" + name}
		tasks = append(tasks, task)
		byName[name] = task
	}
	const rule = "Run the checks before finishing."
	off, err := NewProgramEvalDraftPlan(tasks, testEvalRule(rule), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if drafts, err := off.Drafts(t.Context(), nil); err != nil || len(drafts) != 0 || off.Preview().AdditionalRuns != 0 || len(off.Preview().MeasuredOn) != 36 {
		t.Fatal("disabled drafts changed the existing arms")
	}
	cell := templateEvalCell{Family: "draft", Model: "worker", CliVersion: "1", Settings: ProgramSha256{1}, Runs: 3}
	pilot := &templateEvalPilot{cell: cell, verified: true, taskDeviation: .19}
	plan, err := newProgramEvalDraftPlan(tasks, testEvalRule(rule), "scripted", nil, cell, pilot)
	if err != nil {
		t.Fatal(err)
	}
	preview := plan.Preview()
	if preview.Conservative || preview.PlannedDeviation != .19 || preview.Minimum != templateMinimumEffect(cell, plan.held, pilot).minimum {
		t.Fatalf("pilot or held-out population lost %+v", preview)
	}
	if len(preview.DraftedFrom) != 9 || len(preview.MeasuredOn) != 27 || preview.AdditionalRuns != 162 || preview.DraftSessions != 2 {
		t.Fatalf("preview: %+v", preview)
	}
	for _, name := range preview.DraftedFrom {
		if slices.Contains(preview.MeasuredOn, name) {
			t.Fatal("source and measurement overlap")
		}
	}
	draftsMade, crossings, reads := 0, 0, 0
	budgetChecks := 0
	source := &ProgramEvalDraftSources{
		AdmitSpend: func(ctx context.Context, estimate ProgramEvalDraftPreview) error {
			budgetChecks++
			if estimate.AdditionalRuns != 162 || estimate.DraftSessions != 2 {
				t.Fatal("wrong cost projection")
			}
			return nil
		},
		AsWritten: func(ctx context.Context, task ProgramEvalTask, index int) (*ProgramEvalTrajectory, error) {
			if !slices.Contains(preview.DraftedFrom, task.Name) || index >= 3 {
				t.Fatal("read beyond the source arm")
			}
			return &ProgramEvalTrajectory{Run: NewId(), Snapshot: testEvalSnapshot(task), Private: true,
				Read: func(context.Context) (string, string, error) {
					reads++
					if budgetChecks != 1 || crossings != reads {
						t.Fatal("trajectory read before admission")
					}
					return "read " + task.Name, "candidate patch", nil
				}}, nil
		},
		Cross: func(ctx context.Context, run Id, model string) error { crossings++; return nil },
		Draft: func(ctx context.Context, ask *ProgramEvalDraftAsk) (*ProgramEvalDraftAnswer, error) {
			draftsMade++
			if ask.Rule != rule || ask.Model != "scripted" || crossings != 27 {
				t.Fatal("incorrect rule or model crossing")
			}
			for _, name := range preview.MeasuredOn {
				if strings.Contains(ask.Evidence+ask.Instructions, name) {
					t.Fatal("measurement task leaked")
				}
			}
			for _, name := range preview.DraftedFrom {
				if strings.Count(ask.Evidence, name) != 3 {
					t.Fatalf("unexpected source evidence for %s", name)
				}
			}
			return &ProgramEvalDraftAnswer{Text: ask.Scope + " with fixtures under samples."}, nil
		},
	}
	drafts, err := plan.Drafts(t.Context(), source)
	if err != nil || len(drafts) != 2 || draftsMade != 2 || reads != 27 {
		t.Fatalf("drafts: %v, %d reads, %d sessions", err, reads, draftsMade)
	}
	var rows []ProgramEvalDraftGrade
	for _, name := range preview.MeasuredOn {
		arm := func(passes int, price uint64) []ProgramEvalGrade {
			var grades []ProgramEvalGrade
			for index := range 3 {
				grades = append(grades, ProgramEvalGrade{Snapshot: testEvalSnapshot(byName[name]), Passed: index < passes, NanoUsd: price})
			}
			return grades
		}
		rows = append(rows, ProgramEvalDraftGrade{Task: name, AsWritten: arm(2, 4), Wordings: [][]ProgramEvalGrade{arm(2, 4)}, Draft: arm(2, 6)})
	}
	neutral, err := drafts[0].Compare(rows)
	if err != nil || neutral.Verdict != "costs more for nothing" || neutral.ProposedRule != "" {
		t.Fatalf("neutral: %+v, %v", neutral, err)
	}
	for _, row := range rows {
		row.Draft[2].Passed = true
	}
	report, err := drafts[1].Compare(rows)
	if err != nil || report.Verdict != "helps" || report.ProposedRule != drafts[1].Text() || report.Summary != "Drafted from 9 tasks, measured on 27" || plan.rule != testEvalRule(rule) {
		t.Fatalf("proposal: %+v, %v", report, err)
	}
	// what a draft costs more is not for nothing where it surely gains, though another wording gained as much
	for _, row := range rows {
		row.Wordings[0][2].Passed = true
		for i := range row.Draft {
			row.Draft[i].NanoUsd = 8
		}
	}
	paid, err := drafts[1].Compare(rows)
	if err != nil || paid.Low <= 0 || paid.Verdict != "no detectable difference" || paid.ProposedRule != "" {
		t.Fatalf("a gain that costs more: %+v, %v", paid, err)
	}
	rows[0].Draft[0].Snapshot.Egress = "internet"
	if _, err := drafts[1].Compare(rows); !errors.Is(err, ErrProgramEvalEvidence) {
		t.Fatalf("open egress: %v", err)
	}
	rows[0].Draft[0].Snapshot.Egress = "none"
	rows[0].Task = preview.DraftedFrom[0]
	if _, err := drafts[1].Compare(rows); !errors.Is(err, ErrProgramEvalEvidence) {
		t.Fatalf("source grade: %v", err)
	}
	if _, err := plan.Drafts(t.Context(), source); !errors.Is(err, ErrProgramEvalEvidence) || budgetChecks != 1 || draftsMade != 2 {
		t.Fatal("a replay spent twice")
	}
	source.Cross = nil
	plan, err = NewProgramEvalDraftPlan(tasks, testEvalRule(rule), "scripted", nil)
	if err != nil {
		t.Fatal(err)
	}
	preview = plan.Preview()
	if _, err := plan.Drafts(t.Context(), source); !errors.Is(err, ErrHarnessApprovalRefused) || draftsMade != 2 {
		t.Fatal("a private trajectory crossed without approval")
	}
}

// Even a draft-free run may never reach the hidden checker via repository history.
func TestProgramEvalSnapshotAndNoDraft(t *testing.T) {
	tasks := []ProgramEvalTask{}
	for _, name := range []string{"a", "b", "c", "d"} {
		tasks = append(tasks, ProgramEvalTask{Name: name, BaseCommit: "checkout-" + name, Module: name})
	}
	for _, breakSnapshot := range []func(*ProgramEvalSnapshot){
		func(s *ProgramEvalSnapshot) { s.DependenciesReady = false }, func(s *ProgramEvalSnapshot) { s.RemoteRemoved = false },
		func(s *ProgramEvalSnapshot) { s.LaterHistoryRemoved = false }, func(s *ProgramEvalSnapshot) { s.Tainted = false },
		func(s *ProgramEvalSnapshot) { s.BaseCommit = "after-merge" }, func(s *ProgramEvalSnapshot) { s.Egress = "all" },
	} {
		snapshot := testEvalSnapshot(tasks[0])
		breakSnapshot(&snapshot)
		if err := snapshot.Admit(tasks[0]); !errors.Is(err, ErrProgramEvalEvidence) {
			t.Fatal("invalid snapshot admitted")
		}
	}
	plan, err := NewProgramEvalDraftPlan(tasks, testEvalRule("Run the tests."), "synthetic", nil)
	if err != nil {
		t.Fatal(err)
	}
	drafts, err := plan.Drafts(t.Context(), &ProgramEvalDraftSources{
		AdmitSpend: func(context.Context, ProgramEvalDraftPreview) error { return nil },
		AsWritten: func(ctx context.Context, task ProgramEvalTask, i int) (*ProgramEvalTrajectory, error) {
			return &ProgramEvalTrajectory{Snapshot: testEvalSnapshot(task), Run: NewId(), Read: func(context.Context) (string, string, error) { return "read", "output", nil }}, nil
		},
		Draft: func(context.Context, *ProgramEvalDraftAsk) (*ProgramEvalDraftAnswer, error) {
			return &ProgramEvalDraftAnswer{Text: "Keep the rule as it is."}, nil
		},
	})
	if err != nil || len(drafts) != 0 {
		t.Fatalf("unwanted additional arms: %+v, %v", drafts, err)
	}
}

// Refusing a draft's extra spend must not read its sources. Refusing the private crossing
// may identify the run, but even its text must remain unopened.
func TestProgramEvalDraftRefusalPrecedesRead(t *testing.T) {
	var tasks []ProgramEvalTask
	for _, name := range []string{"a", "b", "c", "d"} {
		tasks = append(tasks, ProgramEvalTask{Name: name, Module: name, BaseCommit: "base-" + name})
	}
	for _, where := range []string{"spend", "no crossing", "declined crossing", "canceled"} {
		testProgramEvalDraftRefusalPrecedesRead(t, tasks, where)
	}
}

// Cancel the draft context before trying the next refusal.
func testProgramEvalDraftRefusalPrecedesRead(t *testing.T, tasks []ProgramEvalTask, where string) {
	t.Helper()
	plan, err := NewProgramEvalDraftPlan(tasks, testEvalRule("Run the checks."), "synthetic", nil)
	if err != nil {
		t.Fatal(where, err)
	}
	source := &ProgramEvalDraftSources{
		AdmitSpend: func(context.Context, ProgramEvalDraftPreview) error {
			if where == "canceled" {
				t.Fatal(where, "admitted a canceled plan")
			}
			if where == "spend" {
				return ErrHarnessApprovalRefused
			}
			return nil
		},
		AsWritten: func(ctx context.Context, task ProgramEvalTask, index int) (*ProgramEvalTrajectory, error) {
			if where == "spend" {
				t.Fatal(where, "read metadata despite denied spend")
			}
			return &ProgramEvalTrajectory{Run: NewId(), Snapshot: testEvalSnapshot(task), Private: true, Read: func(context.Context) (string, string, error) {
				t.Fatal(where, "opened a private trajectory after refusal")
				return "", "", ErrProgramEvalEvidence
			}}, nil
		},
		Draft: func(context.Context, *ProgramEvalDraftAsk) (*ProgramEvalDraftAnswer, error) {
			t.Fatal(where, "started a drafting session after refusal")
			return nil, ErrProgramEvalEvidence
		},
	}
	if where == "declined crossing" {
		source.Cross = func(context.Context, Id, string) error { return ErrHarnessApprovalRefused }
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	want := ErrHarnessApprovalRefused
	if where == "canceled" {
		cancel()
		want = context.Canceled
	}
	if drafts, err := plan.Drafts(ctx, source); !errors.Is(err, want) || len(drafts) != 0 {
		t.Fatalf("%s: drafts=%+v err=%v", where, drafts, err)
	}
}

// An observed perfect draft cannot override its independent planning bound.
func TestProgramEvalDraftsLowPower(t *testing.T) {
	for _, tc := range []struct {
		tasks   int
		modules int
	}{
		{tasks: 10, modules: 10}, // Eight held-out tasks.
		{tasks: 36, modules: 4},  // The conservative detectable gain exceeds 100%.
		{tasks: 36, modules: 1},  // No independent cluster.
	} {
		var tasks []ProgramEvalTask
		for i := range tc.tasks {
			name := fmt.Sprintf("task-%d", i)
			tasks = append(tasks, ProgramEvalTask{Name: name, Module: fmt.Sprintf("module-%d", i%tc.modules), BaseCommit: "base-" + name})
		}
		plan, err := NewProgramEvalDraftPlan(tasks, testEvalRule("reviewed"), "scripted", nil)
		if err != nil {
			t.Fatal(err)
		}
		preview := plan.Preview()
		if !preview.Conservative || preview.PlannedDeviation != 1 || preview.Minimum != templateMinimumEffect(templateEvalCell{}, plan.held, nil).minimum {
			t.Fatalf("missing bound %+v", preview)
		}
		var rows []ProgramEvalDraftGrade
		for _, task := range plan.held {
			arm := func(passes bool) []ProgramEvalGrade {
				var grades []ProgramEvalGrade
				for range plan.settings.EvalRunCount {
					grades = append(grades, ProgramEvalGrade{Snapshot: testEvalSnapshot(task), Passed: passes, NanoUsd: 1})
				}
				return grades
			}
			rows = append(rows, ProgramEvalDraftGrade{Task: task.Name, AsWritten: arm(false), Wordings: [][]ProgramEvalGrade{arm(false)}, Draft: arm(true)})
		}
		draft := &ProgramEvalDraft{plan: plan, scope: "samples", text: "proposal"}
		report, err := draft.Compare(rows)
		if err != nil || report.Verdict != "no detectable difference" || report.ProposedRule != "" || report.Preview.Minimum != preview.Minimum {
			t.Fatalf("low-powered draft promoted %+v, %v", report, err)
		}
	}
}
