//go:build !ios_extension && !sidecar_http

// T52 binds disclosure and actions to the independently checked health window.
package sidecar

import (
	"slices"
	"testing"
	"time"
)

// Missing reports, read-only viewers and stale entries must never gain actions.
func TestProgramTemplateChecksView(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	limit := run.settings.TemplateMaxByteCount
	version := &ProgramVersion{EntryId: NewId(), Program: &Program{Kind: ProgramKindTemplate, Id: NewId(), Template: run.template}}
	rule := &run.health.Rules[0]
	rule.Findings[3].Fixed = true
	rule.Findings[3].Closed = true
	rule.Findings[3].Merged = true
	marked, fixed := rule.Findings[0].Id, rule.Findings[3].Id
	detail := templateRunCheck{
		revision: rule.Revision,
		findings: []ProgramTemplateFinding{
			{Id: marked, Rule: "F01", Place: "main.go:1", Message: "unused", CanMark: true},
			{Id: fixed, Rule: "F02", Place: "main.go:2", Message: "unchecked", Fix: "check result", NotUseful: true},
			{Id: NewId(), Rule: "F03", Place: "main.go:3", Message: "older", CanMark: true},
		},
		fixed: map[Id]bool{fixed: true}, elapsed: 2 * time.Second, nanoUsd: 12,
	}
	snapshot := &templateCheckSnapshot{program: version.Program.Id, entry: version.EntryId, health: run.health,
		checks: map[string]templateRunCheck{rule.Rule: detail}, canEdit: true,
		open:    &ProgramTemplatePullStatus{Pull: "42", Ci: "pending"},
		changes: &ProgramTemplatePullStatus{Pull: "44", Ci: "passing"}}
	view, err := snapshot.view(version, limit)
	if err != nil || len(view.Rows) != 2 || view.Rows[1].State != "unavailable" || view.Open.Pull != "42" || view.Changes.Pull != "44" {
		t.Fatalf("missing verified report %+v %v", view, err)
	}
	row := view.Rows[0]
	if row.State != "paused" || !row.CanResume || !row.Health.Measured || row.Health.Reported != 20 || row.Health.ActedOn != 1 || row.Health.NotUseful != 3 ||
		row.Fixed != 1 || row.Left != 2 || row.NanoUsdPerFix != 12 || row.MillisPerFix != 2000 || len(row.Findings) != 3 ||
		!row.Findings[0].NotUseful || row.Findings[0].CanMark || row.Findings[1].NotUseful || !row.Findings[1].CanMark || row.Findings[2].CanMark {
		t.Fatalf("incorrect actions %+v", row)
	}
	snapshot.canEdit = false
	snapshot.open.Pull = "80"
	detail.findings[0].Message = "later"
	if view.Open.Pull != "42" || row.Findings[0].Message != "unused" {
		t.Fatal("mutable review")
	}
	other, err := snapshot.view(version, limit)
	if err != nil || other.Rows[0].CanResume || other.Rows[0].Findings[1].CanMark {
		t.Fatal("read-only viewer offered edits", err)
	}
	version.EntryId = NewId()
	if _, err := snapshot.view(version, limit); err == nil {
		t.Fatal("showed older installation")
	}
	version.EntryId = snapshot.entry
	detail.revision = "changed"
	snapshot.checks[rule.Rule] = detail
	if _, err := snapshot.view(version, limit); err == nil {
		t.Fatal("accepted stale evidence")
	}
}

// The loop's strict threshold uses the original samples and ignores rendering precision.
func TestProgramTemplateChecksFastLoop(t *testing.T) {
	original := []time.Duration{10, 8, 6, 4, 9, 2, 1, 7, 5, 3}
	for i := range original {
		original[i] *= time.Second
	}
	samples := slices.Clone(original)
	evidence := ProgramTemplateCiEvidence{FastLimit: 9 * time.Second, FastDurations: samples}
	tests := map[string]time.Duration{"second": 4 * time.Second, "third": 3 * time.Second, "first": 4 * time.Second}
	view, err := evidence.timings(tests)
	if err != nil || view.WithinBudget || view.P90Millis != 9000 || view.BudgetMillis != 9000 || len(view.Slowest) != 3 ||
		view.Slowest[0].Test != "first" || view.Slowest[2].Test != "third" || !slices.Equal(original, samples) {
		t.Fatalf("timings %+v %v", view, err)
	}
	evidence.FastLimit++
	view, err = evidence.timings(tests)
	if err != nil || !view.WithinBudget {
		t.Fatal("rounded before comparing")
	}
	delete(tests, "third")
	samples[4] = 0
	if _, err := evidence.timings(tests); err == nil {
		t.Fatal("accepted empty timing")
	}
}
