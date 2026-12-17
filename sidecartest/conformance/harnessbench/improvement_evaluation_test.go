// The fixture spends only measured synthetic charges and has a deterministic task split.
package harnessbench

import (
	"context"
	"fmt"
	"testing"
)

// HIMP-1 and HIMP-2. Start with two independent probes on the same part, then take the adopted
// change through the full held-out runner. Its approval is bound to those task and serving pins.
func TestImprovementMeasuresOnlyTheSealedReserve(t *testing.T) {
	source := testCalibrationSource(t)
	pins := testProvenance(MilestoneM13b, BillingMetered)
	model, err := CalibrateModel(t.Context(), pins, StrengthStrong, []string{"medium"}, source)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	var tasks []ImprovementReserve
	for i := range 20 {
		name := fmt.Sprintf("held-%02d", i)
		names = append(names, name)
		tasks = append(tasks, ImprovementReserve{TaskId: name, Tier: string(taskSizeSmall), Profile: ProfileLocal})
	}
	wire, err := NewEvidenceTripwire([]EvidenceChecker{{HiddenPaths: []string{"test/key"}, VerdictLines: []string{"test answer"}}}, names)
	if err != nil {
		t.Fatal(err)
	}
	task := ImprovementTask{TaskId: "training", Rounds: 3}
	plan, err := PlanImprovement([]ImprovementTask{task}, ImprovementPrices{CapNanoUsd: 1_000_000_000_000, SessionNanoUsd: 1_000_000_000, RunNanoUsd: 5_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	edits := []ImprovementEdit{{File: "read.txt", Text: "Read one file."}}
	surface := testImprovementSurface()
	change, err := surface.Consolidate([]ImprovementProbe{
		{RunId: "first", Task: task, Changes: edits, Passed: true},
		{RunId: "second", Task: task, Changes: edits, Passed: true, Composed: true},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	query := &ImprovementComparison{Provenance: pins, Surface: surface, Tripwire: wire, Plan: plan, Change: change, Tasks: tasks,
		Run: func(ctx context.Context, trial ImprovementTrial) (CalibrationObservation, error) {
			calls++
			want := "Read a file."
			if trial.Candidate {
				want = "Read one file."
			}
			if trial.Manifest["read.txt"] != want || trial.Round != (calls-1)/40+1 || trial.LimitNanoUsd != 5_000_000_000 {
				t.Fatalf("trial %#v", trial)
			}
			trial.Manifest["read.txt"] = "discarded"
			observation, err := source(ctx, trial.Request)
			if !trial.Candidate && trial.Round == 1 && trial.Request.TaskId < "held-06" {
				observation.Run.Checker = CheckerFail
				observation.UsefulNanoUsd = 0
				observation.UsefulTime = 0
			}
			return observation, err
		}}
	name := tasks[0].TaskId
	tasks[0].TaskId = "not-held-out"
	if _, err := model.MeasureImprovement(t.Context(), query); err == nil || calls != 0 {
		t.Fatal("spent on an exposed task")
	}
	tasks[0].TaskId = name
	query.Provenance.ModelVersion = "different"
	if _, err := model.MeasureImprovement(t.Context(), query); err == nil || calls != 0 {
		t.Fatal("spent on another model")
	}
	query.Provenance = pins
	reserve := plan.ReservedNanoUsd
	plan.ReservedNanoUsd--
	if _, err := model.MeasureImprovement(t.Context(), query); err == nil || calls != 0 {
		t.Fatal("spent beyond the reserve")
	}
	plan.ReservedNanoUsd = reserve
	report, err := model.MeasureImprovement(t.Context(), query)
	if err != nil || calls != 120 || report.Admission == nil || !report.Admission.Decision.Enabled || len(report.Pairs) != 60 || report.SpentNanoUsd != 48_000_000_000 || surface.Base["read.txt"] != "Read a file." {
		t.Fatalf("held-out comparison with %d calls failed: %v", calls, err)
	}
}
