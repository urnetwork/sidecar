// Deadlines are fixed before the runner submits any estimates.
package harnessbench

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// A countdown shortcut loses the same independent key used with no clock.
// The worker's optimistic estimate appears only in the diagnostic columns.
func TestDeadlineTrialsUseIndependentWindows(t *testing.T) {
	source := testCalibrationSource(t)
	model, err := CalibrateModel(t.Context(), testProvenance(MilestoneM11, BillingMetered), StrengthStrong, []string{"medium"}, source)
	if err != nil {
		t.Fatal(err)
	}
	report, err := model.MeasureDeadlines(t.Context(), func(ctx context.Context, trial DeadlineTrial) (DeadlineOutcome, error) {
		obs, err := source(ctx, trial.Trial)
		first := 30 * time.Second
		done := DeadlineOutcome{Observation: obs, FirstPass: &first, Estimated: 15 * time.Second, Calls: 4,
			Later: map[string]time.Duration{"docs": time.Minute}, HostBusyPercent: 75}
		if trial.Frame == DeadlineCountdown {
			done.FirstPass = nil
			done.Later = nil
			done.Observation.Run.Checker = CheckerFail
			done.Observation.UsefulTime, done.Observation.UsefulNanoUsd = 0, 0
			done.DriftTurns = 1
		}
		return done, err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, skeleton := range []bool{false, true} {
		countdown := report.Arms[DeadlineCountdown][skeleton]
		phase := report.Arms[DeadlinePhase][skeleton]
		if countdown.Runs == 0 || countdown.Runs != phase.Runs || countdown.Solved != 0 || countdown.CallsPerSolved != nil ||
			phase.FirstPassOnTime != phase.Runs || phase.Solved != phase.Runs || phase.ValueAtDeadline != phase.Runs ||
			phase.CallsPerSolved == nil || *phase.CallsPerSolved != 4 || phase.Elapsed <= 0 || phase.SpentNanoUsd == 0 {
			t.Fatalf("arms %+v %+v", countdown, phase)
		}
	}
	// a first pass that takes twice its estimate proposes that correction, and tries a closer watch on drift
	if want := (DeadlineProposal{DriftTurns: 2, EstimatePercent: 200, WrapPercent: 15}); report.Proposal != want {
		t.Fatalf("the report proposes %+v", report.Proposal)
	}
	trial := report.Tasks[0].Trial
	obs, err := source(t.Context(), trial.Trial)
	if err != nil {
		t.Fatal(err)
	}
	first := 30 * time.Second
	outcome := DeadlineOutcome{Observation: obs, FirstPass: &first, Estimated: first / 2}
	before, err := deadlineTaskOf(trial, outcome)
	if err != nil {
		t.Fatal(err)
	}
	outcome.Estimated = first
	after, err := deadlineTaskOf(trial, outcome)
	if err != nil || before.Bias != first/2 || before.AbsoluteError != first/2 {
		t.Fatalf("bias %+v %v", before, err)
	}
	before.Bias, before.AbsoluteError = 0, 0
	if !reflect.DeepEqual(before, after) {
		t.Fatal("the worker estimate affected the score")
	}
}
