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
	// Bias and error stay apart, by kind of task and whether a deadline showed.
	// The countdown arm delivered nothing, so it has no estimate to count.
	seen := map[DeadlineKind]int{}
	for _, task := range report.Tasks {
		if task.FirstPass != nil && task.Trial.Frame != DeadlineHidden {
			seen[deadlineKindOf(task.Trial.Trial.TaskId)]++
		}
	}
	if len(report.Estimates) != len(seen) || len(seen) < 4 {
		t.Fatalf("estimates by kind %+v, tasks %v", report.Estimates, seen)
	}
	for kind, rows := range report.Estimates {
		if kind == "" || rows[true].Runs != seen[kind] || rows[false].Runs*2 != rows[true].Runs ||
			rows[true].MeanBias != 15*time.Second || rows[false].MeanError != 15*time.Second {
			t.Fatalf("%q estimates %+v", kind, rows)
		}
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

// Two misses of one size in opposite directions have no bias and all their
// error. A model's clock changes only on an admitted measurement.
func TestDeadlineEstimatesAndClock(t *testing.T) {
	report := &DeadlineReport{Estimates: map[DeadlineKind]map[bool]DeadlineEstimate{}}
	first := time.Minute
	for _, bias := range []time.Duration{20 * time.Second, -20 * time.Second} {
		task := DeadlineTask{Trial: DeadlineTrial{Trial: CalibrationRequest{TaskId: "HB-14"}, Frame: DeadlineTiers}, FirstPass: &first, Bias: bias, AbsoluteError: 20 * time.Second}
		if err := report.addEstimate(task, first-bias); err != nil {
			t.Fatal(err)
		}
	}
	if row := report.Estimates[DeadlineKindEnclave][true]; row.Runs != 2 || row.MeanBias != 0 || row.MeanError != 20*time.Second {
		t.Fatalf("estimates %+v", row)
	}
	for _, test := range []struct {
		decision SettingDecision
		clock    string
	}{{SettingDecision{Enabled: true, Measured: true}, "phase"}, {SettingDecision{Enabled: true}, ""}, {SettingDecision{Measured: true}, ""}} {
		report.Decisions = map[string]SettingDecision{"phase_only": test.decision}
		if clock := report.DeadlineClock(); clock != test.clock {
			t.Fatalf("%+v set the clock %q", test.decision, clock)
		}
	}
	for _, task := range taskDefinitionRows() {
		if kind := deadlineKindOf(task.id); (kind == "") != task.intent || task.requiredProfile == ProfileEnclave && kind != DeadlineKindEnclave && task.id != "HB-41" {
			t.Fatalf("%s is %q", task.id, kind)
		}
	}
}
