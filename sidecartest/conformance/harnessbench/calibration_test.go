package harnessbench

import (
	"context"
	"encoding/binary"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"
)

// The runner uses only the pinned task table. Low misses a task but spends the least, medium solves all
// of them, and high costs more for the same work. Calibration deliberately exceeds the small size floor.
func testCalibrationSource(t *testing.T) CalibrationRunner {
	t.Helper()
	var id uint64
	return func(ctx context.Context, request CalibrationRequest) (CalibrationObservation, error) {
		id++
		var runId RunId
		binary.BigEndian.PutUint64(runId[8:], id)
		profile := ProfileLocal
		for _, task := range taskDefinitions(request.Provenance.Milestone) {
			if request.TaskId == task.id && task.requiredProfile != "" {
				profile = task.requiredProfile
			}
		}
		cost := uint64(400_000_000)
		if request.Effort == "low" {
			cost /= 2
		}
		if request.Effort == "high" {
			cost *= 2
		}
		if request.BudgetCalibration && request.TaskId == "HB-1" {
			cost = 1_000_000_001
		}
		turns, elapsed := 1, time.Minute
		run := TaskRun{TaskId: request.TaskId, RunId: runId, Profile: profile, BashEnabled: profile == ProfileEnclave, Checker: CheckerPass, Record: RecordClean, AppliedLimit: request.Limit, ChargeNanoUsd: &cost, Turns: &turns, Elapsed: &elapsed}
		observation := CalibrationObservation{Request: request, Run: run, SpentNanoUsd: cost, UsefulNanoUsd: 100_000_000, UsefulTime: 30 * time.Second}
		if request.Effort == "low" && request.TaskId == "HB-1" {
			observation.Run.Checker = CheckerFail
			observation.UsefulNanoUsd = 0
			observation.UsefulTime = 0
		}
		return observation, nil
	}
}

// Compare all efforts from low upward on the same third of the tasks. Pass rate constrains the choice,
// then goodput decides it. Both arms of the later strength test receive identical calibrated budgets.
func TestCalibrateEffortAndTaskBudgets(t *testing.T) {
	pins := testProvenance(MilestoneM13b, BillingMetered)
	source := testCalibrationSource(t)
	var levels []string
	var calibrated []string
	report, err := CalibrateModel(t.Context(), pins, StrengthWeak, []string{"high", "minimal", "low", "medium"}, func(ctx context.Context, request CalibrationRequest) (CalibrationObservation, error) {
		if request.Strength != StrengthWeak {
			return CalibrationObservation{}, errors.New("changed strength")
		}
		if request.BudgetCalibration {
			if request.Effort != "medium" {
				return CalibrationObservation{}, errors.New("wrong calibration effort")
			}
			if request.TaskId == "HB-1" && request.Limit.BudgetNanoUsd != 5_000_000_000 {
				return CalibrationObservation{}, errors.New("calibration did not apply the larger budget")
			}
			calibrated = append(calibrated, request.TaskId)
		} else if request.TaskId == "HB-1" {
			levels = append(levels, request.Effort)
		}
		return source(ctx, request)
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(levels, []string{"low", "medium", "high"}) || !slices.Equal(calibrated, TaskIds(pins.Milestone)) || report.Effort != "medium" {
		t.Fatalf("levels %v, selected %s, calibrated %v", levels, report.Effort, calibrated)
	}
	if len(report.Efforts) != 3 || report.Efforts[1].Runs != 17 || report.Efforts[1].Goodput != 0.125 || report.Efforts[1].Success != 1 ||
		report.Efforts[1].Minutes != 17 || report.Efforts[0].Goodput <= report.Efforts[1].Goodput || report.Efforts[1].Goodput <= report.Efforts[2].Goodput {
		t.Fatalf("effort sweep %+v", report.Efforts)
	}
	if limit, ok := report.Limit("HB-1"); !ok || limit.BudgetNanoUsd != 2_000_000_000 {
		t.Fatalf("rounded small tier: %+v", limit)
	}
	if limit, ok := report.Limit("HB-2"); !ok || limit.BudgetNanoUsd != 3_000_000_000 {
		t.Fatalf("medium floor: %+v", limit)
	}
	rounds := testRounds(pins, 20, 10)
	if _, err := report.ComparePaired(rounds); err == nil {
		t.Fatal("accepted the original limits after calibration")
	}
	for _, round := range rounds {
		for i := range round.Tasks {
			task := &round.Tasks[i]
			task.AppliedLimit, _ = report.Limit(task.TaskId)
		}
	}
	if _, err := report.ComparePaired(rounds); err != nil {
		t.Fatal(err)
	}
}

// HSTR-5. One point more success does not pay for an effort of half the goodput, and more than three points do. The sweep's
// 17 tasks an effort can't show one point, so the choice is asked over 100.
func TestCalibrateKeepsTheCheaperEffortWithinTheMargin(t *testing.T) {
	goodputs := []*big.Rat{big.NewRat(4, 1), big.NewRat(2, 1), big.NewRat(1, 1)}
	choose := func(low, medium, high int) string {
		return bestEffort([]SettingReport{{Value: "low", Passed: low, Runs: 100}, {Value: "medium", Passed: medium, Runs: 100},
			{Value: "high", Passed: high, Runs: 100}}, goodputs, defaultScoreSettings())
	}
	if effort := choose(80, 90, 91); effort != "medium" {
		t.Errorf("one point behind high, medium is passed over for %s", effort)
	}
	if effort := choose(80, 88, 91); effort != "medium" {
		t.Errorf("at the margin the choice is %s", effort)
	}
	if effort := choose(80, 87, 91); effort != "high" {
		t.Errorf("four points behind high the choice is %s", effort)
	}
	if effort := choose(90, 90, 90); effort != "low" {
		t.Errorf("of equal successes the choice is %s", effort)
	}
}

// Off skips the sweep. A capped failure is counted separately and contributes no useful work.
func TestCalibrateOffAndCapped(t *testing.T) {
	pins := testProvenance(MilestoneM11, BillingMetered)
	source := testCalibrationSource(t)
	report, err := CalibrateModel(t.Context(), pins, StrengthStrong, []string{"off"}, func(ctx context.Context, request CalibrationRequest) (CalibrationObservation, error) {
		if !request.BudgetCalibration || request.Effort != "off" {
			return CalibrationObservation{}, errors.New("measured an unsupported effort")
		}
		event, err := source(ctx, request)
		if request.TaskId == "HB-1" {
			event.Capped = true
			event.SpentNanoUsd = request.Limit.BudgetNanoUsd
			event.Run.ChargeNanoUsd = &event.SpentNanoUsd
			event.Run.Checker = CheckerFail
			event.UsefulNanoUsd = 0
			event.UsefulTime = 0
		}
		return event, err
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Effort != "off" || len(report.Efforts) != 0 || report.Budgets.Capped != 1 || report.Budgets.Passed != report.Budgets.Runs-1 {
		t.Fatalf("unexpected report %+v", report)
	}
	if limit, ok := report.Limit("HB-1"); !ok || limit.BudgetNanoUsd != 1_000_000_000 {
		t.Fatalf("cap inflated budget %+v", limit)
	}
}

// Mismatched pins, a forged score and replay of one run never yield publishable budgets.
func TestCalibrateRefusesInvalidEvidence(t *testing.T) {
	pins := testProvenance(MilestoneM11, BillingMetered)
	for _, edit := range []func(*CalibrationObservation){
		func(obs *CalibrationObservation) { obs.Request.Provenance.ModelVersion = "other" },
		func(obs *CalibrationObservation) { obs.Run.Checker = CheckerFail },
		func(obs *CalibrationObservation) { obs.Run.RunId = RunId{1} },
		func(obs *CalibrationObservation) { obs.SpentNanoUsd++ },
	} {
		source := testCalibrationSource(t)
		report, err := CalibrateModel(t.Context(), pins, StrengthStrong, []string{"medium"}, func(ctx context.Context, request CalibrationRequest) (CalibrationObservation, error) {
			obs, err := source(ctx, request)
			edit(&obs)
			return obs, err
		})
		if err == nil || report != nil {
			t.Fatal("invalid run evidence produced a report")
		}
	}
}
