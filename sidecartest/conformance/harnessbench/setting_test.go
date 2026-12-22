package harnessbench

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// The candidate teacher pack fixes one failure at twice the cost. A parser saves work with no success
// loss. Only the latter qualifies, and the decision retains the effort and budget fixed by calibration.
func TestHeldOutSettingUsesGoodput(t *testing.T) {
	pins := testProvenance(MilestoneM13b, BillingMetered)
	source := testCalibrationSource(t)
	model, err := CalibrateModel(t.Context(), pins, StrengthWeak, []string{"high", "medium", "low"}, source)
	if err != nil {
		t.Fatal(err)
	}
	run := func(ctx context.Context, request SettingRequest) (CalibrationObservation, error) {
		if request.Trial.TaskId == "HB-1" || request.Trial.Effort != "medium" || request.Trial.Strength != StrengthWeak {
			return CalibrationObservation{}, errors.New("not held out or wrong effort")
		}
		obs, err := source(ctx, request.Trial)
		if err != nil {
			return obs, err
		}
		switch request.Setting {
		case "teacher_pack":
			if request.Enabled {
				obs.SpentNanoUsd *= 2
			} else if request.Trial.TaskId == "HB-2" && request.Round == 1 {
				obs.UsefulNanoUsd = 0
				obs.UsefulTime = 0
				obs.Run.Checker = CheckerFail
			}
		case "parse_gates", "parallel_attempts", "reviewer":
			if request.Enabled {
				obs.SpentNanoUsd /= 2
			}
		}
		obs.Run.ChargeNanoUsd = &obs.SpentNanoUsd
		return obs, nil
	}
	pack, err := model.MeasureSetting(t.Context(), "teacher_pack", true, run)
	if err != nil {
		t.Fatal(err)
	}
	if pack.Off.Success >= pack.On.Success || pack.Enabled || !pack.Retired || pack.Reason != "no goodput gain" || pack.Off.CostPerSolveNanoUsd == nil || pack.Off.Minutes <= 0 {
		t.Fatalf("costly pack %+v", pack)
	}
	parse, err := model.MeasureSetting(t.Context(), "parse_gates", false, run)
	if err != nil || !parse.Enabled || !parse.Measured || parse.GoodputLower <= 0 || parse.SuccessLower != 0 {
		t.Fatalf("beneficial parser %+v, %v", parse, err)
	}
	// The edit format is a model's setting like any other (§31.3), measured the same way.
	if format, err := model.MeasureSetting(t.Context(), "edit_format", false, run); err != nil || !format.Measured || format.Enabled {
		t.Fatalf("an edit format with no gain %+v, %v", format, err)
	}
	for _, name := range []string{"parallel_attempts", "reviewer"} {
		owner, err := model.MeasureSetting(t.Context(), name, false, run)
		if err != nil || owner.Measured || owner.Enabled || owner.On.Goodput <= owner.Off.Goodput {
			t.Fatalf("owner setting %+v, %v", owner, err)
		}
	}
}

// Nothing in the bench may turn off approvals or the final check. A removal proposal requires complete
// evidence for every model for both releases, and one new use takes the setting off the list.
func TestSettingRetirementProtectsBoundaries(t *testing.T) {
	previous := []map[string]bool{{"parse_gates": false, "approvals": false, "end_check": false, "fresh_sessions": false}}
	current := []map[string]bool{{"parse_gates": false, "approvals": false, "end_check": false, "fresh_sessions": false}, {"parse_gates": false}}
	if candidates := RemovalCandidates(previous, current); !slices.Equal(candidates, []string{"parse_gates"}) {
		t.Fatalf("candidates %v", candidates)
	}
	current[1]["parse_gates"] = true
	if candidates := RemovalCandidates(previous, current); len(candidates) != 0 {
		t.Fatalf("active setting proposed for removal: %v", candidates)
	}
	source := testCalibrationSource(t)
	model, err := CalibrateModel(t.Context(), testProvenance(MilestoneM11, BillingMetered), StrengthStrong, []string{"off"}, source)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"approvals", "redactor", "end_check", "taint", "budget", "record"} {
		_, err := model.MeasureSetting(t.Context(), name, true, func(ctx context.Context, r SettingRequest) (CalibrationObservation, error) {
			t.Fatal("a boundary reached the bench runner")
			return CalibrationObservation{}, nil
		})
		if err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
}
