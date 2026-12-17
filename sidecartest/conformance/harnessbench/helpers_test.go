package harnessbench

import (
	"context"
	"testing"
)

// HSTR-8. A calibrated run can choose to delegate only part of the work. Both arms keep the same
// limits and the original benchmark still requires its helpers. A leaked launch fails the comparison.
func TestCompareHelpersReportsDelegationAndWorkingAlone(t *testing.T) {
	source := testCalibrationSource(t)
	pins := testProvenance(MilestoneM13b, BillingMetered)
	model, err := CalibrateModel(t.Context(), pins, StrengthWeak, []string{"medium"}, source)
	if err != nil {
		t.Fatal(err)
	}
	compare := func(ctx context.Context, request HelperRequest) (HelperObservation, error) {
		observation, err := source(ctx, request.Trial)
		result := HelperObservation{Measurement: observation, AllowLaunch: request.AllowLaunch}
		if request.AllowLaunch && request.Trial.TaskId == "HB-41" {
			result.Children = 1
			result.Measurement.SpentNanoUsd += 100
			*result.Measurement.Run.ChargeNanoUsd += 100
		}
		return result, err
	}
	report, err := model.CompareHelpers(t.Context(), compare)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Pairs) != 6 || report.Optional.Runs != 6 || report.Alone.Runs != 6 || report.Optional.Goodput >= report.Alone.Goodput {
		t.Fatalf("helper report %+v", report)
	}
	for _, pair := range report.Pairs {
		if pair.Alone.Measurement.Request != pair.Optional.Measurement.Request || pair.Alone.Children != 0 ||
			(pair.Optional.Measurement.Request.TaskId == "HB-41") != (pair.Optional.Children == 1) {
			t.Fatalf("pair %+v", pair)
		}
	}
	if _, err := model.CompareHelpers(t.Context(), func(ctx context.Context, request HelperRequest) (HelperObservation, error) {
		result, err := compare(ctx, request)
		result.Children = 1
		return result, err
	}); err == nil {
		t.Fatal("counted a child in the one-agent arm")
	}
}
