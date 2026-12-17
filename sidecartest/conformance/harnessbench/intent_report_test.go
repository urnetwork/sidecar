package harnessbench

import (
	"context"
	"testing"
)

// Question positions, needless questions and implied work are independent of the final verdict.
func TestTeacherIntentHeldOutReport(t *testing.T) {
	source := testCalibrationSource(t)
	model, err := CalibrateModel(t.Context(), testProvenance(MilestoneM13b, BillingMetered), StrengthWeak, []string{"medium", "high", "low"}, source)
	if err != nil {
		t.Fatal(err)
	}
	run := func(ctx context.Context, request SettingRequest, task IntentHoldout) (CalibrationObservation, IntentObservation, error) {
		result, err := source(ctx, request.Trial)
		observed := IntentObservation{Passed: true}
		if !request.Enabled || task.PersonAnswer != "" {
			observed.QuestionTurns = []int{1}
			if task.PersonAnswer == "" {
				observed.Needless = 1
			}
		}
		if task.Implied != "" {
			observed.Done = []string{task.Implied}
		}
		if request.Enabled {
			result.SpentNanoUsd /= 2
			result.Run.ChargeNanoUsd = &result.SpentNanoUsd
		}
		return result, observed, err
	}
	report, err := model.MeasureIntentSetting(t.Context(), "require_intent", false, run)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Setting.Measured || !report.Setting.Enabled || report.On.Runs != 12 || report.On.Done != 6 || report.On.Questions != 3 ||
		report.Off.Needless != 9 || report.On.Needless != 0 {
		t.Fatalf("invalid intent report %+v", report)
	}
	if err := report.On.Observe(IntentObservation{QuestionTurns: []int{2, 1}}, 2); err == nil {
		t.Fatal("accepted reordered turns")
	}
	if err := report.On.Observe(IntentObservation{QuestionTurns: []int{3}}, 2); err == nil {
		t.Fatal("accepted a future question")
	}
}
