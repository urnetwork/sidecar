package harnessbench

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// Each size's budget is in the report with what set it, and the tag cells take the same ones. Large tasks that pass at
// over the tier raise theirs alone, a capped run counts for nothing, and a local model's runs stay bounded by time.
func TestCalibrationReportsHowEachBudgetWasSet(t *testing.T) {
	const dollar = uint64(1_000_000_000)
	source := testCalibrationSource(t)
	measure := func(billing Billing) *ModelCalibration {
		sizes, passed := map[string]taskSize{}, 0
		for _, task := range taskDefinitions(MilestoneM11) {
			sizes[task.id] = task.size
		}
		report, err := CalibrateModel(t.Context(), testProvenance(MilestoneM11, billing), StrengthStrong, []string{"off"}, func(ctx context.Context, request CalibrationRequest) (CalibrationObservation, error) {
			observation, err := source(ctx, request)
			spent := 9 * dollar / 10
			switch sizes[request.TaskId] {
			case taskSizeMedium:
				// what a run spends up to its cap says nothing of what a pass costs
				spent, observation.Run.Checker, observation.Capped, observation.UsefulNanoUsd, observation.UsefulTime = 15*dollar, CheckerFail, true, 0, 0
			case taskSizeLarge:
				spent = 9*dollar + uint64(passed%6)*dollar - 1
				passed++
			}
			observation.Run.ChargeNanoUsd, observation.SpentNanoUsd = &spent, spent
			return observation, err
		})
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	metered := measure(BillingMetered)
	want := []SizeBudget{
		{Size: "S", SetBy: BudgetSourceTier, BudgetNanoUsd: dollar, TierNanoUsd: dollar, PassingRuns: metered.Sizes[0].PassingRuns, PassingSpendNanoUsd: 9 * dollar / 10, PassingSpendPercent: 99},
		{Size: "M", SetBy: BudgetSourceTier, BudgetNanoUsd: 3 * dollar, TierNanoUsd: 3 * dollar},
		{Size: "L", SetBy: BudgetSourceCalibrated, BudgetNanoUsd: 14 * dollar, TierNanoUsd: 6 * dollar, PassingRuns: 11, PassingSpendNanoUsd: 14*dollar - 1, PassingSpendPercent: 99},
	}
	if !reflect.DeepEqual(metered.Sizes, want) || metered.Sizes[0].PassingRuns == 0 {
		t.Fatalf("the metered model's budgets: %+v, want %+v", metered.Sizes, want)
	}
	if budgets := metered.TagBudgets(); !reflect.DeepEqual(budgets, map[string]int64{"S": int64(dollar), "M": int64(3 * dollar), "L": int64(14 * dollar)}) {
		t.Fatalf("the tag cells take %v", budgets)
	}
	local := measure(BillingLocal)
	for index, duration := range []time.Duration{10 * time.Minute, 30 * time.Minute, time.Hour} {
		if size := local.Sizes[index]; size.SetBy != BudgetSourceTime || size.Duration != duration || size.BudgetNanoUsd != 0 || size.TierNanoUsd != 0 {
			t.Fatalf("the local model's limit: %+v", size)
		}
	}
	if budgets := local.TagBudgets(); len(budgets) != 0 {
		t.Fatalf("a local model's tag cells take the budgets %v", budgets)
	}
}
