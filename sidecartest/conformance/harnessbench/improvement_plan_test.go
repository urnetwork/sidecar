package harnessbench

import (
	"math"
	"slices"
	"testing"
)

// HIMP-6. The 14 failed or split tasks fit first. At a further $38 per task, only two more tasks
// can fit after reserving $60 for admission. A second round is never planned.
func TestImprovementPlanReservesAdmissionAndPaysProtocolSpend(t *testing.T) {
	const dollar = 1_000_000_000
	prices := ImprovementPrices{CapNanoUsd: 1000 * dollar, AlreadySpentNanoUsd: 300 * dollar, SessionNanoUsd: 12 * dollar, RunNanoUsd: dollar / 2}
	var tasks []ImprovementTask
	for index, name := range TaskIds(MilestoneM13b) {
		row := ImprovementTask{TaskId: name, Passed: 3, Rounds: 3}
		if index >= 36 {
			row.Passed = index % 2
		}
		tasks = append(tasks, row)
	}
	original := slices.Clone(tasks)
	plan, err := PlanImprovement(tasks, prices)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tasks, original) || len(plan.Tasks) != 16 || plan.Sessions != 48 || plan.Runs != 64 || plan.AdmissionRuns != 120 ||
		plan.ReservedNanoUsd != 60*dollar || plan.ProtocolNanoUsd != 576*dollar || plan.RunNanoUsd != 32*dollar || plan.AvailableNanoUsd != 32*dollar || plan.Stop != "family budget" {
		t.Fatalf("plan %+v", plan)
	}
	for i, row := range plan.Tasks {
		if i < 7 && row.Passed != 0 || i >= 7 && i < 14 && row.Passed != 1 || i >= 14 && row.Passed != 3 {
			t.Fatalf("rank %d: %+v", i, row)
		}
	}
	partial, err := PlanImprovement(tasks[36:], prices)
	if err != nil || partial.Runs != 56 || partial.Sessions != 42 || partial.ProtocolNanoUsd+partial.RunNanoUsd != 532*dollar {
		t.Fatalf("partial %+v %v", partial, err)
	}
	none, err := PlanImprovement(tasks[:36], prices)
	if err != nil || none.Stop != "all tasks passed" || none.AvailableNanoUsd != 700*dollar || none.AdmissionRuns != 0 {
		t.Fatalf("all tasks passed: %+v %v", none, err)
	}
}

// A wrapped amount cannot earn a proposal. No partial session starts and an unused admission
// reservation is released when no complete task fits.
func TestImprovementPlanHasNoPartialOrOverflowingReservations(t *testing.T) {
	tasks := []ImprovementTask{{TaskId: "HB-6", Rounds: 3}}
	for _, prices := range []ImprovementPrices{
		{CapNanoUsd: math.MaxUint64, RunNanoUsd: math.MaxUint64 / 2, SessionNanoUsd: 1},
		{CapNanoUsd: math.MaxUint64, RunNanoUsd: 1, SessionNanoUsd: math.MaxUint64 / 2},
		{CapNanoUsd: 126, RunNanoUsd: 1, SessionNanoUsd: 1},
	} {
		plan, err := PlanImprovement(tasks, prices)
		if err != nil || plan.Stop == "" || len(plan.Tasks) != 0 || plan.AvailableNanoUsd != prices.CapNanoUsd || plan.AdmissionRuns != 0 {
			t.Fatalf("partial proposal %+v %v", plan, err)
		}
	}
}
