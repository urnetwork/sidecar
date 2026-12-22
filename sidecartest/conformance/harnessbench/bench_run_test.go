package harnessbench

import (
	"context"
	"slices"
	"testing"
)

// The host's run stops at a task whose controls are not valid, before a model runs, and otherwise asks its runner for the
// first three rounds and then one at a time.
func TestRunPairsChecksTheTasksFirst(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	valid := []TaskControl{}
	for _, control := range testFixtureControls(expected) {
		valid = append(valid, TaskControl{TaskId: control.slot.taskId, Oracle: control.slot.kind == fixtureOracle,
			FixtureVersion: control.fixtureVersion, Verdict: control.verdict})
	}
	asked := []PairRequest{}
	run := func(_ context.Context, request PairRequest) ([]Round, error) {
		asked = append(asked, request)
		return testFixtureBatch(testFixtureRounds(expected, 6, 0), fixtureBatchRequest{provenance: request.Provenance, firstRound: request.FirstRound, roundCount: request.RoundCount})
	}
	for _, oracle := range []bool{false, true} {
		controls := slices.Clone(valid)
		index := slices.IndexFunc(controls, func(control TaskControl) bool { return control.Oracle == oracle })
		controls[index].Verdict = map[bool]CheckerVerdict{false: CheckerPass, true: CheckerFail}[oracle]
		if _, err := RunPairs(t.Context(), expected, controls, run); err == nil || len(asked) != 0 {
			t.Fatalf("an invalid task (oracle %t) ran %d batches: %v", oracle, len(asked), err)
		}
	}
	if _, err := RunPairs(t.Context(), expected, valid, nil); err == nil {
		t.Fatal("a run with no runner was measured")
	}
	comparison, err := RunPairs(t.Context(), expected, valid, run)
	if err != nil || len(asked) != 1 || asked[0].FirstRound != 1 || asked[0].RoundCount != 3 || comparison.NextRound() != 0 {
		t.Fatalf("a settled comparison: %+v after %v, %v", comparison, asked, err)
	}
}
