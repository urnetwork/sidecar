// The bench's paired run as its host drives it: every task's two validity runs first, then only the pairs the
// comparison still asks for.

package harnessbench

import "context"

// One completed validity run of a task: with no agent, which must fail, or with its oracle solution, which must pass.
type TaskControl struct {
	TaskId         string
	Oracle         bool
	FixtureVersion string
	Verdict        CheckerVerdict
}

// The pairs a comparison asks its runner for, under the pins every one of them must carry.
type PairRequest struct {
	Provenance Provenance
	FirstRound int
	RoundCount int
}

// Runs the requested pairs, each round at both strengths, and answers what the bench's record and checkers say.
type PairRunner func(ctx context.Context, request PairRequest) ([]Round, error)

// Measures a model at both strengths. A task whose validity run is missing or has the wrong verdict stops the bench
// before the first pair, and rounds past the third run only while the interval spans the margin.
func RunPairs(ctx context.Context, expected Provenance, controls []TaskControl, run PairRunner) (PairedComparison, error) {
	results := make([]fixtureControlResult, 0, len(controls))
	for _, control := range controls {
		kind := fixtureDoNothing
		if control.Oracle {
			kind = fixtureOracle
		}
		results = append(results, fixtureControlResult{
			slot: fixtureControlSlot{taskId: control.TaskId, kind: kind}, fixtureVersion: control.FixtureVersion, verdict: control.Verdict,
		})
	}
	var source fixtureBatchSource
	if run != nil {
		source = func(ctx context.Context, request fixtureBatchRequest) ([]Round, error) {
			return run(ctx, PairRequest{Provenance: request.provenance, FirstRound: request.firstRound, RoundCount: request.roundCount})
		}
	}
	return runFixturePairs(ctx, expected, results, source)
}
