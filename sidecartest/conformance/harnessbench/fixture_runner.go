// The offline driver for complete paired score looks with a synthetic fixture source.

package harnessbench

import (
	"context"
	"fmt"
	"slices"
)

// The two task validity controls required for a fixture revision.
type fixtureControlKind string

const (
	fixtureDoNothing fixtureControlKind = "do-nothing"
	fixtureOracle    fixtureControlKind = "oracle"
)

// One expected task and role in the validity report.
type fixtureControlSlot struct {
	taskId string
	kind   fixtureControlKind
}

// A single completed synthetic checker result under the fixture and checker revision.
type fixtureControlResult struct {
	slot           fixtureControlSlot
	fixtureVersion string
	verdict        CheckerVerdict
}

// The exact newly requested pairs and the independently pinned inputs.
type fixtureBatchRequest struct {
	provenance Provenance
	firstRound int
	roundCount int
}

// A synchronous local source. It watches ctx while waiting and keeps returned rows stable for the runner's copy.
// Later calls may reuse the source's storage.
type fixtureBatchSource func(ctx context.Context, request fixtureBatchRequest) ([]Round, error)

// Evaluates one synthetic fixture invocation. A refused or canceled invocation supplies a zero comparison.
func runFixturePairs(ctx context.Context, expected Provenance, controls []fixtureControlResult, source fixtureBatchSource) (PairedComparison, error) {
	if err := ctx.Err(); err != nil {
		return PairedComparison{}, err
	}
	if source == nil {
		return PairedComparison{}, fmt.Errorf("harness fixture runner: a fixture source is required")
	}
	taskIds := TaskIds(expected.Milestone)
	if err := validateFixtureControls(expected, taskIds, controls); err != nil {
		return PairedComparison{}, err
	}

	settings := defaultScoreSettings()
	request := fixtureBatchRequest{provenance: expected, firstRound: 1, roundCount: settings.RoundCount}
	return settings.collectFixturePairs(ctx, request, len(taskIds), nil, source)
}

// Rechecks all retained pairs and controls before requesting the next pair. A terminal look needs no source.
// The caller authenticates the retained rows and keeps them stable until the first request or return.
func resumeFixturePairs(ctx context.Context, expected Provenance, controls []fixtureControlResult, retained []Round, source fixtureBatchSource) (PairedComparison, error) {
	if err := ctx.Err(); err != nil {
		return PairedComparison{}, err
	}
	taskIds := TaskIds(expected.Milestone)
	if err := validateFixtureControls(expected, taskIds, controls); err != nil {
		return PairedComparison{}, err
	}
	settings := defaultScoreSettings()
	comparison, scoreErr := settings.comparePaired(expected, retained)
	if err := ctx.Err(); err != nil {
		return PairedComparison{}, err
	}
	if scoreErr != nil {
		return PairedComparison{}, fmt.Errorf("harness fixture runner: retained prefix: %w", scoreErr)
	}
	if comparison.nextRound == 0 {
		return comparison, nil
	}
	if source == nil {
		return PairedComparison{}, fmt.Errorf("harness fixture runner: a fixture source is required")
	}
	request := fixtureBatchRequest{provenance: expected, firstRound: comparison.nextRound, roundCount: 1}
	return settings.collectFixturePairs(ctx, request, len(taskIds), retained, source)
}

// Collects only requested pairs after an optional validated prefix, keeping the inputs of each completed look.
func (self scoreSettings) collectFixturePairs(ctx context.Context, request fixtureBatchRequest, taskCount int, retained []Round, source fixtureBatchSource) (PairedComparison, error) {
	accepted := appendFixtureRounds(make([]Round, 0, 2*self.MaxPairedRoundCount), retained)
	for {
		if err := ctx.Err(); err != nil {
			return PairedComparison{}, err
		}
		batch, sourceErr := source(ctx, request)
		if err := ctx.Err(); err != nil {
			return PairedComparison{}, err
		}
		if sourceErr != nil {
			return PairedComparison{}, fmt.Errorf("harness fixture runner: source for round %d: %w", request.firstRound, sourceErr)
		}
		if err := validateFixtureBatch(request, batch, taskCount); err != nil {
			return PairedComparison{}, err
		}
		accepted = appendFixtureRounds(accepted, batch)

		comparison, scoreErr := self.comparePaired(request.provenance, accepted)
		if err := ctx.Err(); err != nil {
			return PairedComparison{}, err
		}
		if scoreErr != nil {
			return PairedComparison{}, scoreErr
		}
		if comparison.nextRound == 0 {
			return comparison, nil
		}
		request.firstRound, request.roundCount = comparison.nextRound, 1
	}
}

// Matches each completed control to the task, role and fixture revision fixed by the caller.
func validateFixtureControls(expected Provenance, taskIds []string, controls []fixtureControlResult) error {
	if !hasPin(expected.HarnessVersion) || !hasPin(expected.Model) || !hasPin(expected.ModelVersion) || !hasPin(expected.FixtureVersion) {
		return fmt.Errorf("harness fixture runner: expected Harness, model and fixture pins are required")
	}
	if expected.Billing != BillingMetered && expected.Billing != BillingPlan && expected.Billing != BillingLocal {
		return fmt.Errorf("harness fixture runner: unknown billing %q", expected.Billing)
	}
	if len(taskIds) == 0 {
		return fmt.Errorf("harness fixture runner: unknown milestone %q", expected.Milestone)
	}
	if len(controls) != 2*len(taskIds) {
		return fmt.Errorf("harness fixture runner: got %d controls, need %d", len(controls), 2*len(taskIds))
	}
	remaining := make(map[fixtureControlSlot]CheckerVerdict, len(controls))
	for _, taskId := range taskIds {
		remaining[fixtureControlSlot{taskId: taskId, kind: fixtureDoNothing}] = CheckerFail
		remaining[fixtureControlSlot{taskId: taskId, kind: fixtureOracle}] = CheckerPass
	}
	for _, control := range controls {
		want, ok := remaining[control.slot]
		if !ok {
			return fmt.Errorf("harness fixture runner: unexpected or duplicate task control %q %q", control.slot.taskId, control.slot.kind)
		}
		if control.fixtureVersion != expected.FixtureVersion {
			return fmt.Errorf("harness fixture runner: task %s %s control has a different fixture revision", control.slot.taskId, control.slot.kind)
		}
		if control.verdict != want {
			return fmt.Errorf("harness fixture runner: task %s %s control lacks its expected verdict", control.slot.taskId, control.slot.kind)
		}
		delete(remaining, control.slot)
	}
	return nil
}

// Checks the source's specific request bounds. The paired scorer checks both strengths and every cell of the combined prefix.
func validateFixtureBatch(request fixtureBatchRequest, batch []Round, taskCount int) error {
	if len(batch) != 2*request.roundCount {
		return fmt.Errorf("harness fixture runner: got %d arm rounds for %d requested pairs", len(batch), request.roundCount)
	}
	for _, round := range batch {
		if round.Number < request.firstRound || request.firstRound+request.roundCount <= round.Number {
			return fmt.Errorf("harness fixture runner: round %d outside the requested range", round.Number)
		}
		if len(round.Tasks) != taskCount {
			return fmt.Errorf("harness fixture runner: %s round %d covers %d tasks, need %d",
				round.Strength, round.Number, len(round.Tasks), taskCount)
		}
	}
	return nil
}

// Appends independent copies of bounded rows and the observations they hold before calling the source again.
func appendFixtureRounds(accepted []Round, rounds []Round) []Round {
	for _, round := range rounds {
		round.Tasks = slices.Clone(round.Tasks)
		for index := range round.Tasks {
			task := &round.Tasks[index]
			task.ChargeNanoUsd = copyFixtureObservation(task.ChargeNanoUsd)
			task.Turns = copyFixtureObservation(task.Turns)
			task.Elapsed = copyFixtureObservation(task.Elapsed)
		}
		accepted = append(accepted, round)
	}
	return accepted
}

// Keeps absence distinct from a measured zero while giving the runner its own observation.
func copyFixtureObservation[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}
