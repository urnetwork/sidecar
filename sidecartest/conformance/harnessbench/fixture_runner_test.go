// Deterministic local controls for fixture validity, batching and retained score evidence.

package harnessbench

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A synthetic fixture with a closed, in-memory end state.
type testFixtureState struct {
	value int
}

const testFixtureExpectedValue = 7

// The checker compares the end state with a fixed value independent of the requested action.
func checkTestFixture(state testFixtureState) CheckerVerdict {
	if state.value == testFixtureExpectedValue {
		return CheckerPass
	}
	return CheckerFail
}

// Runs both control actions from fresh state for every published task slot.
func testFixtureControls(expected Provenance) []fixtureControlResult {
	var controls []fixtureControlResult
	for _, taskId := range TaskIds(expected.Milestone) {
		doNothing := testFixtureState{}
		oracle := testFixtureState{}
		oracle.value = testFixtureExpectedValue
		controls = append(controls,
			fixtureControlResult{
				slot:           fixtureControlSlot{taskId: taskId, kind: fixtureDoNothing},
				fixtureVersion: expected.FixtureVersion, verdict: checkTestFixture(doNothing),
			},
			fixtureControlResult{
				slot:           fixtureControlSlot{taskId: taskId, kind: fixtureOracle},
				fixtureVersion: expected.FixtureVersion, verdict: checkTestFixture(oracle),
			},
		)
	}
	return controls
}

// Executes tiny local end states in the existing synthetic task and profile shapes.
func testFixtureRounds(expected Provenance, through int, firstTaskLeanMisses int) []Round {
	rounds := testExtendedPairedRounds(expected, 300, 100, through)
	for index := range rounds {
		round := &rounds[index]
		for taskIndex := range round.Tasks {
			state := testFixtureState{}
			if round.Mode != ModeLean || round.Number > firstTaskLeanMisses || taskIndex != 0 {
				state.value = testFixtureExpectedValue
			}
			round.Tasks[taskIndex].Checker = checkTestFixture(state)
		}
	}
	return rounds
}

// Resolves the exact newly requested slice from the fake's original rows.
func testFixtureBatch(rounds []Round, request fixtureBatchRequest) ([]Round, error) {
	start := 2 * (request.firstRound - 1)
	end := start + 2*request.roundCount
	if start < 0 || end < start || len(rounds) < end {
		return nil, fmt.Errorf("synthetic fixture lacks requested pairs")
	}
	return rounds[start:end], nil
}

// A decisive local simulation asks for the three initial pairs and yields one comparison.
func TestFixtureRunnerStopsOnDecisiveInitialBatch(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testFixtureRounds(expected, 3, 0)
	var requests []fixtureBatchRequest
	got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		requests = append(requests, request)
		batch, err := testFixtureBatch(rounds, request)
		slices.Reverse(batch)
		return batch, err
	})
	wantRequests := []fixtureBatchRequest{{provenance: expected, firstRound: 1, roundCount: 3}}
	if err != nil || !got.leanEligible || got.roundCount != 3 || !slices.Equal(requests, wantRequests) {
		t.Fatalf("initial comparison %+v, requests %+v, error %v", got, requests, err)
	}
}

// A fourth pair can resolve noninferiority while its costs remain part of the entire prefix.
func TestFixtureRunnerUsesWholePrefixAfterExtraPair(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testFixtureRounds(expected, 4, 1)
	extraLeanCharge := uint64(400)
	for index := range rounds[7].Tasks {
		rounds[7].Tasks[index].ChargeNanoUsd = &extraLeanCharge
	}
	var requests []fixtureBatchRequest
	got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		requests = append(requests, request)
		return testFixtureBatch(rounds, request)
	})
	wantRequests := []fixtureBatchRequest{
		{provenance: expected, firstRound: 1, roundCount: 3},
		{provenance: expected, firstRound: 4, roundCount: 1},
	}
	if err != nil || !slices.Equal(requests, wantRequests) || !got.leanEligible || got.nextRound != 0 ||
		got.interval != (pairedInterval{difference: -1, lower: -3, upper: 0, denominator: 128}) ||
		got.guided != (Score{RunCount: 128, PassedRunCount: 128, TotalChargeNanoUsd: 38400, ChargeMeasured: true}) ||
		got.lean != (Score{RunCount: 128, PassedRunCount: 127, TotalChargeNanoUsd: 22400, ChargeMeasured: true}) {
		t.Fatalf("extra-pair comparison %+v, requests %+v, error %v", got, requests, err)
	}
}

// An undecided fixture can collect three separate extensions before the guided fallback.
func TestFixtureRunnerStopsAtSixInconclusivePairs(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testFixtureRounds(expected, 6, 3)
	var requests []fixtureBatchRequest
	got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		requests = append(requests, request)
		return testFixtureBatch(rounds, request)
	})
	wantRequests := []fixtureBatchRequest{
		{provenance: expected, firstRound: 1, roundCount: 3},
		{provenance: expected, firstRound: 4, roundCount: 1},
		{provenance: expected, firstRound: 5, roundCount: 1},
		{provenance: expected, firstRound: 6, roundCount: 1},
	}
	if err != nil || !slices.Equal(requests, wantRequests) || got.roundCount != 6 || got.leanEligible ||
		got.interval != (pairedInterval{difference: -3, lower: -9, upper: 0, denominator: 192}) || got.nextRound != 0 {
		t.Fatalf("six-pair comparison %+v, requests %+v, error %v", got, requests, err)
	}
}

// Preflight validity is exact per task, role, and fixture revision.
func TestFixtureRunnerRejectsInvalidIntentAndControlsBeforeSource(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*Provenance, *[]fixtureControlResult)
		detail string
	}{
		{"blank model pin", func(pin *Provenance, _ *[]fixtureControlResult) { pin.ModelVersion = "" }, "pins are required"},
		{"wrong billing label", func(pin *Provenance, _ *[]fixtureControlResult) { pin.Billing = "other" }, "unknown billing"},
		{"wrong milestone", func(pin *Provenance, _ *[]fixtureControlResult) { pin.Milestone = "other" }, "unknown milestone"},
		{"missing control", func(_ *Provenance, checks *[]fixtureControlResult) { *checks = (*checks)[1:] }, "need 64"},
		{"duplicate control", func(_ *Provenance, checks *[]fixtureControlResult) { (*checks)[1] = (*checks)[0] }, "duplicate task control"},
		{"unexpected task", func(_ *Provenance, checks *[]fixtureControlResult) { (*checks)[1].slot.taskId = "HB-5" }, "unexpected or duplicate"},
		{"mixed stale do-nothing", func(_ *Provenance, checks *[]fixtureControlResult) { (*checks)[0].fixtureVersion = "old" }, "different fixture revision"},
		{"mixed stale oracle", func(_ *Provenance, checks *[]fixtureControlResult) { (*checks)[1].fixtureVersion = "old" }, "different fixture revision"},
		{"absent do-nothing verdict", func(_ *Provenance, checks *[]fixtureControlResult) { (*checks)[0].verdict = "" }, "lacks its expected verdict"},
		{"do-nothing passed", func(_ *Provenance, checks *[]fixtureControlResult) { (*checks)[0].verdict = CheckerPass }, "lacks its expected verdict"},
		{"oracle failed", func(_ *Provenance, checks *[]fixtureControlResult) { (*checks)[1].verdict = CheckerFail }, "lacks its expected verdict"},
	} {
		expected := testProvenance(MilestoneM11, BillingMetered)
		controls := testFixtureControls(expected)
		test.change(&expected, &controls)
		called := false
		got, err := runFixturePairs(t.Context(), expected, controls, func(_ context.Context, _ fixtureBatchRequest) ([]Round, error) {
			called = true
			return nil, nil
		})
		assertFixtureRejection(t, test.name, got, err, test.detail)
		if called {
			t.Errorf("%s called the fixture source", test.name)
		}
	}
}

// A source may present a valid longer prefix that the shorter request never authorized.
func TestFixtureRunnerRejectsUnrequestedPairsEvenWhenPrefixWouldScore(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testFixtureRounds(expected, 5, 3)
	for _, test := range []struct {
		firstRound int
		longPrefix int
		callCount  int
	}{{1, 4, 1}, {4, 5, 2}} {
		longer := mustComparePaired(t, expected, rounds[:2*test.longPrefix])
		if longer.roundCount != test.longPrefix || longer.nextRound != test.longPrefix+1 {
			t.Fatalf("the independent scorer should accept the longer prefix: %+v", longer)
		}
		calls := 0
		got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
			calls++
			if request.firstRound == test.firstRound {
				return rounds[2*(test.firstRound-1) : 2*test.longPrefix], nil
			}
			return testFixtureBatch(rounds, request)
		})
		assertFixtureRejection(t, "unrequested pairs", got, err, "requested pairs")
		if calls != test.callCount {
			t.Errorf("oversized response for round %d made %d source calls, want %d", test.firstRound, calls, test.callCount)
		}
	}
}

// A missing or invalid extension cannot return the earlier comparison.
func TestFixtureRunnerRefusesMalformedExtension(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func([]Round) []Round
		detail string
	}{
		{"missing arm", func(rounds []Round) []Round { return rounds[6:7] }, "requested pairs"},
		{"previous pair", func(rounds []Round) []Round { return rounds[4:6] }, "outside the requested range"},
		{"future pair", func(rounds []Round) []Round { return rounds[8:10] }, "outside the requested range"},
		{"overlong requested arm", func(rounds []Round) []Round {
			rounds[7].Tasks = append(rounds[7].Tasks, rounds[7].Tasks[0])
			return rounds[6:8]
		}, "covers 33 tasks"},
		{"new model release", func(rounds []Round) []Round { rounds[7].Provenance.ModelVersion = "other"; return rounds[6:8] }, "provenance differs"},
		{"new fixture release", func(rounds []Round) []Round { rounds[7].Provenance.FixtureVersion = "other"; return rounds[6:8] }, "provenance differs"},
		{"duplicate task id", func(rounds []Round) []Round { rounds[7].Tasks[0].TaskId = "HB-4"; return rounds[6:8] }, "unexpected or duplicate task"},
		{"substituted task id", func(rounds []Round) []Round { rounds[7].Tasks[0].TaskId = "HB-5"; return rounds[6:8] }, "unexpected or duplicate task"},
		{"run replay", func(rounds []Round) []Round { rounds[7].Tasks[0].RunId = rounds[0].Tasks[0].RunId; return rounds[6:8] }, "duplicate run id"},
	} {
		expected := testProvenance(MilestoneM11, BillingMetered)
		rounds := testFixtureRounds(expected, 5, 3)
		bad := test.change(rounds)
		calls := 0
		got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
			calls++
			if request.firstRound == 4 {
				return bad, nil
			}
			return testFixtureBatch(rounds, request)
		})
		assertFixtureRejection(t, test.name, got, err, test.detail)
		if calls != 2 {
			t.Errorf("%s made %d fixture calls, want 2", test.name, calls)
		}
	}
}

// Changes to any retained source storage must leave the earlier observed scores and usage in place.
func TestFixtureRunnerOwnsEarlierRoundStorage(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	want := mustComparePaired(t, expected, testFixtureRounds(expected, 4, 1))
	for _, test := range []struct {
		name   string
		change func([]Round)
	}{
		{"round header", func(rounds []Round) { rounds[0].Mode = ModeLean }},
		{"task slice header", func(rounds []Round) { rounds[0].Tasks = rounds[0].Tasks[1:] }},
		{"task row", func(rounds []Round) { rounds[0].Tasks[0].TaskId = "HB-5" }},
		{"charge value", func(rounds []Round) { *rounds[0].Tasks[0].ChargeNanoUsd = 0 }},
		{"turn value", func(rounds []Round) { *rounds[0].Tasks[0].Turns = -1 }},
		{"elapsed value", func(rounds []Round) { *rounds[0].Tasks[0].Elapsed = -time.Second }},
	} {
		earlier := testFixtureRounds(expected, 3, 1)
		extension := testFixtureRounds(expected, 4, 1)[6:]
		calls := 0
		got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
			calls++
			switch request.firstRound {
			case 1:
				return earlier, nil
			case 4:
				test.change(earlier)
				return extension, nil
			default:
				return nil, fmt.Errorf("unexpected continuation")
			}
		})
		if err != nil || got != want || calls != 2 {
			t.Errorf("%s: comparison %+v, calls %d, error %v, want %+v", test.name, got, calls, err, want)
		}
		poisoned := append(slices.Clone(earlier), extension...)
		unretained, err := comparePaired(expected, poisoned)
		if err == nil && unretained == want {
			t.Errorf("%s failed to distinguish reused storage", test.name)
		}
	}
}

// An explicit zero is a measurement, while an absent charge leaves the cost comparison unavailable.
func TestFixtureRunnerPreservesOptionalObservations(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	for _, missing := range []bool{false, true} {
		rounds := testFixtureRounds(expected, 3, 0)
		charge, turns, elapsed := uint64(0), 0, time.Duration(0)
		cell := &rounds[1].Tasks[0]
		cell.ChargeNanoUsd, cell.Turns, cell.Elapsed = &charge, &turns, &elapsed
		if missing {
			cell.ChargeNanoUsd = nil
		}
		got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
			return testFixtureBatch(rounds, request)
		})
		if err != nil || got.roundCount != 3 || got.lean.ChargeMeasured != !missing ||
			got.comparableCost != !missing || got.leanEligible != !missing {
			t.Errorf("missing charge %t: comparison %+v, error %v", missing, got, err)
		}
	}
}

// The caller's cancellation reaches an active request, and otherwise valid late rows give no comparison.
func TestFixtureRunnerCancelsBlockedExtension(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testFixtureRounds(expected, 4, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered := make(chan struct{})
	observedCancellation := make(chan struct{})
	type invocation struct {
		comparison pairedComparison
		err        error
	}
	done := make(chan invocation, 1)
	var requests []fixtureBatchRequest
	go func() {
		comparison, err := runFixturePairs(ctx, expected, testFixtureControls(expected), func(callCtx context.Context, request fixtureBatchRequest) ([]Round, error) {
			requests = append(requests, request)
			if callCtx != ctx {
				return nil, fmt.Errorf("fixture source did not receive the caller context")
			}
			batch, err := testFixtureBatch(rounds, request)
			if err != nil || request.firstRound != 4 {
				return batch, err
			}
			close(entered)
			<-callCtx.Done()
			close(observedCancellation)
			return batch, nil
		})
		done <- invocation{comparison: comparison, err: err}
	}()
	select {
	case <-entered:
		cancel()
	case result := <-done:
		t.Fatalf("runner exited before the blocked extension: %+v", result)
	}
	got := <-done
	if got.comparison != (pairedComparison{}) || !errors.Is(got.err, context.Canceled) || len(requests) != 2 {
		t.Fatalf("canceled runner returned %+v with requests %+v", got, requests)
	}
	select {
	case <-observedCancellation:
	default:
		t.Fatal("the fixture source returned without observing cancellation")
	}
}

// A canceled invocation does not ask for its first batch.
func TestFixtureRunnerSkipsSourceWhenAlreadyCanceled(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	called := false
	got, err := runFixturePairs(ctx, expected, testFixtureControls(expected), func(_ context.Context, _ fixtureBatchRequest) ([]Round, error) {
		called = true
		return nil, nil
	})
	if called || got != (pairedComparison{}) || !errors.Is(err, context.Canceled) {
		t.Fatalf("already canceled runner returned %+v, %v with source called %t", got, err, called)
	}
}

// A callback error discards the invocation even if it also returns complete rows.
func TestFixtureRunnerDiscardsEarlierLookOnSourceError(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testFixtureRounds(expected, 4, 1)
	callErr := errors.New("synthetic fixture unavailable")
	calls := 0
	got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		calls++
		if request.firstRound == 4 {
			return rounds[6:], callErr
		}
		return testFixtureBatch(rounds, request)
	})
	if got != (pairedComparison{}) || !errors.Is(err, callErr) || calls != 2 {
		t.Fatalf("source error returned %+v, %v after %d calls", got, err, calls)
	}
}

// A genuinely shell-free fixture preflight supplies only the local task rows.
func TestFixtureRunnerRefusesShellFreePartialPreflight(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingLocal)
	rounds := testFixtureRounds(expected, 3, 0)
	for index := range rounds {
		rounds[index].Tasks = slices.DeleteFunc(rounds[index].Tasks, func(task TaskRun) bool {
			return task.Profile == ProfileEnclave
		})
	}
	got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		return testFixtureBatch(rounds, request)
	})
	assertFixtureRejection(t, "shell-free preflight", got, err, "covers 21 tasks")
}

// A rejected fixture invocation cannot expose a comparison from any earlier look.
func assertFixtureRejection(t *testing.T, name string, got pairedComparison, err error, detail string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), detail) || got != (pairedComparison{}) {
		t.Errorf("%s returned %+v, %v, want zero comparison and %q", name, got, err, detail)
	}
}
