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
func testFixtureRounds(expected Provenance, through int, firstTaskWeakMisses int) []Round {
	rounds := testExtendedPairedRounds(expected, 300, 100, through)
	for index := range rounds {
		round := &rounds[index]
		for taskIndex := range round.Tasks {
			state := testFixtureState{}
			if round.Strength != StrengthWeak || round.Number > firstTaskWeakMisses || taskIndex != 0 {
				state.value = testFixtureExpectedValue
			}
			round.Tasks[taskIndex].Checker = checkTestFixture(state)
		}
	}
	return rounds
}

// The fourth pair's charge alone favors strong, while the entire accepted prefix favors weak.
func testFixtureRoundsWithCostlyExtension(expected Provenance) []Round {
	rounds := testFixtureRounds(expected, 4, 1)
	extraWeakCharge := uint64(400)
	for index := range rounds[7].Tasks {
		rounds[7].Tasks[index].ChargeNanoUsd = &extraWeakCharge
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
	if err != nil || !got.weakEligible || got.roundCount != 3 || !slices.Equal(requests, wantRequests) {
		t.Fatalf("initial comparison %+v, requests %+v, error %v", got, requests, err)
	}
}

// A fourth pair can resolve noninferiority while its costs remain part of the entire prefix.
func TestFixtureRunnerUsesWholePrefixAfterExtraPair(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testFixtureRoundsWithCostlyExtension(expected)
	var requests []fixtureBatchRequest
	got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		requests = append(requests, request)
		return testFixtureBatch(rounds, request)
	})
	wantRequests := []fixtureBatchRequest{
		{provenance: expected, firstRound: 1, roundCount: 3},
		{provenance: expected, firstRound: 4, roundCount: 1},
	}
	if err != nil || !slices.Equal(requests, wantRequests) || !got.weakEligible || got.nextRound != 0 ||
		got.interval != (PairedInterval{Difference: -1, Lower: -3, Upper: 0, Denominator: 128}) ||
		got.strong != (Score{RunCount: 128, PassedRunCount: 128, TotalChargeNanoUsd: 38400, ChargeMeasured: true}) ||
		got.weak != (Score{RunCount: 128, PassedRunCount: 127, TotalChargeNanoUsd: 22400, ChargeMeasured: true}) {
		t.Fatalf("extra-pair comparison %+v, requests %+v, error %v", got, requests, err)
	}
}

// An undecided fixture can collect three separate extensions before the strong fallback.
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
	if err != nil || !slices.Equal(requests, wantRequests) || got.roundCount != 6 || got.weakEligible ||
		got.interval != (PairedInterval{Difference: -3, Lower: -9, Upper: 0, Denominator: 192}) || got.nextRound != 0 {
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
		{"round header", func(rounds []Round) { rounds[0].Strength = StrengthWeak }},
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
		unretained, err := ComparePaired(expected, poisoned)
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
		if err != nil || got.roundCount != 3 || got.weak.ChargeMeasured != !missing ||
			got.comparableCost != !missing || got.weakEligible != !missing {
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
		comparison PairedComparison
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
	if got.comparison != (PairedComparison{}) || !errors.Is(got.err, context.Canceled) || len(requests) != 2 {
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
	if called || got != (PairedComparison{}) || !errors.Is(err, context.Canceled) {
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
	if got != (PairedComparison{}) || !errors.Is(err, callErr) || calls != 2 {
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

// The resumed source receives only the fourth pair and produces the complete uninterrupted comparison.
func TestFixtureRunnerResumesWithOnlyAuthorizedPair(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	controls := testFixtureControls(expected)
	rounds := testFixtureRoundsWithCostlyExtension(expected)
	fresh, err := runFixturePairs(t.Context(), expected, controls, func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		return testFixtureBatch(rounds, request)
	})
	if err != nil || fresh.roundCount != 4 || !fresh.weakEligible ||
		fresh.strong.TotalChargeNanoUsd != 38400 || fresh.weak.TotalChargeNanoUsd != 22400 {
		t.Fatalf("uninterrupted comparison %+v, error %v", fresh, err)
	}

	retained := slices.Clone(rounds[:6])
	slices.Reverse(retained)
	var requests []fixtureBatchRequest
	got, err := resumeFixturePairs(t.Context(), expected, controls, retained, func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		requests = append(requests, request)
		return testFixtureBatch(rounds, request)
	})
	wantRequests := []fixtureBatchRequest{{provenance: expected, firstRound: 4, roundCount: 1}}
	if err != nil || got != fresh || !slices.Equal(requests, wantRequests) {
		t.Fatalf("resumed comparison %+v, requests %+v, error %v; want %+v and %+v", got, requests, err, fresh, wantRequests)
	}
}

// A decided initial look and the exhausted look can be replayed without asking for another batch.
func TestFixtureRunnerReturnsTerminalPrefixWithoutDispatch(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	controls := testFixtureControls(expected)
	for _, test := range []struct {
		name   string
		rounds []Round
	}{
		{name: "decided", rounds: testFixtureRounds(expected, 3, 0)},
		{name: "exhausted", rounds: testFixtureRounds(expected, 6, 3)},
	} {
		want := mustComparePaired(t, expected, test.rounds)
		if want.nextRound != 0 {
			t.Fatalf("%s fixture needs another pair", test.name)
		}
		requested := false
		got, err := resumeFixturePairs(t.Context(), expected, controls, test.rounds, func(_ context.Context, _ fixtureBatchRequest) ([]Round, error) {
			requested = true
			return nil, fmt.Errorf("terminal fixture requested another pair")
		})
		if err != nil || requested || got != want {
			t.Errorf("%s: comparison %+v, requested %t, error %v, want %+v", test.name, got, requested, err, want)
		}
		got, err = resumeFixturePairs(t.Context(), expected, controls, test.rounds, nil)
		if err != nil || got != want {
			t.Errorf("%s without source: comparison %+v, error %v, want %+v", test.name, got, err, want)
		}
	}

	unresolved := testFixtureRounds(expected, 3, 1)
	got, err := resumeFixturePairs(t.Context(), expected, controls, unresolved, nil)
	assertFixtureRejection(t, "unresolved without source", got, err, "fixture source is required")
}

// Checks the retained rows and current controls before any source call, including for a terminal look.
func TestFixtureRunnerRejectsMalformedRetainedPrefixBeforeDispatch(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	for _, test := range []struct {
		name   string
		change func([]Round, []fixtureControlResult) []Round
		detail string
	}{
		{name: "absent prefix", change: func(_ []Round, _ []fixtureControlResult) []Round { return nil }, detail: "complete pairs"},
		{name: "one missing arm", change: func(rounds []Round, _ []fixtureControlResult) []Round { return rounds[:5] }, detail: "complete pairs"},
		{name: "stale provenance", change: func(rounds []Round, _ []fixtureControlResult) []Round {
			rounds[0].Provenance.FixtureVersion = "old-fixture"
			return rounds[:6]
		}, detail: "provenance differs"},
		{name: "reused run id", change: func(rounds []Round, _ []fixtureControlResult) []Round {
			rounds[1].Tasks[0].RunId = rounds[0].Tasks[0].RunId
			return rounds[:6]
		}, detail: "duplicate run id"},
		{name: "extra pair after stop", change: func(rounds []Round, _ []fixtureControlResult) []Round { return rounds }, detail: "already stopped"},
		{name: "stale oracle", change: func(rounds []Round, controls []fixtureControlResult) []Round {
			controls[1].fixtureVersion = "old-fixture"
			return rounds[:6]
		}, detail: "control has a different fixture revision"},
	} {
		rounds := testFixtureRounds(expected, 4, 0)
		controls := testFixtureControls(expected)
		retained := test.change(rounds, controls)
		requested := false
		got, err := resumeFixturePairs(t.Context(), expected, controls, retained, func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
			requested = true
			return testFixtureBatch(rounds, request)
		})
		assertFixtureRejection(t, test.name, got, err, test.detail)
		if requested {
			t.Errorf("%s: invalid resume called the batch source", test.name)
		}
	}
}

// The extension callback can reuse the retained storage after the runner has taken its copy.
func TestFixtureRunnerOwnsRetainedPrefix(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	want := mustComparePaired(t, expected, testFixtureRounds(expected, 4, 1))
	retained := testFixtureRounds(expected, 3, 1)
	extension := testFixtureRounds(expected, 4, 1)[6:]
	requests := 0
	got, err := resumeFixturePairs(t.Context(), expected, testFixtureControls(expected), retained, func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		requests++
		if request.firstRound != 4 || request.roundCount != 1 {
			return nil, fmt.Errorf("unexpected extension request %+v", request)
		}
		task := &retained[0].Tasks[0]
		*task.ChargeNanoUsd = 0
		*task.Turns = -1
		*task.Elapsed = -time.Second
		task.TaskId = "HB-5"
		retained[0].Tasks = retained[0].Tasks[1:]
		retained[0].Strength = StrengthWeak
		return extension, nil
	})
	if err != nil || requests != 1 || got != want {
		t.Fatalf("resumed comparison %+v, requests %d, error %v, want %+v", got, requests, err, want)
	}
}

// Run identities must remain unique across the retained and newly returned pairs.
func TestFixtureRunnerRefusesDuplicateRunInResumedExtension(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testFixtureRounds(expected, 4, 1)
	rounds[6].Tasks[0].RunId = rounds[0].Tasks[0].RunId
	var requests []fixtureBatchRequest
	got, err := resumeFixturePairs(t.Context(), expected, testFixtureControls(expected), rounds[:6], func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		requests = append(requests, request)
		return testFixtureBatch(rounds, request)
	})
	assertFixtureRejection(t, "reused retained run id", got, err, "duplicate run id")
	want := []fixtureBatchRequest{{provenance: expected, firstRound: 4, roundCount: 1}}
	if !slices.Equal(requests, want) {
		t.Fatalf("requests %+v, want %+v", requests, want)
	}
}

// Cancellation with otherwise valid extension rows releases no comparison and makes no retry.
func TestFixtureRunnerCancelsResumedPair(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	controls := testFixtureControls(expected)
	rounds := testFixtureRounds(expected, 4, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var requests []fixtureBatchRequest
	source := func(callCtx context.Context, request fixtureBatchRequest) ([]Round, error) {
		requests = append(requests, request)
		if callCtx != ctx {
			return nil, fmt.Errorf("fixture source did not receive the caller context")
		}
		cancel()
		return testFixtureBatch(rounds, request)
	}
	got, err := resumeFixturePairs(ctx, expected, controls, rounds[:6], source)
	want := []fixtureBatchRequest{{provenance: expected, firstRound: 4, roundCount: 1}}
	if got != (PairedComparison{}) || !errors.Is(err, context.Canceled) || !slices.Equal(requests, want) {
		t.Fatalf("canceled resume returned %+v, %v with requests %+v", got, err, requests)
	}
	got, err = resumeFixturePairs(ctx, expected, controls, rounds[:6], source)
	if got != (PairedComparison{}) || !errors.Is(err, context.Canceled) || !slices.Equal(requests, want) {
		t.Fatalf("pre-canceled resume returned %+v, %v with requests %+v", got, err, requests)
	}
}

// A rejected fixture invocation cannot expose a comparison from any earlier look.
func assertFixtureRejection(t *testing.T, name string, got PairedComparison, err error, detail string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), detail) || got != (PairedComparison{}) {
		t.Errorf("%s returned %+v, %v, want zero comparison and %q", name, got, err, detail)
	}
}
