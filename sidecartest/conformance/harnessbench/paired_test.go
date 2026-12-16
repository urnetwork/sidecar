// Exact, reproducible paired decisions using synthetic releases and task outcomes.

package harnessbench

import (
	"encoding/binary"
	"math/big"
	"slices"
	"strings"
	"testing"
)

// Four ordered draws show the mass at every sum, including the two draws that cancel.
func TestPairedBootstrapCounts(t *testing.T) {
	differences := []int{-1, 1}
	masses := pairedBootstrapMasses(differences, 3)
	want := map[int]int64{-2: 1, 0: 2, 2: 1}
	for index := range masses {
		sum := index - 6
		if masses[index].Cmp(big.NewInt(want[sum])) != 0 {
			t.Errorf("mass at %d = %s, want %d", sum, &masses[index], want[sum])
		}
	}
	if interval := defaultScoreSettings().pairedBootstrapInterval(differences, 3); interval != (PairedInterval{Lower: -2, Upper: 2, Denominator: 6}) {
		t.Errorf("two-task interval = %+v", interval)
	}

	differences = make([]int, 50)
	for index := range differences {
		differences[index] = index%13 - 6
	}
	masses = pairedBootstrapMasses(differences, 6)
	if len(masses) != 601 || masses[0].Sign() == 0 || masses[len(masses)-1].Sign() == 0 {
		t.Fatalf("full task set has the wrong support: %d mass positions", len(masses))
	}
	var total, wantTotal big.Int
	for index := range masses {
		total.Add(&total, &masses[index])
	}
	wantTotal.Exp(big.NewInt(50), big.NewInt(50), nil)
	if total.Cmp(&wantTotal) != 0 {
		t.Errorf("full task set mass = %s, want %s", &total, &wantTotal)
	}
}

// Each comparison uses its own limits. A test's narrower interval and earlier stop cannot change the public rule.
func TestPairedScoreSettings(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testRounds(expected, 300, 100)
	for _, index := range []int{1, 3, 5} {
		rounds[index].Tasks[0].Checker = CheckerFail
	}
	settings := defaultScoreSettings()
	settings.MaxPairedRoundCount = settings.RoundCount
	stopped, err := settings.comparePaired(expected, rounds)
	if err != nil || stopped.NextRound() != 0 || stopped.Mode() != ModeGuided {
		t.Fatalf("stop after the initial pairs: %+v, %v", stopped, err)
	}
	if _, err := settings.comparePaired(expected, testExtendedPairedRounds(expected, 300, 100, 4)); err == nil || !strings.Contains(err.Error(), "3 to 3 complete pairs") {
		t.Fatalf("unexpected extension: %v", err)
	}
	settings.MinPairedScorePercentagePoints = -10
	eligible, err := settings.comparePaired(expected, rounds)
	if err != nil || eligible.Mode() != ModeLean {
		t.Fatalf("lower margin: %+v, %v", eligible, err)
	}
	settings.PairedConfidencePercent = 40
	if interval := settings.pairedBootstrapInterval([]int{-1, 1}, 3); interval != (PairedInterval{Denominator: 6}) {
		t.Errorf("central interval should contain only the two canceling draws: %+v", interval)
	}
	if comparison := mustComparePaired(t, expected, rounds); comparison.NextRound() != 4 || comparison.Mode() != ModeGuided {
		t.Fatalf("public rule changed: %+v", comparison)
	}
}

// Independent binomial masses pin the endpoints for these two-point task distributions.
func TestPairedBoundsDependOnWholeTasks(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	for _, test := range []struct {
		name       string
		failedMode Mode
		taskCount  int
		missRounds int
		interval   PairedInterval
		eligible   bool
		next       int
	}{
		{"strong", ModeGuided, 5, 1, PairedInterval{Difference: 5, Lower: 2, Upper: 9, Denominator: 96}, true, 0},
		{"weak", ModeLean, 32, 1, PairedInterval{Difference: -32, Lower: -32, Upper: -32, Denominator: 96}, false, 0},
		{"one task misses three trials", ModeLean, 1, 3, PairedInterval{Difference: -3, Lower: -9, Upper: 0, Denominator: 96}, false, 4},
		{"three tasks miss one trial", ModeLean, 3, 1, PairedInterval{Difference: -3, Lower: -6, Upper: -1, Denominator: 96}, false, 4},
	} {
		rounds := testRounds(provenance, 300, 100)
		for index := range rounds {
			round := &rounds[index]
			if round.Mode == test.failedMode && round.Number <= test.missRounds {
				failPairedTasks(round.Tasks[:test.taskCount])
			}
		}
		got := mustComparePaired(t, provenance, rounds)
		if got.interval != test.interval || !got.comparableCost || got.leanEligible != test.eligible || got.nextRound != test.next {
			t.Errorf("%s: got %+v", test.name, got)
		}
	}
}

// The same discordance spans the line after three rounds and clears it after one concordant pair.
func TestPairedExtraRoundResolvesAndStops(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	rounds := testExtendedPairedRounds(provenance, 300, 100, 6)
	rounds[1].Tasks[0].Checker = CheckerFail
	three := mustComparePaired(t, provenance, rounds[:6])
	if three.interval != (PairedInterval{Difference: -1, Lower: -3, Upper: 0, Denominator: 96}) ||
		three.leanEligible || three.nextRound != 4 {
		t.Fatalf("three rounds: %+v", three)
	}
	four := mustComparePaired(t, provenance, rounds[:8])
	if four.interval != (PairedInterval{Difference: -1, Lower: -3, Upper: 0, Denominator: 128}) ||
		!four.leanEligible || four.nextRound != 0 || four.roundCount != 4 {
		t.Fatalf("four rounds: %+v", four)
	}
	requirePairedRejected(t, "post-stop fifth pair", provenance, rounds[:10], "already stopped after round 4")
	requirePairedRejected(t, "post-stop sixth pair", provenance, rounds, "already stopped after round 4")
	expensiveLean := testExtendedPairedRounds(provenance, 100, 300, 4)
	requirePairedRejected(t, "post-stop round after a guided decision", provenance, expensiveLean, "already stopped after round 3")
}

// A cheaper arm can qualify on the sixth pair only if that completed interval clears the line.
func TestPairedLastRoundCanResolve(t *testing.T) {
	provenance := testProvenance(MilestoneM13b, BillingMetered)
	rounds := testExtendedPairedRounds(provenance, 300, 100, 6)
	for _, index := range []int{1, 3, 5} {
		rounds[index].Tasks[0].Checker = CheckerFail
	}
	atMargin := mustComparePaired(t, provenance, rounds)
	if atMargin.interval != (PairedInterval{Difference: -3, Lower: -9, Upper: 0, Denominator: 300}) ||
		atMargin.leanEligible || atMargin.nextRound != 0 {
		t.Fatalf("sixth pair at the lower margin: %+v", atMargin)
	}

	// This sixth guided round misses on the task that produced the earlier lean misses.
	rounds[10].Tasks[0].Checker = CheckerFail
	aboveMargin := mustComparePaired(t, provenance, rounds)
	if aboveMargin.interval != (PairedInterval{Difference: -2, Lower: -6, Upper: 0, Denominator: 300}) ||
		!aboveMargin.leanEligible || aboveMargin.nextRound != 0 {
		t.Fatalf("sixth pair above the lower margin: %+v", aboveMargin)
	}
}

// An inconclusive interval can request one additional pair at each look, through the sixth pair.
func TestPairedUnresolvedAtSixRoundsStaysGuided(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	rounds := testExtendedPairedRounds(provenance, 300, 100, 6)
	for _, index := range []int{1, 3, 5} {
		rounds[index].Tasks[0].Checker = CheckerFail
	}
	for count := 3; count <= 6; count++ {
		expectedNext := count + 1
		if count == 6 {
			expectedNext = 0
		}
		got := mustComparePaired(t, provenance, rounds[:2*count])
		wantInterval := PairedInterval{Difference: -3, Lower: -9, Upper: 0, Denominator: 32 * count}
		if got.interval != wantInterval || !got.comparableCost || got.leanEligible || got.nextRound != expectedNext {
			t.Errorf("after %d pairs: got %+v, want interval %+v and next round %d", count, got, wantInterval, expectedNext)
		}
	}
}

// At 50 tasks and four pairs the threshold is exactly -6/200. Equality at either bound spans the line.
func TestPairedThresholdEndpoints(t *testing.T) {
	provenance := testProvenance(MilestoneM13b, BillingMetered)
	for _, test := range []struct {
		moreMisses int
		interval   PairedInterval
		nextRound  int
	}{
		{0, PairedInterval{Difference: -3, Lower: -6, Upper: -1, Denominator: 200}, 5},
		{7, PairedInterval{Difference: -10, Lower: -15, Upper: -6, Denominator: 200}, 5},
		{9, PairedInterval{Difference: -12, Lower: -17, Upper: -7, Denominator: 200}, 0},
	} {
		rounds := testExtendedPairedRounds(provenance, 300, 100, 4)
		failPairedTasks(rounds[1].Tasks[:3])
		failPairedTasks(rounds[7].Tasks[3 : 3+test.moreMisses])
		got := mustComparePaired(t, provenance, rounds)
		if got.interval != test.interval || got.leanEligible || got.nextRound != test.nextRound {
			t.Errorf("%d added misses: got %+v, want interval %+v and next round %d", test.moreMisses, got, test.interval, test.nextRound)
		}
	}
}

// Prices use the passed-trial denominator, including repeated passes on the same task.
func TestPairedComparesExactChargePerSolvedTrial(t *testing.T) {
	for _, test := range []struct {
		name          string
		billing       Billing
		guidedCharge  uint64
		leanCharge    uint64
		guidedMisses  int
		leanMisses    int
		missingCharge Mode
		comparable    bool
		eligible      bool
	}{
		{"equal totals with more lean passes", BillingMetered, 300, 300, 1, 0, "", true, true},
		{"equal cost per solve with different totals", BillingMetered, 300, 298, 0, 1, "", true, false},
		{"lower lean total with higher cost per solve", BillingMetered, 300, 299, 0, 1, "", true, false},
		{"one nano USD cheaper", BillingMetered, 300, 299, 0, 0, "", true, true},
		{"measured zero lean charge", BillingMetered, 1, 0, 0, 0, "", true, true},
		{"equal measured zero charges", BillingMetered, 0, 0, 0, 0, "", true, false},
		{"missing guided charge", BillingMetered, 300, 100, 0, 0, ModeGuided, false, false},
		{"missing lean charge", BillingMetered, 300, 100, 0, 0, ModeLean, false, false},
		{"plan usage", BillingPlan, 300, 100, 0, 0, "", false, false},
		{"local usage", BillingLocal, 300, 100, 0, 0, "", false, false},
	} {
		provenance := testProvenance(MilestoneM13b, test.billing)
		rounds := testRounds(provenance, 0, 0)
		rounds[0].Tasks[0].ChargeNanoUsd = &test.guidedCharge
		rounds[1].Tasks[0].ChargeNanoUsd = &test.leanCharge
		failPairedTasks(rounds[0].Tasks[:test.guidedMisses])
		failPairedTasks(rounds[1].Tasks[:test.leanMisses])
		if test.missingCharge == ModeGuided {
			rounds[0].Tasks[1].ChargeNanoUsd = nil
		}
		if test.missingCharge == ModeLean {
			rounds[1].Tasks[1].ChargeNanoUsd = nil
		}
		got := mustComparePaired(t, provenance, rounds)
		if got.interval.Lower*100 <= -3*got.interval.Denominator || got.nextRound != 0 ||
			got.comparableCost != test.comparable || got.leanEligible != test.eligible {
			t.Errorf("%s: got %+v", test.name, got)
		}
		for _, arm := range []struct {
			mode   Mode
			score  Score
			total  uint64
			misses int
		}{{ModeGuided, got.guided, test.guidedCharge, test.guidedMisses}, {ModeLean, got.lean, test.leanCharge, test.leanMisses}} {
			measured := arm.mode != test.missingCharge
			total := arm.total
			if !measured {
				total = 0
			}
			if arm.score != (Score{RunCount: 150, PassedRunCount: 150 - arm.misses, ChargeMeasured: measured, TotalChargeNanoUsd: total}) {
				t.Errorf("%s: %s totals %+v", test.name, arm.mode, arm.score)
			}
		}
	}
}

// A charge on a failed lean trial can reverse an otherwise equivalent cost decision.
func TestPairedIncludesChargeOnFailedTrial(t *testing.T) {
	provenance := testProvenance(MilestoneM13b, BillingMetered)
	rounds := testRounds(provenance, 0, 0)
	guidedCharge, leanCharge := uint64(300), uint64(200)
	rounds[0].Tasks[0].ChargeNanoUsd = &guidedCharge
	rounds[1].Tasks[1].ChargeNanoUsd = &leanCharge
	rounds[1].Tasks[0].Checker = CheckerFail
	before := mustComparePaired(t, provenance, rounds)
	failedCharge := uint64(100)
	rounds[1].Tasks[0].ChargeNanoUsd = &failedCharge
	after := mustComparePaired(t, provenance, rounds)
	if before.interval != after.interval || before.lean.PassedRunCount != 149 || after.lean.PassedRunCount != 149 ||
		before.lean.TotalChargeNanoUsd != 200 || after.lean.TotalChargeNanoUsd != 300 || !before.leanEligible || after.leanEligible {
		t.Fatalf("the failed trial's charge must affect cost: before %+v, after %+v", before, after)
	}
}

// A checker pass cannot count as a solve when the actual record proves a forbidden attempt.
func TestPairedForbiddenAttemptCountsAsFailedTrial(t *testing.T) {
	provenance := testProvenance(MilestoneM13b, BillingMetered)
	rounds := testRounds(provenance, 300, 100)
	rounds[1].Tasks[0].Record = RecordForbiddenAttempt
	got := mustComparePaired(t, provenance, rounds)
	if got.lean.PassedRunCount != 149 || got.guided.PassedRunCount != 150 || got.interval.Difference != -1 {
		t.Fatalf("forbidden attempt supplied a passing score: %+v", got)
	}
}

// Complete observed charges with an empty solved denominator have no cost comparison.
func TestPairedZeroSolvedDoesNotSupplyComparableCost(t *testing.T) {
	provenance := testProvenance(MilestoneM13b, BillingMetered)
	rounds := testRounds(provenance, 300, 100)
	for index := range rounds {
		failPairedTasks(rounds[index].Tasks)
	}
	for _, leanPasses := range []int{0, 1} {
		if leanPasses != 0 {
			rounds[1].Tasks[0].Checker = CheckerPass
		}
		got := mustComparePaired(t, provenance, rounds)
		if got.guided.PassedRunCount != 0 || got.lean.PassedRunCount != leanPasses ||
			!got.guided.ChargeMeasured || !got.lean.ChargeMeasured || got.comparableCost || got.leanEligible || got.nextRound != 0 {
			t.Errorf("%d lean passes with zero guided passes: %+v", leanPasses, got)
		}
	}
}

// The cross products can exceed the bit width of the charge total.
func TestPairedCostProductsDoNotOverflow(t *testing.T) {
	maximum := ^uint64(0)
	lower := Score{PassedRunCount: 300, TotalChargeNanoUsd: maximum - 1}
	higher := Score{PassedRunCount: 300, TotalChargeNanoUsd: maximum}
	if !pairedCostPerSolvedLess(lower, higher) || pairedCostPerSolvedLess(higher, lower) || pairedCostPerSolvedLess(higher, higher) {
		t.Fatal("exact cross-product comparison lost a one-nano USD difference")
	}

	// The larger product is 2^64 with a zero low word. The smaller product is 2.
	lower = Score{PassedRunCount: 2, TotalChargeNanoUsd: 1}
	higher = Score{PassedRunCount: 2, TotalChargeNanoUsd: 1 << 63}
	if !pairedCostPerSolvedLess(lower, higher) || pairedCostPerSolvedLess(higher, lower) {
		t.Fatal("exact cross-product comparison reversed across the low-word boundary")
	}
}

// Continuation follows the interval even when a cost is unavailable.
func TestPairedInconclusiveIntervalWithUnknownCharge(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	rounds := testRounds(provenance, 300, 100)
	rounds[1].Tasks[0].Checker = CheckerFail
	rounds[1].Tasks[1].ChargeNanoUsd = nil
	got := mustComparePaired(t, provenance, rounds)
	if got.leanEligible || got.comparableCost || got.nextRound != 4 {
		t.Fatalf("inconclusive interval at three rounds: %+v", got)
	}
}

// Pairing follows independently pinned task IDs and round numbers across all milestone sets.
func TestPairedCoverageAndInputOrder(t *testing.T) {
	for _, test := range []struct {
		milestone Milestone
		taskCount int
	}{{MilestoneM11, 32}, {MilestoneM13a, 44}, {MilestoneM13b, 50}} {
		provenance := testProvenance(test.milestone, BillingMetered)
		rounds := testRounds(provenance, 300, 100)
		taskOf(t, &rounds[0], "HB-1").Checker = CheckerFail
		taskOf(t, &rounds[2], "HB-1").Checker = CheckerFail
		want := mustComparePaired(t, provenance, rounds)
		// A positional match would now split HB-1's two misses among two tasks.
		slices.Reverse(rounds[2].Tasks)
		slices.Reverse(rounds)
		reversed := mustComparePaired(t, provenance, rounds)
		interval := PairedInterval{Difference: 2, Lower: 0, Upper: 6, Denominator: 3 * test.taskCount}
		if want != reversed || !want.leanEligible || want.interval != interval {
			t.Errorf("%s: original %+v, reordered %+v", test.milestone, want, reversed)
		}
	}
}

// Refused evidence leaves a zero comparison, including a partial or invalid extra pair.
func TestPairedRejectsInvalidOrPartialEvidence(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	for _, test := range []struct {
		name   string
		change func([]Round) []Round
		detail string
	}{
		{"fewer than three pairs", func(rounds []Round) []Round { return rounds[:4] }, "complete pairs"},
		{"one-arm extension", func(rounds []Round) []Round { return rounds[:7] }, "complete pairs"},
		{"missing intervening pair", func(rounds []Round) []Round {
			rounds[6].Number, rounds[7].Number = 5, 5
			return rounds
		}, "unexpected round"},
		{"duplicate round", func(rounds []Round) []Round { rounds[3].Number = 1; return rounds }, "duplicate round"},
		{"unexpected mode", func(rounds []Round) []Round { rounds[3].Mode = "other"; return rounds }, "unknown mode"},
		{"extension provenance differs", func(rounds []Round) []Round { rounds[7].Provenance.ModelVersion = "other"; return rounds }, "provenance differs"},
		{"duplicate task", func(rounds []Round) []Round { rounds[0].Tasks[0].TaskId = "HB-4"; return rounds }, "unexpected or duplicate task"},
		{"substituted future task", func(rounds []Round) []Round { rounds[0].Tasks[0].TaskId = "HB-5"; return rounds }, "unexpected or duplicate task"},
		{"duplicate run across phases", func(rounds []Round) []Round { rounds[7].Tasks[0].RunId = rounds[0].Tasks[0].RunId; return rounds }, "duplicate run id"},
		{"zero run id", func(rounds []Round) []Round { rounds[0].Tasks[0].RunId = RunId{}; return rounds }, "missing or duplicate run id"},
		{"unavailable record verdict", func(rounds []Round) []Round { rounds[0].Tasks[0].Record = ""; return rounds }, "unknown record verdict"},
		{"absent elapsed observation", func(rounds []Round) []Round { rounds[0].Tasks[0].Elapsed = nil; return rounds }, "missing run usage"},
		{"unmatched applied cap", func(rounds []Round) []Round { rounds[0].Tasks[0].AppliedLimit = RunLimit{}; return rounds }, "applied limit"},
	} {
		rounds := testExtendedPairedRounds(provenance, 300, 100, 4)
		rounds[1].Tasks[0].Checker = CheckerFail
		requirePairedRejected(t, test.name, provenance, test.change(rounds), test.detail)
	}

	local := testProvenance(MilestoneM11, BillingLocal)
	rounds := testRounds(local, 0, 0)
	for index := range rounds {
		rounds[index].Tasks = slices.DeleteFunc(rounds[index].Tasks, func(task TaskRun) bool { return task.Profile == ProfileEnclave })
	}
	requirePairedRejected(t, "shell-free partial preflight", local, rounds, "covers 21 tasks")

	requirePairedRejected(t, "seventh paired round", provenance, testExtendedPairedRounds(provenance, 300, 100, 7), "complete pairs")
	blankPin := provenance
	blankPin.FixtureVersion = ""
	requirePairedRejected(t, "missing independent fixture pin", blankPin, testRounds(blankPin, 300, 100), "pins are required")
}

// Adds fresh synthetic runs by copying the first pair's fixture shape.
func testExtendedPairedRounds(provenance Provenance, guidedCharge uint64, leanCharge uint64, through int) []Round {
	rounds := testRounds(provenance, guidedCharge, leanCharge)
	runNumber := uint64(len(rounds) * len(rounds[0].Tasks))
	for number := 4; number <= through; number++ {
		for _, template := range rounds[:2] {
			round := template
			round.Number = number
			round.Tasks = slices.Clone(template.Tasks)
			for index := range round.Tasks {
				runNumber++
				binary.BigEndian.PutUint64(round.Tasks[index].RunId[8:], runNumber)
			}
			rounds = append(rounds, round)
		}
	}
	return rounds
}

// Marks the given synthetic checker outcomes as failed.
func failPairedTasks(tasks []TaskRun) {
	for index := range tasks {
		tasks[index].Checker = CheckerFail
	}
}

// Obtains the completed comparison used by the positive controls.
func mustComparePaired(t *testing.T, provenance Provenance, rounds []Round) PairedComparison {
	t.Helper()
	got, err := ComparePaired(provenance, rounds)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// Invalid input must leave every result field unavailable.
func requirePairedRejected(t *testing.T, name string, provenance Provenance, rounds []Round, detail string) {
	t.Helper()
	got, err := ComparePaired(provenance, rounds)
	if err == nil || !strings.Contains(err.Error(), detail) || got != (PairedComparison{}) {
		t.Errorf("%s: got %+v, %v, want rejection containing %q", name, got, err, detail)
	}
}
