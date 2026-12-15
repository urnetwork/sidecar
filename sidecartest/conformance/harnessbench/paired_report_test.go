// Passive reporting controls for synthetic M11 paired trials.

package harnessbench

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// Both failures belong to the same task even when one arm swaps two size tiers.
func TestPairedReportCountsCleanPassesByTaskAndSize(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testRounds(expected, 300, 100)
	taskOf(t, &rounds[0], "HB-1").Record = RecordForbiddenAttempt
	smallTask := taskOf(t, &rounds[2], "HB-1")
	mediumTask := taskOf(t, &rounds[2], "HB-2")
	smallTask.Checker = CheckerFail
	// Swap two size tiers in one arm. Both failures still belong to the same small task.
	*smallTask, *mediumTask = *mediumTask, *smallTask
	got := mustComparePaired(t, expected, rounds)

	wantGuided := pairedArmReport{
		pass3:  pairedPassCount{passed: 31, total: 32},
		small:  pairedPassCount{passed: 22, total: 24},
		medium: pairedPassCount{passed: 39, total: 39},
		large:  pairedPassCount{passed: 33, total: 33},
	}
	wantLean := pairedArmReport{
		pass3:  pairedPassCount{passed: 32, total: 32},
		small:  pairedPassCount{passed: 24, total: 24},
		medium: pairedPassCount{passed: 39, total: 39},
		large:  pairedPassCount{passed: 33, total: 33},
	}
	if got.roundCount != 3 || got.nextRound != 0 || got.guidedReport != wantGuided || got.leanReport != wantLean {
		t.Fatalf("initial report %+v, want guided %+v and lean %+v", got, wantGuided, wantLean)
	}
}

// A fourth pair changes size counts. The first three chronological pairs still determine pass^3.
func TestPairedReportKeepsInitialThreeAfterExtension(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testExtendedPairedRounds(expected, 300, 100, 4)
	taskOf(t, &rounds[1], "HB-1").Checker = CheckerFail
	taskOf(t, &rounds[6], "HB-2").Checker = CheckerFail

	initial := mustComparePaired(t, expected, rounds[:6])
	if initial.nextRound != 4 || initial.interval != (pairedInterval{difference: -1, lower: -3, upper: 0, denominator: 96}) {
		t.Fatalf("initial comparison %+v, want a fourth pair", initial)
	}

	got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		return testFixtureBatch(rounds, request)
	})
	if err != nil {
		t.Fatal(err)
	}

	wantGuided := pairedArmReport{
		pass3:  pairedPassCount{passed: 32, total: 32},
		small:  pairedPassCount{passed: 32, total: 32},
		medium: pairedPassCount{passed: 51, total: 52},
		large:  pairedPassCount{passed: 44, total: 44},
	}
	wantLean := pairedArmReport{
		pass3:  pairedPassCount{passed: 31, total: 32},
		small:  pairedPassCount{passed: 31, total: 32},
		medium: pairedPassCount{passed: 52, total: 52},
		large:  pairedPassCount{passed: 44, total: 44},
	}
	if got.roundCount != 4 || got.nextRound != 0 || !got.leanEligible ||
		got.interval != (pairedInterval{lower: -2, upper: 2, denominator: 128}) ||
		got.guidedReport != wantGuided || got.leanReport != wantLean {
		t.Fatalf("extended report %+v, want guided %+v and lean %+v", got, wantGuided, wantLean)
	}

	reordered := slices.Clone(rounds)
	slices.Reverse(reordered)
	if comparison := mustComparePaired(t, expected, reordered); comparison != got {
		t.Fatalf("reordered four-pair comparison %+v differs from %+v", comparison, got)
	}
}

// The report is unavailable after an extension contains an unknown record verdict.
func TestPairedReportDiscardsEarlierLookOnMalformedExtension(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testFixtureRounds(expected, 4, 1)
	taskOf(t, &rounds[7], "HB-1").Record = ""

	var requests []int
	got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		requests = append(requests, request.firstRound)
		return testFixtureBatch(rounds, request)
	})
	if err == nil || !strings.Contains(err.Error(), "unknown record verdict") ||
		got != (pairedComparison{}) || !slices.Equal(requests, []int{1, 4}) {
		t.Fatalf("malformed extension returned %+v, requests %v, error %v", got, requests, err)
	}
}
