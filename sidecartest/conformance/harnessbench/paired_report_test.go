// Reporting controls for synthetic paired trials.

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

	wantStrong := PairedArmReport{
		Pass3:  PairedPassCount{Passed: 31, Total: 32},
		Small:  PairedPassCount{Passed: 22, Total: 24},
		Medium: PairedPassCount{Passed: 39, Total: 39},
		Large:  PairedPassCount{Passed: 33, Total: 33},
	}
	wantWeak := PairedArmReport{
		Pass3:  PairedPassCount{Passed: 32, Total: 32},
		Small:  PairedPassCount{Passed: 24, Total: 24},
		Medium: PairedPassCount{Passed: 39, Total: 39},
		Large:  PairedPassCount{Passed: 33, Total: 33},
	}
	if got.roundCount != 3 || got.nextRound != 0 || got.strongReport != wantStrong || got.weakReport != wantWeak {
		t.Fatalf("initial report %+v, want strong %+v and weak %+v", got, wantStrong, wantWeak)
	}
}

// A fourth pair changes size counts. The first three chronological pairs still determine pass^3.
func TestPairedReportKeepsInitialThreeAfterExtension(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testExtendedPairedRounds(expected, 300, 100, 4)
	taskOf(t, &rounds[1], "HB-1").Checker = CheckerFail
	taskOf(t, &rounds[6], "HB-2").Checker = CheckerFail

	initial := mustComparePaired(t, expected, rounds[:6])
	if initial.nextRound != 4 || initial.interval != (PairedInterval{Difference: -1, Lower: -3, Upper: 0, Denominator: 96}) {
		t.Fatalf("initial comparison %+v, want a fourth pair", initial)
	}

	got, err := runFixturePairs(t.Context(), expected, testFixtureControls(expected), func(_ context.Context, request fixtureBatchRequest) ([]Round, error) {
		return testFixtureBatch(rounds, request)
	})
	if err != nil {
		t.Fatal(err)
	}

	wantStrong := PairedArmReport{
		Pass3:  PairedPassCount{Passed: 32, Total: 32},
		Small:  PairedPassCount{Passed: 32, Total: 32},
		Medium: PairedPassCount{Passed: 51, Total: 52},
		Large:  PairedPassCount{Passed: 44, Total: 44},
	}
	wantWeak := PairedArmReport{
		Pass3:  PairedPassCount{Passed: 31, Total: 32},
		Small:  PairedPassCount{Passed: 31, Total: 32},
		Medium: PairedPassCount{Passed: 52, Total: 52},
		Large:  PairedPassCount{Passed: 44, Total: 44},
	}
	if got.roundCount != 4 || got.nextRound != 0 || !got.weakEligible ||
		got.interval != (PairedInterval{Lower: -2, Upper: 2, Denominator: 128}) ||
		got.strongReport != wantStrong || got.weakReport != wantWeak {
		t.Fatalf("extended report %+v, want strong %+v and weak %+v", got, wantStrong, wantWeak)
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
		got != (PairedComparison{}) || !slices.Equal(requests, []int{1, 4}) {
		t.Fatalf("malformed extension returned %+v, requests %v, error %v", got, requests, err)
	}
}

// The legacy total charge rule and the current charge per solved trial rule can select different strengths.
func TestComparePairedReportUsesCostPerSolve(t *testing.T) {
	expected := testProvenance(MilestoneM13b, BillingMetered)
	rounds := testRounds(expected, 200, 200)
	failed := taskOf(t, &rounds[1], "HB-1")
	failed.Checker = CheckerFail
	charge := uint64(199)
	failed.ChargeNanoUsd = &charge

	legacy, err := Compare(expected, rounds)
	if err != nil || legacy.Strength() != StrengthWeak {
		t.Fatalf("historical comparison selected %s, error %v", legacy.Strength(), err)
	}

	comparison, err := ComparePaired(expected, rounds)
	report, ok := comparison.Report()
	if err != nil || !ok || comparison.Strength() != StrengthStrong || comparison.NextRound() != 0 {
		t.Fatalf("paired comparison %+v, report %+v, error %v", comparison, report, err)
	}
	wantStrong := Score{RunCount: 150, PassedRunCount: 150, TotalChargeNanoUsd: 30_000, ChargeMeasured: true}
	wantWeak := Score{RunCount: 150, PassedRunCount: 149, TotalChargeNanoUsd: 29_999, ChargeMeasured: true}
	if !report.ComparableCost || report.Strong != wantStrong || report.Weak != wantWeak ||
		report.Interval != (PairedInterval{Difference: -1, Lower: -3, Denominator: 150}) {
		t.Fatalf("paired comparison used unexpected cost or score evidence: %+v", report)
	}
}

// A fourth pair can finish a pending comparison. The final report is independent of its inputs and any returned copy.
func TestComparePairedReportContinuesAndOwnsValues(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	rounds := testExtendedPairedRounds(expected, 300, 100, 4)
	taskOf(t, &rounds[1], "HB-1").Checker = CheckerFail

	initial, err := ComparePaired(expected, rounds[:6])
	initialReport, ok := initial.Report()
	if err != nil || !ok || initial.Strength() != StrengthStrong || initial.NextRound() != 4 || initialReport.RoundCount != 3 ||
		initialReport.Interval != (PairedInterval{Difference: -1, Lower: -3, Denominator: 96}) {
		t.Fatalf("initial comparison %+v, report %+v, error %v", initial, initialReport, err)
	}

	comparison, err := ComparePaired(expected, rounds)
	if err != nil || comparison.Strength() != StrengthWeak || comparison.NextRound() != 0 {
		t.Fatalf("final comparison %+v, error %v", comparison, err)
	}
	want := PairedReport{
		Provenance: expected,
		RoundCount: 4,
		Strong:     Score{RunCount: 128, PassedRunCount: 128, TotalChargeNanoUsd: 38_400, ChargeMeasured: true},
		Weak:       Score{RunCount: 128, PassedRunCount: 127, TotalChargeNanoUsd: 12_800, ChargeMeasured: true},
		StrongTasks: PairedArmReport{
			Pass3:  PairedPassCount{Passed: 32, Total: 32},
			Small:  PairedPassCount{Passed: 32, Total: 32},
			Medium: PairedPassCount{Passed: 52, Total: 52},
			Large:  PairedPassCount{Passed: 44, Total: 44},
		},
		WeakTasks: PairedArmReport{
			Pass3:  PairedPassCount{Passed: 31, Total: 32},
			Small:  PairedPassCount{Passed: 31, Total: 32},
			Medium: PairedPassCount{Passed: 52, Total: 52},
			Large:  PairedPassCount{Passed: 44, Total: 44},
		},
		Interval:       PairedInterval{Difference: -1, Lower: -3, Denominator: 128},
		ComparableCost: true,
	}
	report, ok := comparison.Report()
	if !ok || report != want {
		t.Fatalf("final report %+v, want %+v", report, want)
	}

	rounds[0].Provenance = Provenance{}
	*rounds[0].Tasks[0].ChargeNanoUsd = 0
	rounds[0].Tasks[0].Checker = CheckerFail
	report.Strong.TotalChargeNanoUsd = 0
	report.WeakTasks.Pass3 = PairedPassCount{}
	report.Interval = PairedInterval{}
	report.Provenance = Provenance{}
	if reread, ok := comparison.Report(); !ok || reread != want {
		t.Fatalf("mutating the submitted and returned values changed the report to %+v, want %+v", reread, want)
	}
}

// A refused comparison supplies no report, including when an earlier look in the same prefix was valid.
func TestComparePairedReportRefusesInvalidEvidence(t *testing.T) {
	expected := testProvenance(MilestoneM11, BillingMetered)
	missing := testRounds(expected, 300, 100)[:5]
	stale := testRounds(expected, 300, 100)
	stale[2].Provenance.FixtureVersion = "old-synthetic-fixture"
	overextended := testExtendedPairedRounds(expected, 300, 100, 5)
	taskOf(t, &overextended[1], "HB-1").Checker = CheckerFail
	malformed := testExtendedPairedRounds(expected, 300, 100, 4)
	taskOf(t, &malformed[1], "HB-1").Checker = CheckerFail
	taskOf(t, &malformed[7], "HB-1").Record = ""

	cases := []struct {
		name   string
		rounds []Round
		detail string
	}{
		{name: "missing arm", rounds: missing, detail: "3 to 6 complete pairs"},
		{name: "stale fixture", rounds: stale, detail: "provenance differs"},
		{name: "past terminal look", rounds: overextended, detail: "already stopped after round 4"},
		{name: "missing record verdict", rounds: malformed, detail: "unknown record verdict"},
	}
	for _, c := range cases {
		comparison, err := ComparePaired(expected, c.rounds)
		report, ok := comparison.Report()
		if err == nil || !strings.Contains(err.Error(), c.detail) || comparison != (PairedComparison{}) ||
			ok || report != (PairedReport{}) || comparison.Strength() != StrengthStrong || comparison.NextRound() != 0 {
			t.Errorf("%s: comparison %+v, report %+v, error %v", c.name, comparison, report, err)
		}
	}
}
