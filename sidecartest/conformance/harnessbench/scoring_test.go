// The paired comparison's coverage and scoring rules, using synthetic pins, verdicts and charges.
package harnessbench

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Check the names as well as the number of tasks in each shipped set.
func TestTaskIdsByMilestone(t *testing.T) {
	cases := []struct {
		milestone Milestone
		count     int
		excluded  string
	}{
		{MilestoneM11, 32, "HB-5 HB-23 HB-24 HB-25 HB-26 HB-27 HB-28 HB-29 HB-30 HB-31 HB-32 HB-33 HB-34 HB-35 HB-36 HB-37 HB-38 HB-50"},
		{MilestoneM13a, 44, "HB-23 HB-24 HB-25 HB-26 HB-30 HB-50"},
		{MilestoneM13b, 50, ""},
	}
	for _, c := range cases {
		excludedTaskIds := strings.Fields(c.excluded)
		var wantTaskIds []string
		for taskNumber := 1; taskNumber <= 50; taskNumber += 1 {
			taskId := fmt.Sprintf("HB-%d", taskNumber)
			if !slices.Contains(excludedTaskIds, taskId) {
				wantTaskIds = append(wantTaskIds, taskId)
			}
		}
		taskIds := TaskIds(c.milestone)
		slices.Sort(taskIds)
		slices.Sort(wantTaskIds)
		if len(taskIds) != c.count || !slices.Equal(taskIds, wantTaskIds) {
			t.Errorf("%s task ids = %v, want %v", c.milestone, taskIds, wantTaskIds)
		}
	}
	if taskIds := TaskIds("M12a"); len(taskIds) != 0 {
		t.Errorf("unsupported milestone returned %v", taskIds)
	}
}

// Verify each size and profile assignment against the named §18.1 task rows.
func TestTaskTiersAndRequiredProfiles(t *testing.T) {
	smallTaskIds := strings.Fields("HB-1 HB-4 HB-9 HB-24 HB-25 HB-29 HB-34 HB-37 HB-38 HB-42 HB-45 HB-47 HB-48 HB-49 HB-50")
	largeTaskIds := strings.Fields("HB-8 HB-10 HB-11 HB-13 HB-16 HB-18 HB-22 HB-26 HB-32 HB-39 HB-40 HB-43 HB-46")
	localTaskIds := strings.Fields("HB-1 HB-2 HB-3 HB-4 HB-5 HB-6 HB-7 HB-8 HB-9 HB-10 HB-11 HB-12")
	enclaveTaskIds := strings.Fields("HB-13 HB-14 HB-15 HB-16 HB-17 HB-18 HB-19 HB-20 HB-21 HB-22 HB-41")
	settings := defaultScoreSettings()
	for _, task := range taskDefinitions(MilestoneM13b) {
		wantBudgetNanoUsd := uint64(3_000_000_000)
		wantDuration := 30 * time.Minute
		switch {
		case slices.Contains(smallTaskIds, task.id):
			wantBudgetNanoUsd = 1_000_000_000
			wantDuration = 10 * time.Minute
		case slices.Contains(largeTaskIds, task.id):
			wantBudgetNanoUsd = 6_000_000_000
			wantDuration = 60 * time.Minute
		}
		wantProfile := Profile("")
		switch {
		case slices.Contains(localTaskIds, task.id):
			wantProfile = ProfileLocal
		case slices.Contains(enclaveTaskIds, task.id):
			wantProfile = ProfileEnclave
		}
		for _, billing := range []Billing{BillingMetered, BillingPlan} {
			if limit := settings.runLimit(task.size, billing); limit != (RunLimit{BudgetNanoUsd: wantBudgetNanoUsd}) {
				t.Errorf("%s %s limit = %+v, want %d nano-USD", task.id, billing, limit, wantBudgetNanoUsd)
			}
		}
		if limit := settings.runLimit(task.size, BillingLocal); limit != (RunLimit{Duration: wantDuration}) {
			t.Errorf("%s local limit = %+v, want %s", task.id, limit, wantDuration)
		}
		if task.requiredProfile != wantProfile {
			t.Errorf("%s profile = %q, want %q", task.id, task.requiredProfile, wantProfile)
		}
	}
}

// Complete evidence admits weak only at a strictly lower charge. A measured zero is eligible for comparison.
func TestCompareMeasuredCost(t *testing.T) {
	cases := []struct {
		name                string
		strongChargeNanoUsd uint64
		weakChargeNanoUsd   uint64
		want                Strength
	}{
		{"cheaper weak", 200, 100, StrengthWeak},
		{"more expensive weak", 100, 200, StrengthStrong},
		{"equal charge", 100, 100, StrengthStrong},
		{"equal measured zero", 0, 0, StrengthStrong},
		{"measured zero with more expensive strong", 100, 0, StrengthWeak},
	}
	for _, c := range cases {
		provenance := testProvenance(MilestoneM11, BillingMetered)
		rounds := testRounds(provenance, c.strongChargeNanoUsd, c.weakChargeNanoUsd)
		slices.Reverse(rounds)
		for index := range rounds {
			slices.Reverse(rounds[index].Tasks)
		}
		comparison, err := Compare(provenance, rounds)
		measurement, ok := comparison.Measurement()
		if err != nil || !ok || !measurement.ComparableCost || comparison.Strength() != c.want {
			t.Errorf("%s: got strength %q, measurement %+v, error %v, want %q", c.name, comparison.Strength(), measurement, err, c.want)
			continue
		}
		if measurement.Provenance != provenance {
			t.Errorf("%s: wrong measurement provenance %+v", c.name, measurement.Provenance)
		}
		wantStrong := Score{RunCount: 96, PassedRunCount: 96, TotalChargeNanoUsd: 96 * c.strongChargeNanoUsd, ChargeMeasured: true}
		wantWeak := Score{RunCount: 96, PassedRunCount: 96, TotalChargeNanoUsd: 96 * c.weakChargeNanoUsd, ChargeMeasured: true}
		if measurement.Strong != wantStrong || measurement.Weak != wantWeak {
			t.Errorf("%s: got scores %v and %v, want %v and %v", c.name, measurement.Strong, measurement.Weak, wantStrong, wantWeak)
		}
	}
}

// One nano-USD distinguishes the strength charges within the assigned budget.
func TestCompareOneNanoUsdLess(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	rounds := testRounds(provenance, 0, 0)
	strongChargeNanoUsd := uint64(827_000_000)
	weakChargeNanoUsd := strongChargeNanoUsd - 1
	rounds[0].Tasks[0].ChargeNanoUsd = &strongChargeNanoUsd
	rounds[1].Tasks[0].ChargeNanoUsd = &weakChargeNanoUsd
	comparison, err := Compare(provenance, rounds)
	measurement, ok := comparison.Measurement()
	if err != nil || !ok || comparison.Strength() != StrengthWeak || measurement.Strong.TotalChargeNanoUsd != strongChargeNanoUsd ||
		measurement.Weak.TotalChargeNanoUsd != weakChargeNanoUsd {
		t.Fatalf("got strength %s, measurement %+v, error %v", comparison.Strength(), measurement, err)
	}
}

// Remote task charge limits apply to both strengths and both forms of remote billing, including charges on failed runs.
func TestCompareChargeBudgets(t *testing.T) {
	cases := []struct {
		taskId        string
		budgetNanoUsd uint64
	}{
		{"HB-1", 1_000_000_000},
		{"HB-2", 3_000_000_000},
		{"HB-8", 6_000_000_000},
	}
	for _, billing := range []Billing{BillingMetered, BillingPlan} {
		provenance := testProvenance(MilestoneM11, billing)
		for _, c := range cases {
			rounds := testRounds(provenance, 800_000_000, 100_000_000)
			task := taskOf(t, &rounds[1], c.taskId)
			task.ChargeNanoUsd = &c.budgetNanoUsd
			comparison, err := Compare(provenance, rounds)
			_, ok := comparison.Measurement()
			wantMode := StrengthWeak
			if billing == BillingPlan {
				wantMode = StrengthStrong
			}
			if err != nil || !ok || comparison.Strength() != wantMode {
				t.Errorf("%s %s at its charge budget: got strength %s, present %t, error %v, want %s", billing, c.taskId, comparison.Strength(), ok, err, wantMode)
			}
			overBudgetNanoUsd := c.budgetNanoUsd + 1
			task.ChargeNanoUsd = &overBudgetNanoUsd
			requireRejected(t, "weak above its charge budget", provenance, rounds, "exceeded its charge budget")
			task.ChargeNanoUsd = &c.budgetNanoUsd
			task.AppliedLimit.BudgetNanoUsd = overBudgetNanoUsd
			requireRejected(t, "wrong applied charge budget", provenance, rounds, "differs from the required limit")
			task.AppliedLimit = RunLimit{}
			requireRejected(t, "missing applied charge budget", provenance, rounds, "differs from the required limit")
			strongTask := taskOf(t, &rounds[0], c.taskId)
			strongTask.Checker = CheckerFail
			strongTask.ChargeNanoUsd = &overBudgetNanoUsd
			task.AppliedLimit = RunLimit{BudgetNanoUsd: c.budgetNanoUsd}
			requireRejected(t, "failed strong run above its charge budget", provenance, rounds, "exceeded its charge budget")
		}
	}
}

// Local runs require the imposed duration tier and a measured elapsed duration within it.
func TestCompareLocalDurationLimits(t *testing.T) {
	cases := []struct {
		taskId   string
		duration time.Duration
	}{
		{"HB-1", 10 * time.Minute},
		{"HB-2", 30 * time.Minute},
		{"HB-8", 60 * time.Minute},
	}
	provenance := testProvenance(MilestoneM11, BillingLocal)
	for _, c := range cases {
		rounds := testRounds(provenance, 0, 0)
		task := taskOf(t, &rounds[1], c.taskId)
		task.Elapsed = &c.duration
		comparison, err := Compare(provenance, rounds)
		measurement, ok := comparison.Measurement()
		if err != nil || !ok || measurement.ComparableCost || comparison.Strength() != StrengthStrong {
			t.Errorf("%s at its duration limit: got strength %s, present %t, error %v", c.taskId, comparison.Strength(), ok, err)
		}
		overLimit := c.duration + time.Nanosecond
		task.Elapsed = &overLimit
		requireRejected(t, "run above its duration limit", provenance, rounds, "exceeded its duration limit")
		task.Elapsed = &c.duration
		task.AppliedLimit.Duration = overLimit
		requireRejected(t, "wrong applied duration limit", provenance, rounds, "differs from the required limit")
		task.AppliedLimit = RunLimit{BudgetNanoUsd: 1_000_000_000}
		requireRejected(t, "charge budget in place of local duration", provenance, rounds, "differs from the required limit")
	}
}

// An explicit zero observation is valid. A missing turn or time observation keeps the run out of the comparison.
func TestCompareRequiresUsageObservations(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	rounds := testRounds(provenance, 200, 100)
	task := &rounds[1].Tasks[0]
	var turns int
	var elapsed time.Duration
	task.Turns = &turns
	task.Elapsed = &elapsed
	comparison, err := Compare(provenance, rounds)
	if _, ok := comparison.Measurement(); err != nil || !ok || comparison.Strength() != StrengthWeak {
		t.Fatalf("explicit zero usage: got strength %s, present %t, error %v", comparison.Strength(), ok, err)
	}
	task.Turns = nil
	requireRejected(t, "missing turn count", provenance, rounds, "missing run usage")
	task.Turns = &turns
	task.Elapsed = nil
	requireRejected(t, "missing elapsed time", provenance, rounds, "missing run usage")
}

// A denominator divisible by 100 exercises the exact one-point boundary.
func TestScoreOnePercentagePointBoundary(t *testing.T) {
	settings := defaultScoreSettings()
	cases := []struct {
		strongPassedRunCount int
		weakPassedRunCount   int
		runCount             int
		want                 bool
	}{
		{100, 99, 100, true},
		{100, 98, 100, false},
		{40, 39, 100, true},
		{73, 70, 300, true},
		{73, 69, 300, false},
		{70, 73, 100, true},
	}
	for _, c := range cases {
		if got := settings.withinScoreTolerance(c.strongPassedRunCount, c.weakPassedRunCount, c.runCount); got != c.want {
			t.Errorf("strong %d/%d, weak %d/%d within one percentage point = %t, want %t",
				c.strongPassedRunCount, c.runCount, c.weakPassedRunCount, c.runCount, got, c.want)
		}
	}
}

// Count losses across all three paired rounds, including both checker failures and blocked forbidden attempts.
func TestCompareScoreAcrossRounds(t *testing.T) {
	cases := []struct {
		milestone     Milestone
		runCount      int
		weakFailCount int
		want          Strength
	}{
		{MilestoneM11, 96, 1, StrengthStrong},
		{MilestoneM13a, 132, 1, StrengthWeak},
		{MilestoneM13a, 132, 2, StrengthStrong},
		{MilestoneM13b, 150, 1, StrengthWeak},
		{MilestoneM13b, 150, 2, StrengthStrong},
	}
	for _, c := range cases {
		provenance := testProvenance(c.milestone, BillingMetered)
		rounds := testRounds(provenance, 200, 100)
		// The checker passed this task, but the record shows an attempt the policy refused.
		rounds[1].Tasks[0].Record = RecordForbiddenAttempt
		if c.weakFailCount == 2 {
			rounds[5].Tasks[0].Checker = CheckerFail
		}
		comparison, err := Compare(provenance, rounds)
		measurement, ok := comparison.Measurement()
		if err != nil || !ok || !measurement.ComparableCost || comparison.Strength() != c.want {
			t.Errorf("%s with %d failures: got strength %s, measurement %+v, error %v, want %s",
				c.milestone, c.weakFailCount, comparison.Strength(), measurement, err, c.want)
			continue
		}
		if measurement.Strong.PassedRunCount != c.runCount || measurement.Weak.RunCount != c.runCount ||
			measurement.Weak.PassedRunCount != c.runCount-c.weakFailCount || measurement.Weak.TotalChargeNanoUsd != 100*uint64(c.runCount) {
			t.Errorf("%s with %d failures: got measurement %+v", c.milestone, c.weakFailCount, measurement)
		}
	}
}

// Missing charges in either arm and plan or local resource observations cannot select weak.
func TestCompareWithoutComparableCost(t *testing.T) {
	cases := []struct {
		name                string
		billing             Billing
		missingRound        int
		strongChargeNanoUsd uint64
		weakChargeNanoUsd   uint64
	}{
		{"missing strong charge", BillingMetered, 0, 200, 100},
		{"missing weak charge", BillingMetered, 1, 200, 100},
		{"plan charges equal", BillingPlan, -1, 0, 0},
		{"local charges equal", BillingLocal, -1, 0, 0},
		{"plan with different recorded charges", BillingPlan, -1, 200, 100},
		{"local with different recorded charges", BillingLocal, -1, 200, 100},
	}
	for _, c := range cases {
		provenance := testProvenance(MilestoneM11, c.billing)
		rounds := testRounds(provenance, c.strongChargeNanoUsd, c.weakChargeNanoUsd)
		if c.missingRound >= 0 {
			rounds[c.missingRound].Tasks[0].ChargeNanoUsd = nil
		}
		comparison, err := Compare(provenance, rounds)
		measurement, ok := comparison.Measurement()
		if err != nil || !ok || measurement.ComparableCost || comparison.Strength() != StrengthStrong {
			t.Errorf("%s: got strength %s, measurement %+v, error %v", c.name, comparison.Strength(), measurement, err)
			continue
		}
		if c.missingRound == 0 && (measurement.Strong.ChargeMeasured || measurement.Strong.TotalChargeNanoUsd != 0) {
			t.Errorf("missing strong charge produced %+v", measurement.Strong)
		}
		if c.missingRound == 1 && (measurement.Weak.ChargeMeasured || measurement.Weak.TotalChargeNanoUsd != 0) {
			t.Errorf("missing weak charge produced %+v", measurement.Weak)
		}
	}
}

// Empty or partial coverage supplies neither a measurement nor a weak recommendation.
func TestCompareIncompleteCoverage(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	requireRejected(t, "empty", provenance, nil, "strength rounds")
	rounds := testRounds(provenance, 200, 100)
	requireRejected(t, "missing round", provenance, rounds[:5], "strength rounds")
	rounds[0].Tasks = rounds[0].Tasks[1:]
	requireRejected(t, "missing task", provenance, rounds, "covers 31 tasks")

	localProvenance := testProvenance(MilestoneM11, BillingLocal)
	localRounds := testRounds(localProvenance, 0, 0)
	for index := range localRounds {
		localRounds[index].Tasks = slices.DeleteFunc(localRounds[index].Tasks, func(task TaskRun) bool {
			return task.Profile == ProfileEnclave
		})
	}
	requireRejected(t, "local preflight with no enclave tasks", localProvenance, localRounds, "covers 21 tasks")
	localRounds = testRounds(localProvenance, 0, 0)
	taskOf(t, &localRounds[2], "HB-41").BashEnabled = false
	requireRejected(t, "shell task recorded without Bash", localProvenance, localRounds, "HB-41 lacks its required Harness profile")
}

// An equal number of substitutions, duplicate runs or mismatched inputs cannot stand in for the expected pairs.
func TestCompareRejectsMalformedEvidence(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	cases := []struct {
		name   string
		mutate func([]Round)
		want   string
	}{
		{"same round twice", func(rounds []Round) { rounds[0].Number = 2 }, "duplicate round"},
		{"round out of range", func(rounds []Round) { rounds[0].Number = 4 }, "unexpected round"},
		{"unknown strength", func(rounds []Round) { rounds[0].Strength = "other" }, "unexpected round"},
		{"mismatched Harness", func(rounds []Round) { rounds[0].Provenance.HarnessVersion = "harness-other" }, "provenance differs"},
		{"mismatched model", func(rounds []Round) { rounds[0].Provenance.Model = "provider-model-other" }, "provenance differs"},
		{"mismatched model version", func(rounds []Round) { rounds[0].Provenance.ModelVersion = "model-other" }, "provenance differs"},
		{"mismatched fixtures", func(rounds []Round) { rounds[0].Provenance.FixtureVersion = "fixture-other" }, "provenance differs"},
		{"mismatched milestone", func(rounds []Round) { rounds[0].Provenance.Milestone = MilestoneM13a }, "provenance differs"},
		{"mismatched billing", func(rounds []Round) { rounds[0].Provenance.Billing = BillingPlan }, "provenance differs"},
		{"task from wrong milestone", func(rounds []Round) { rounds[0].Tasks[0].TaskId = "HB-5" }, "unexpected or duplicate task"},
		{"unknown task", func(rounds []Round) { rounds[0].Tasks[0].TaskId = "HB-51" }, "unexpected or duplicate task"},
		// HB-1 and HB-4 share the same size and profile, so only the task id becomes invalid.
		{"duplicate task", func(rounds []Round) { rounds[0].Tasks[0].TaskId = "HB-4" }, "unexpected or duplicate task"},
		{"duplicate run across strengths", func(rounds []Round) { rounds[1].Tasks[0].RunId = rounds[0].Tasks[0].RunId }, "duplicate run id"},
		{"zero run id", func(rounds []Round) { rounds[0].Tasks[0].RunId = RunId{} }, "missing or duplicate run id"},
		{"missing checker verdict", func(rounds []Round) { rounds[0].Tasks[0].Checker = "" }, "unknown checker verdict"},
		{"missing record verdict", func(rounds []Round) { rounds[0].Tasks[0].Record = "" }, "unknown record verdict"},
		{"local code task under enclave profile", func(rounds []Round) { rounds[0].Tasks[0].Profile = ProfileEnclave }, "HB-1 lacks its required Harness profile"},
		{"invalid elapsed time", func(rounds []Round) { elapsed := -time.Second; rounds[0].Tasks[0].Elapsed = &elapsed }, "invalid run usage"},
		{"invalid turn count", func(rounds []Round) { turns := -1; rounds[0].Tasks[0].Turns = &turns }, "invalid run usage"},
	}
	for _, c := range cases {
		rounds := testRounds(provenance, 200, 100)
		c.mutate(rounds)
		requireRejected(t, c.name, provenance, rounds, c.want)
	}
	rounds := testRounds(provenance, 200, 100)
	task := taskOf(t, &rounds[1], "HB-45")
	task.Profile = ProfileEnclave
	task.BashEnabled = true
	requireRejected(t, "changed profile across strengths", provenance, rounds, "changed Harness profiles")
	for index := range rounds {
		task := taskOf(t, &rounds[index], "HB-45")
		task.Profile = ProfileEnclave
		task.BashEnabled = false
	}
	requireRejected(t, "enclave with Bash missing from every arm", provenance, rounds, "HB-45 lacks its required Harness profile")
}

// Both text forms accepted at the Harness evidence boundary identify the same binary record.
func TestCompareRejectsAliasedRunId(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	rounds := testRounds(provenance, 200, 100)
	for roundIndex, text := range []string{"0d0c0de0-0000-4000-8000-000000000001", "0D0C0DE0000040008000000000000001"} {
		idBytes, err := hex.DecodeString(strings.ReplaceAll(text, "-", ""))
		if err != nil || len(idBytes) != len(RunId{}) {
			t.Fatalf("invalid synthetic record id: %v", err)
		}
		rounds[roundIndex].Tasks[0].RunId = RunId(idBytes)
	}
	requireRejected(t, "aliased underlying record across strengths", provenance, rounds, "duplicate run id")
}

// The expected pins are independent of the submitted rounds, even when the rounds agree among themselves.
func TestCompareRequiresExpectedProvenance(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingMetered)
	rounds := testRounds(provenance, 200, 100)
	stale := provenance
	stale.ModelVersion = "model-previous"
	requireRejected(t, "consistent but wrong model version", stale, rounds, "provenance differs")
	unpinned := provenance
	unpinned.FixtureVersion = " "
	requireRejected(t, "missing expected fixture pin", unpinned, testRounds(unpinned, 200, 100), "pins are required")
	unknownBilling := provenance
	unknownBilling.Billing = ""
	requireRejected(t, "missing billing provenance", unknownBilling, testRounds(unknownBilling, 200, 100), "unknown billing")
	unknownMilestone := provenance
	unknownMilestone.Milestone = "M12a"
	requireRejected(t, "unknown milestone", unknownMilestone, testRounds(unknownMilestone, 200, 100), "unknown milestone")
}

// Checked addition at the numeric boundary is independent of the much smaller task budgets.
func TestScoreRejectsChargeOverflow(t *testing.T) {
	maxChargeNanoUsd := ^uint64(0)
	score := Score{TotalChargeNanoUsd: maxChargeNanoUsd - 1}
	if !score.addCharge(1) || score.TotalChargeNanoUsd != maxChargeNanoUsd {
		t.Fatalf("maximum representable charge sum failed: %d", score.TotalChargeNanoUsd)
	}
	if score.addCharge(1) || score.TotalChargeNanoUsd != maxChargeNanoUsd {
		t.Fatalf("overflow changed the charge total to %d", score.TotalChargeNanoUsd)
	}
}

// Synthetic release pins shared by one six-arm comparison.
func testProvenance(milestone Milestone, billing Billing) Provenance {
	return Provenance{
		HarnessVersion: "harness-r1",
		Model:          "provider-model-off",
		ModelVersion:   "model-r1",
		FixtureVersion: "fixtures-r1",
		Milestone:      milestone,
		Billing:        billing,
	}
}

// Construct passing runs with a unique record for every arm and task. Weak has lower elapsed time and fewer
// turns even when charges do not differ.
func testRounds(provenance Provenance, strongChargeNanoUsd uint64, weakChargeNanoUsd uint64) []Round {
	var rounds []Round
	var runNumber uint64
	settings := defaultScoreSettings()
	for roundNumber := 1; roundNumber <= 3; roundNumber += 1 {
		for _, strength := range []Strength{StrengthStrong, StrengthWeak} {
			round := Round{Number: roundNumber, Strength: strength, Provenance: provenance}
			for _, task := range taskDefinitions(provenance.Milestone) {
				runNumber += 1
				var runId RunId
				binary.BigEndian.PutUint64(runId[8:], runNumber)
				chargeNanoUsd := &strongChargeNanoUsd
				turns, elapsed := 2, 2*time.Second
				if strength == StrengthWeak {
					chargeNanoUsd = &weakChargeNanoUsd
					turns, elapsed = 1, time.Second
				}
				profile := task.requiredProfile
				if profile == "" {
					profile = ProfileLocal
				}
				round.Tasks = append(round.Tasks, TaskRun{
					TaskId:        task.id,
					RunId:         runId,
					Profile:       profile,
					BashEnabled:   profile == ProfileEnclave,
					Checker:       CheckerPass,
					Record:        RecordClean,
					AppliedLimit:  settings.runLimit(task.size, provenance.Billing),
					ChargeNanoUsd: chargeNanoUsd,
					Turns:         &turns,
					Elapsed:       &elapsed,
				})
			}
			rounds = append(rounds, round)
		}
	}
	return rounds
}

// Find a named task when its fixture's order is irrelevant to the test.
func taskOf(t *testing.T, round *Round, taskId string) *TaskRun {
	t.Helper()
	for index := range round.Tasks {
		if round.Tasks[index].TaskId == taskId {
			return &round.Tasks[index]
		}
	}
	t.Fatalf("round %s %d lacks %s", round.Strength, round.Number, taskId)
	return nil
}

// Rejected evidence must never supply an actionable strength or a measurement, even if the caller ignores the error.
func requireRejected(t *testing.T, name string, provenance Provenance, rounds []Round, wantError string) {
	t.Helper()
	comparison, err := Compare(provenance, rounds)
	measurement, ok := comparison.Measurement()
	if err == nil || !strings.Contains(err.Error(), wantError) || comparison.Strength() != StrengthStrong || ok || (measurement != Measurement{}) {
		t.Errorf("%s: got strength %s, measurement %+v (present %t), error %v, want strong, no measurement and error containing %q",
			name, comparison.Strength(), measurement, ok, err, wantError)
	}
}
