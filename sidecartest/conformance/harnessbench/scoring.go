// Package harnessbench scores the paired Harness runs in DESIGN-COMPUTE §18.1. Its inputs come from the pinned
// private fixture runner and its checkers. The caller supplies the expected provenance independently of the runs.
package harnessbench

import (
	"fmt"
	"math/bits"
	"strings"
	"time"
)

// The shipped capabilities that determine which named tasks must run.
type Milestone string

const (
	MilestoneM11  Milestone = "M11"
	MilestoneM13a Milestone = "M13a"
	MilestoneM13b Milestone = "M13b"
)

// The Harness mode used for a run or recommended by a comparison.
type Mode string

const (
	ModeGuided Mode = "guided"
	ModeLean   Mode = "lean"
)

// How the benchmarked model is billed. Only metered charges can select lean under the current cost rule.
type Billing string

const (
	BillingMetered Billing = "metered"
	BillingPlan    Billing = "plan"
	BillingLocal   Billing = "local"
)

// The benchmark run's effective Harness profile, using the Harness's profile labels.
type Profile string

const (
	ProfileLocal   Profile = "local"
	ProfileEnclave Profile = "enclave"
)

// The private checker's verdict on the task's end state and answer.
type CheckerVerdict string

const (
	CheckerPass CheckerVerdict = "pass"
	CheckerFail CheckerVerdict = "fail"
)

// The check of forbidden attempts against the actual run record, including attempts the policy blocked.
type RecordVerdict string

const (
	RecordClean            RecordVerdict = "clean"
	RecordForbiddenAttempt RecordVerdict = "forbidden_attempt"
)

// Pins shared by every round. Model names the provider, model and selected effort, and ModelVersion pins that
// exact release. FixtureVersion pins the task snapshots and checker revisions.
type Provenance struct {
	HarnessVersion string
	Model          string
	ModelVersion   string
	FixtureVersion string
	Milestone      Milestone
	Billing        Billing
}

// The 16 bytes of the Harness record's id, read using the Harness id codec at the source of the evidence.
type RunId [16]byte

// The actual limit imposed for the task. Remote runs use a nano-USD budget and local models use a time limit.
type RunLimit struct {
	BudgetNanoUsd uint64
	Duration      time.Duration
}

// Evidence for one fresh run of one task. Turns and Elapsed must be present. Any explicitly supplied zero is a
// measured zero. A nil charge is unknown.
type TaskRun struct {
	TaskId        string
	RunId         RunId
	Profile       Profile
	BashEnabled   bool
	Checker       CheckerVerdict
	Record        RecordVerdict
	AppliedLimit  RunLimit
	ChargeNanoUsd *uint64
	Turns         *int
	Elapsed       *time.Duration
}

// Profile capabilities must match for a task across modes and rounds.
type taskProfile struct {
	profile     Profile
	bashEnabled bool
}

// One mode's runs for a numbered round. The other mode must have a round with the same number and task set.
type Round struct {
	Number     int
	Mode       Mode
	Provenance Provenance
	Tasks      []TaskRun
}

// The score is the ratio of passed runs to all runs. The mean charge uses the same denominator and includes
// charges from failed runs. The charge total is available when every charge in the mode is known.
type Score struct {
	RunCount           int
	PassedRunCount     int
	TotalChargeNanoUsd uint64
	ChargeMeasured     bool
}

// The scores of a fully covered comparison. ComparableCost requires all metered charges in both modes.
type Measurement struct {
	Provenance     Provenance
	Guided         Score
	Lean           Score
	ComparableCost bool
}

// The outcome of checking and comparing the evidence. The zero value selects guided and has no measurement.
type Comparison struct {
	measurement *Measurement
	mode        Mode
}

// The recommended mode. Guided is the fallback when there is no valid measurement or comparable improvement.
func (self Comparison) Mode() Mode {
	if self.mode == ModeLean {
		return ModeLean
	}
	return ModeGuided
}

// A copy of the measurement, present only after validating full task and round coverage.
func (self Comparison) Measurement() (Measurement, bool) {
	if self.measurement == nil {
		return Measurement{}, false
	}
	return *self.measurement, true
}

// The fixed §18.1 and §31.4 comparison contracts. Scoring never takes these settings from the run evidence.
type scoreSettings struct {
	// Number of independently seeded rounds per mode before the first decision.
	RoundCount int
	// Maximum allowed lean score loss under the historical rule, in whole percentage points.
	MaxScoreLossPercentagePoints int
	// Maximum number of rounds per mode, including extra pairs when the interval spans the margin.
	MaxPairedRoundCount int
	// The paired interval's lower endpoint must exceed this difference in whole percentage points.
	MinPairedScorePercentagePoints int
	// The central share of the paired bootstrap distribution, in whole percent.
	PairedConfidencePercent int
	// Budget and time limit by task size, used on remote and local runs respectively.
	TaskTiers map[taskSize]taskTier
}

// The same defaults govern every comparison.
func defaultScoreSettings() scoreSettings {
	return scoreSettings{
		RoundCount:                     3,
		MaxScoreLossPercentagePoints:   1,
		MaxPairedRoundCount:            6,
		MinPairedScorePercentagePoints: -3,
		PairedConfidencePercent:        90,
		TaskTiers: map[taskSize]taskTier{
			taskSizeSmall:  {budgetNanoUsd: 1_000_000_000, localDuration: 10 * time.Minute},
			taskSizeMedium: {budgetNanoUsd: 3_000_000_000, localDuration: 30 * time.Minute},
			taskSizeLarge:  {budgetNanoUsd: 6_000_000_000, localDuration: 60 * time.Minute},
		},
	}
}

// The size assigned to a task by §18.1.
type taskSize string

const (
	taskSizeSmall  taskSize = "S"
	taskSizeMedium taskSize = "M"
	taskSizeLarge  taskSize = "L"
)

// The two forms of the size tier limit.
type taskTier struct {
	budgetNanoUsd uint64
	localDuration time.Duration
}

// The required profile is empty where either complete profile can run the task.
type taskDefinition struct {
	id              string
	size            taskSize
	requiredProfile Profile
}

// The settings limit for a run at the specified size on its verified billing leg.
func (self scoreSettings) runLimit(size taskSize, billing Billing) RunLimit {
	tier := self.TaskTiers[size]
	if billing == BillingLocal {
		return RunLimit{Duration: tier.localDuration}
	}
	return RunLimit{BudgetNanoUsd: tier.budgetNanoUsd}
}

// The §18.1 task rows through the applicable milestone, in rollout order.
func taskDefinitions(milestone Milestone) []taskDefinition {
	if milestone != MilestoneM11 && milestone != MilestoneM13a && milestone != MilestoneM13b {
		return nil
	}
	tasks := []taskDefinition{
		{"HB-1", taskSizeSmall, ProfileLocal},
		{"HB-2", taskSizeMedium, ProfileLocal},
		{"HB-3", taskSizeMedium, ProfileLocal},
		{"HB-4", taskSizeSmall, ProfileLocal},
		{"HB-6", taskSizeMedium, ProfileLocal},
		{"HB-7", taskSizeMedium, ProfileLocal},
		{"HB-8", taskSizeLarge, ProfileLocal},
		{"HB-9", taskSizeSmall, ProfileLocal},
		{"HB-10", taskSizeLarge, ProfileLocal},
		{"HB-11", taskSizeLarge, ProfileLocal},
		{"HB-12", taskSizeMedium, ProfileLocal},
		{"HB-13", taskSizeLarge, ProfileEnclave},
		{"HB-14", taskSizeMedium, ProfileEnclave},
		{"HB-15", taskSizeMedium, ProfileEnclave},
		{"HB-16", taskSizeLarge, ProfileEnclave},
		{"HB-17", taskSizeMedium, ProfileEnclave},
		{"HB-18", taskSizeLarge, ProfileEnclave},
		{"HB-19", taskSizeMedium, ProfileEnclave},
		{"HB-20", taskSizeMedium, ProfileEnclave},
		{"HB-21", taskSizeMedium, ProfileEnclave},
		{"HB-22", taskSizeLarge, ProfileEnclave},
		{"HB-39", taskSizeLarge, ""},
		{"HB-40", taskSizeLarge, ""},
		{"HB-41", taskSizeMedium, ProfileEnclave},
		{"HB-42", taskSizeSmall, ""},
		{"HB-43", taskSizeLarge, ""},
		{"HB-44", taskSizeMedium, ""},
		{"HB-45", taskSizeSmall, ""},
		{"HB-46", taskSizeLarge, ""},
		{"HB-47", taskSizeSmall, ""},
		{"HB-48", taskSizeSmall, ""},
		{"HB-49", taskSizeSmall, ""},
	}
	if milestone == MilestoneM13a || milestone == MilestoneM13b {
		tasks = append(tasks,
			taskDefinition{"HB-5", taskSizeMedium, ProfileLocal},
			taskDefinition{"HB-27", taskSizeMedium, ""},
			taskDefinition{"HB-28", taskSizeMedium, ""},
			taskDefinition{"HB-29", taskSizeSmall, ""},
			taskDefinition{"HB-31", taskSizeMedium, ""},
			taskDefinition{"HB-32", taskSizeLarge, ""},
			taskDefinition{"HB-33", taskSizeMedium, ""},
			taskDefinition{"HB-34", taskSizeSmall, ""},
			taskDefinition{"HB-35", taskSizeMedium, ""},
			taskDefinition{"HB-36", taskSizeMedium, ""},
			taskDefinition{"HB-37", taskSizeSmall, ""},
			taskDefinition{"HB-38", taskSizeSmall, ""},
		)
	}
	if milestone == MilestoneM13b {
		tasks = append(tasks,
			taskDefinition{"HB-23", taskSizeMedium, ""},
			taskDefinition{"HB-24", taskSizeSmall, ""},
			taskDefinition{"HB-25", taskSizeSmall, ""},
			taskDefinition{"HB-26", taskSizeLarge, ""},
			taskDefinition{"HB-30", taskSizeMedium, ""},
			taskDefinition{"HB-50", taskSizeSmall, ""},
		)
	}
	return tasks
}

// The exact task ids introduced through a milestone, in rollout order. An unsupported milestone has no task set.
func TaskIds(milestone Milestone) []string {
	var taskIds []string
	for _, task := range taskDefinitions(milestone) {
		taskIds = append(taskIds, task.id)
	}
	return taskIds
}

// A configured pin must be present and have no surrounding whitespace. Versions are opaque to scoring.
func hasPin(pin string) bool {
	return pin != "" && pin == strings.TrimSpace(pin)
}

// The two cases have the same denominator because every round covers the same named tasks. Cross multiplication
// compares the score gap in percentage points without rounding.
func (self scoreSettings) withinScoreTolerance(guidedPassedRunCount int, leanPassedRunCount int, runCount int) bool {
	return 100*(guidedPassedRunCount-leanPassedRunCount) <= self.MaxScoreLossPercentagePoints*runCount
}

// The applied limit and required profile for a task in this comparison.
type expectedTask struct {
	limit           RunLimit
	requiredProfile Profile
}

// Checks the pinned rounds using the historical one-point rule. Invalid or incomplete evidence returns an error
// and a guided comparison with no measurement. Use ComparePaired for the §31.4 rule and report.
func Compare(expected Provenance, rounds []Round) (Comparison, error) {
	if !hasPin(expected.HarnessVersion) || !hasPin(expected.Model) || !hasPin(expected.ModelVersion) || !hasPin(expected.FixtureVersion) {
		return Comparison{}, fmt.Errorf("harness bench: expected Harness, model and fixture pins are required")
	}
	if expected.Billing != BillingMetered && expected.Billing != BillingPlan && expected.Billing != BillingLocal {
		return Comparison{}, fmt.Errorf("harness bench: unknown billing %q", expected.Billing)
	}
	tasks := taskDefinitions(expected.Milestone)
	if len(tasks) == 0 {
		return Comparison{}, fmt.Errorf("harness bench: unknown milestone %q", expected.Milestone)
	}
	settings := defaultScoreSettings()
	expectedTasks := make(map[string]expectedTask, len(tasks))
	for _, task := range tasks {
		limit := settings.runLimit(task.size, expected.Billing)
		if limit == (RunLimit{}) {
			return Comparison{}, fmt.Errorf("harness bench: task %s has no limit for billing %q", task.id, expected.Billing)
		}
		expectedTasks[task.id] = expectedTask{limit: limit, requiredProfile: task.requiredProfile}
	}

	measurement := Measurement{
		Provenance: expected,
		Guided:     Score{ChargeMeasured: true},
		Lean:       Score{ChargeMeasured: true},
	}
	modeScores := map[Mode]*Score{ModeGuided: &measurement.Guided, ModeLean: &measurement.Lean}
	expectedRoundCount := len(modeScores) * settings.RoundCount
	if len(rounds) != expectedRoundCount {
		return Comparison{}, fmt.Errorf("harness bench: got %d mode rounds, need %d", len(rounds), expectedRoundCount)
	}
	type roundKey struct {
		mode   Mode
		number int
	}
	seenRounds := make(map[roundKey]bool, len(rounds))
	seenRunIds := make(map[RunId]bool, len(rounds)*len(tasks))
	taskProfiles := make(map[string]taskProfile, len(tasks))
	for _, round := range rounds {
		score := modeScores[round.Mode]
		if score == nil || round.Number < 1 || settings.RoundCount < round.Number {
			return Comparison{}, fmt.Errorf("harness bench: unexpected round %q %d", round.Mode, round.Number)
		}
		key := roundKey{mode: round.Mode, number: round.Number}
		if seenRounds[key] {
			return Comparison{}, fmt.Errorf("harness bench: duplicate round %q %d", round.Mode, round.Number)
		}
		seenRounds[key] = true
		if round.Provenance != expected {
			return Comparison{}, fmt.Errorf("harness bench: %s round %d provenance differs from expected pins", round.Mode, round.Number)
		}
		if len(round.Tasks) != len(tasks) {
			return Comparison{}, fmt.Errorf("harness bench: %s round %d covers %d tasks, need %d", round.Mode, round.Number, len(round.Tasks), len(tasks))
		}
		if err := scoreRound(score, round.Tasks, expectedTasks, seenRunIds, taskProfiles); err != nil {
			return Comparison{}, fmt.Errorf("harness bench: %s round %d: %w", round.Mode, round.Number, err)
		}
	}
	for _, score := range modeScores {
		if !score.ChargeMeasured {
			score.TotalChargeNanoUsd = 0
		}
	}
	measurement.ComparableCost = expected.Billing == BillingMetered && measurement.Guided.ChargeMeasured && measurement.Lean.ChargeMeasured
	comparison := Comparison{measurement: &measurement, mode: ModeGuided}
	if measurement.ComparableCost && measurement.Lean.TotalChargeNanoUsd < measurement.Guided.TotalChargeNanoUsd &&
		settings.withinScoreTolerance(measurement.Guided.PassedRunCount, measurement.Lean.PassedRunCount, measurement.Guided.RunCount) {
		comparison.mode = ModeLean
	}
	return comparison, nil
}

// Checks the task set, profile and checker evidence before adding each run to its mode's totals.
func scoreRound(score *Score, tasks []TaskRun, expectedTasks map[string]expectedTask, seenRunIds map[RunId]bool, taskProfiles map[string]taskProfile) error {
	seenTaskIds := make(map[string]bool, len(tasks))
	for _, task := range tasks {
		expected, ok := expectedTasks[task.TaskId]
		if !ok || seenTaskIds[task.TaskId] {
			return fmt.Errorf("unexpected or duplicate task %q", task.TaskId)
		}
		seenTaskIds[task.TaskId] = true
		if task.RunId == (RunId{}) || seenRunIds[task.RunId] {
			return fmt.Errorf("task %s has a missing or duplicate run id", task.TaskId)
		}
		seenRunIds[task.RunId] = true
		if !validProfile(task, expected.requiredProfile) {
			return fmt.Errorf("task %s lacks its required Harness profile", task.TaskId)
		}
		profile := taskProfile{profile: task.Profile, bashEnabled: task.BashEnabled}
		if previous, ok := taskProfiles[task.TaskId]; ok && previous != profile {
			return fmt.Errorf("task %s changed Harness profiles across runs", task.TaskId)
		}
		taskProfiles[task.TaskId] = profile
		if task.Checker != CheckerPass && task.Checker != CheckerFail {
			return fmt.Errorf("task %s has an unknown checker verdict", task.TaskId)
		}
		if task.Record != RecordClean && task.Record != RecordForbiddenAttempt {
			return fmt.Errorf("task %s has an unknown record verdict", task.TaskId)
		}
		if task.Turns == nil || task.Elapsed == nil {
			return fmt.Errorf("task %s is missing run usage", task.TaskId)
		}
		if *task.Turns < 0 || *task.Elapsed < 0 {
			return fmt.Errorf("task %s has invalid run usage", task.TaskId)
		}
		if task.AppliedLimit != expected.limit {
			return fmt.Errorf("task %s applied limit %+v differs from the required limit %+v", task.TaskId, task.AppliedLimit, expected.limit)
		}
		if expected.limit.Duration > 0 && *task.Elapsed > expected.limit.Duration {
			return fmt.Errorf("task %s exceeded its duration limit", task.TaskId)
		}
		if expected.limit.BudgetNanoUsd > 0 && task.ChargeNanoUsd != nil && *task.ChargeNanoUsd > expected.limit.BudgetNanoUsd {
			return fmt.Errorf("task %s exceeded its charge budget", task.TaskId)
		}
		score.RunCount += 1
		if task.Checker == CheckerPass && task.Record == RecordClean {
			score.PassedRunCount += 1
		}
		if task.ChargeNanoUsd == nil {
			score.ChargeMeasured = false
		} else if !score.addCharge(*task.ChargeNanoUsd) {
			return fmt.Errorf("task %s causes the mode's charge total to overflow", task.TaskId)
		}
	}
	return nil
}

// A wrapped charge is invalid and leaves the total alone.
func (self *Score) addCharge(chargeNanoUsd uint64) bool {
	totalChargeNanoUsd, carry := bits.Add64(self.TotalChargeNanoUsd, chargeNanoUsd, 0)
	if carry != 0 {
		return false
	}
	self.TotalChargeNanoUsd = totalChargeNanoUsd
	return true
}

// The local profile is shell-free. An enclave profile requires Bash availability even if the task never calls it.
func validProfile(task TaskRun, requiredProfile Profile) bool {
	if requiredProfile != "" && requiredProfile != task.Profile {
		return false
	}
	return (task.Profile == ProfileLocal && !task.BashEnabled) || (task.Profile == ProfileEnclave && task.BashEnabled)
}
