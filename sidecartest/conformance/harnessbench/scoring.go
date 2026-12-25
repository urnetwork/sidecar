// Package harnessbench scores the paired Harness runs in DESIGN-COMPUTE §18.1. Its inputs come from the pinned
// fixture runner and its checkers. The caller supplies the expected provenance independently of the runs.
package harnessbench

import (
	"fmt"
	"math/bits"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The shipped capabilities that determine which named tasks must run.
type Milestone string

const (
	MilestoneM11  Milestone = "M11"
	MilestoneM13a Milestone = "M13a"
	MilestoneM13b Milestone = "M13b"
)

// The Harness strength used for a run or recommended by a comparison.
type Strength string

const (
	StrengthStrong Strength = "strong"
	StrengthWeak   Strength = "weak"
)

// How the benchmarked model is billed. Only metered charges can select weak under the current cost rule.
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

// Pin the model provider's serving separately from its model release. An old measurement with no
// serving pin must run again before comparison with a measurement that has one.
type ServingPin struct {
	Provider     string
	Quantization string
	Parser       string
}

// Pins shared by every round. Model names the provider, model and selected effort, and ModelVersion pins that
// exact release. FixtureVersion pins the task snapshots and checker revisions.
type Provenance struct {
	Serving        ServingPin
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
	// Whether the run opened each skill it could have, by the skill's name (§54.3): the release's area skills and those of
	// a teacher pack. Nil where nobody read the run's record for it, which counts as nothing known.
	Skills map[string]sidecar.SkillOpening
}

// Profile capabilities must match for a task across strengths and rounds.
type taskProfile struct {
	profile     Profile
	bashEnabled bool
}

// One strength's runs for a numbered round. The other strength must have a round with the same number and task set.
type Round struct {
	Number     int
	Strength   Strength
	Provenance Provenance
	Tasks      []TaskRun
}

// The score is the ratio of passed runs to all runs. The mean charge uses the same denominator and includes
// charges from failed runs. The charge total is available when every charge in the strength is known.
type Score struct {
	RunCount           int
	PassedRunCount     int
	TotalChargeNanoUsd uint64
	ChargeMeasured     bool
}

// The scores of a fully covered comparison. ComparableCost requires all metered charges at both strengths.
type Measurement struct {
	Provenance     Provenance
	Strong         Score
	Weak           Score
	ComparableCost bool
}

// The outcome of checking and comparing the evidence. The zero value selects strong and has no measurement.
type Comparison struct {
	measurement *Measurement
	strength    Strength
}

// The recommended strength. Strong is the fallback when there is no valid measurement or comparable improvement.
func (self Comparison) Strength() Strength {
	if self.strength == StrengthWeak {
		return StrengthWeak
	}
	return StrengthStrong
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
	// Shared by the release audit and any candidate that changes the weak prompt (§42.8).
	WeakPromptWordCount int
	// Number of independently seeded rounds per strength before the first decision.
	RoundCount int
	// Maximum allowed weak score loss under the historical rule, in whole percentage points.
	MaxScoreLossPercentagePoints int
	// Maximum number of rounds per strength, including extra pairs when the interval spans the margin.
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
		WeakPromptWordCount:            300,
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

// One named task row (tasks.go). The required profile is empty where either complete profile can run the task. An
// intent task (§33.12) is reported beside the scored tasks and never scored with them.
type taskDefinition struct {
	id              string
	size            taskSize
	from            Milestone
	requiredProfile Profile
	intent          bool
}

// The settings limit for a run at the specified size on its verified billing leg.
func (self scoreSettings) runLimit(size taskSize, billing Billing) RunLimit {
	tier := self.TaskTiers[size]
	if billing == BillingLocal {
		return RunLimit{Duration: tier.localDuration}
	}
	return RunLimit{BudgetNanoUsd: tier.budgetNanoUsd}
}

// The §18.1 scored task rows through the applicable milestone, in rollout order. An unsupported milestone has none.
func taskDefinitions(milestone Milestone) []taskDefinition {
	return tasksThrough(milestone, false)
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
func (self scoreSettings) withinScoreTolerance(strongPassedRunCount int, weakPassedRunCount int, runCount int) bool {
	return 100*(strongPassedRunCount-weakPassedRunCount) <= self.MaxScoreLossPercentagePoints*runCount
}

// The applied limit and required profile for a task in this comparison.
type expectedTask struct {
	limit           RunLimit
	requiredProfile Profile
}

// Checks the pinned rounds using the historical one-point rule. Invalid or incomplete evidence returns an error
// and a strong comparison with no measurement. Use ComparePaired for the §31.4 rule and report.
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

	strong, weak, err := scoreStrengthRounds(expected, expectedTasks, rounds)
	if err != nil {
		return Comparison{}, fmt.Errorf("harness bench: %w", err)
	}
	measurement := Measurement{Provenance: expected, Strong: strong, Weak: weak}
	measurement.ComparableCost = expected.Billing == BillingMetered && measurement.Strong.ChargeMeasured && measurement.Weak.ChargeMeasured
	comparison := Comparison{measurement: &measurement, strength: StrengthStrong}
	if measurement.ComparableCost && measurement.Weak.TotalChargeNanoUsd < measurement.Strong.TotalChargeNanoUsd &&
		settings.withinScoreTolerance(measurement.Strong.PassedRunCount, measurement.Weak.PassedRunCount, measurement.Strong.RunCount) {
		comparison.strength = StrengthWeak
	}
	return comparison, nil
}

// Scores the strong and weak rounds under the expected pins: the settings' round count in each strength, numbered from 1,
// each round covering every expected task once with a run id no other run shares. A charge total stays only where
// every charge of the strength is known. Rejected evidence returns no scores.
func scoreStrengthRounds(expected Provenance, expectedTasks map[string]expectedTask, rounds []Round) (Score, Score, error) {
	settings := defaultScoreSettings()
	strong, weak := Score{ChargeMeasured: true}, Score{ChargeMeasured: true}
	strengthScores := map[Strength]*Score{StrengthStrong: &strong, StrengthWeak: &weak}
	expectedRoundCount := len(strengthScores) * settings.RoundCount
	if len(rounds) != expectedRoundCount {
		return Score{}, Score{}, fmt.Errorf("got %d strength rounds, need %d", len(rounds), expectedRoundCount)
	}
	type roundKey struct {
		strength Strength
		number   int
	}
	seenRounds := make(map[roundKey]bool, len(rounds))
	seenRunIds := make(map[RunId]bool, len(rounds)*len(expectedTasks))
	taskProfiles := make(map[string]taskProfile, len(expectedTasks))
	for _, round := range rounds {
		score := strengthScores[round.Strength]
		if score == nil || round.Number < 1 || settings.RoundCount < round.Number {
			return Score{}, Score{}, fmt.Errorf("unexpected round %q %d", round.Strength, round.Number)
		}
		key := roundKey{strength: round.Strength, number: round.Number}
		if seenRounds[key] {
			return Score{}, Score{}, fmt.Errorf("duplicate round %q %d", round.Strength, round.Number)
		}
		seenRounds[key] = true
		if round.Provenance != expected {
			return Score{}, Score{}, fmt.Errorf("%s round %d provenance differs from expected pins", round.Strength, round.Number)
		}
		if len(round.Tasks) != len(expectedTasks) {
			return Score{}, Score{}, fmt.Errorf("%s round %d covers %d tasks, need %d", round.Strength, round.Number, len(round.Tasks), len(expectedTasks))
		}
		if err := scoreRound(score, round.Tasks, expectedTasks, seenRunIds, taskProfiles); err != nil {
			return Score{}, Score{}, fmt.Errorf("%s round %d: %w", round.Strength, round.Number, err)
		}
	}
	for _, score := range strengthScores {
		if !score.ChargeMeasured {
			score.TotalChargeNanoUsd = 0
		}
	}
	return strong, weak, nil
}

// Checks the task set, profile and checker evidence before adding each run to its strength's totals.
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
			return fmt.Errorf("task %s causes the strength's charge total to overflow", task.TaskId)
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
