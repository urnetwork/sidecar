// Calibration before per-model comparisons (§42.9, §42.11). All evidence passes the same task, profile,
// pin and run-id checks as a paired run. No provider credential or live route belongs to this package.

package harnessbench

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"time"
)

// A pinned request. The runner must send Effort as a provider parameter, never as prompt text.
type CalibrationRequest struct {
	Provenance        Provenance
	TaskId            string
	Strength          Strength
	Effort            string
	Limit             RunLimit
	BudgetCalibration bool
}

// The bench's record attribution for a run (§40.5). Useful tokens are priced at the reference rate and
// timed at the reference speed. A plan uses its list price, a local model its electricity cost.
type CalibrationObservation struct {
	Request       CalibrationRequest
	Run           TaskRun
	SpentNanoUsd  uint64
	UsefulNanoUsd uint64
	UsefulTime    time.Duration
	Capped        bool
}

// One model's fixture or authorized benchmark runner.
type CalibrationRunner func(context.Context, CalibrationRequest) (CalibrationObservation, error)

// A report prints the tradeoff together. Nil cost per solve means no task passed.
type SettingReport struct {
	Value               string
	Passed              int
	Runs                int
	Capped              int
	Goodput             float64
	Success             float64
	CostPerSolveNanoUsd *float64
	Minutes             float64
}

// What set the budget of a size's runs (§42.11).
type BudgetSource string

const (
	// The passing runs of the calibration round spent more than the tier allows.
	BudgetSourceCalibrated BudgetSource = "calibrated"
	// The tier holds: the passing runs stayed under it, or none passed.
	BudgetSourceTier BudgetSource = "tier"
	// A local model's runs are bounded by time alone.
	BudgetSourceTime BudgetSource = "time"
)

// The limit of a model's runs of one task size, and how it was set: the calibration round's passing runs, the percentile
// of what they spent, and the tier it is never below.
type SizeBudget struct {
	Size                string        `json:"size"`
	SetBy               BudgetSource  `json:"set_by"`
	BudgetNanoUsd       uint64        `json:"budget_nano_usd,omitempty"`
	TierNanoUsd         uint64        `json:"tier_nano_usd,omitempty"`
	PassingRuns         int           `json:"passing_runs"`
	PassingSpendNanoUsd uint64        `json:"passing_spend_nano_usd,omitempty"`
	PassingSpendPercent int           `json:"passing_spend_percent,omitempty"`
	Duration            time.Duration `json:"duration,omitempty"`
}

// The result for these exact pins and this default strength. Only a complete calibration may change
// the paired runner's task budgets. A missing passing sample retains the original size floor.
type ModelCalibration struct {
	Provenance Provenance
	Strength   Strength
	Effort     string
	Efforts    []SettingReport
	Budgets    SettingReport
	// Each size's limit from here on, small first.
	Sizes           []SizeBudget
	settings        scoreSettings
	pins            Provenance
	selectedEffort  string
	defaultStrength Strength
	runIds          map[RunId]bool
	profiles        map[string]taskProfile
}

// The calibration settings in §42.9 and §42.11.
type modelCalibrationSettings struct {
	EffortSampleDivisor int
	BudgetMultiplier    uint64
	PassingPercentile   int
	BootstrapDrawCount  int
	// What a model that drifts or runs late is tried at (§35.21).
	DeadlineDriftTurns  int
	DeadlineWrapPercent int
}

// The same protocol for each model in the release.
func defaultModelCalibrationSettings() modelCalibrationSettings {
	return modelCalibrationSettings{EffortSampleDivisor: 3, BudgetMultiplier: 5, PassingPercentile: 99, BootstrapDrawCount: 2000,
		DeadlineDriftTurns: 2, DeadlineWrapPercent: 15}
}

// Token and time totals are aggregated across all tasks. A failed run contributes only to spend and time.
type settingTotals struct {
	passed, runs, capped int
	cost, useful         uint64
	wall, reference      time.Duration
}

// Refuse invented usefulness, contradictory caps, and totals that cannot be represented.
func (self *settingTotals) add(observation CalibrationObservation) error {
	run := observation.Run
	passed := run.Record == RecordClean && run.Checker == CheckerPass
	if observation.UsefulTime < 0 || run.Elapsed == nil || *run.Elapsed <= 0 ||
		!passed && (observation.UsefulNanoUsd != 0 || observation.UsefulTime != 0) ||
		passed && observation.Capped || observation.Request.Provenance.Billing == BillingMetered &&
		(run.ChargeNanoUsd == nil || observation.SpentNanoUsd != *run.ChargeNanoUsd) {
		return errors.New("invalid cost, time or useful work in calibration evidence")
	}
	if math.MaxUint64-self.cost < observation.SpentNanoUsd || math.MaxUint64-self.useful < observation.UsefulNanoUsd ||
		time.Duration(math.MaxInt64)-self.wall < *run.Elapsed || time.Duration(math.MaxInt64)-self.reference < observation.UsefulTime {
		return errors.New("calibration totals overflow")
	}
	if passed {
		self.passed++
	}
	if observation.Capped {
		self.capped++
	}
	self.runs++
	self.cost += observation.SpentNanoUsd
	self.useful += observation.UsefulNanoUsd
	self.wall += *run.Elapsed
	self.reference += observation.UsefulTime
	return nil
}

// Exact time-token goodput for comparing settings. Cap reference time at wall time (§40.5).
func (self settingTotals) report(value string) (SettingReport, *big.Rat, error) {
	if self.runs == 0 || self.wall <= 0 || self.cost == 0 {
		return SettingReport{}, nil, errors.New("missing calibration denominator")
	}
	tokens := new(big.Rat).SetFrac(new(big.Int).SetUint64(self.useful), new(big.Int).SetUint64(self.cost))
	goodput := new(big.Rat).Mul(tokens, big.NewRat(int64(min(self.wall, self.reference)), int64(self.wall)))
	report := SettingReport{Value: value, Passed: self.passed, Runs: self.runs, Capped: self.capped, Success: float64(self.passed) / float64(self.runs), Minutes: self.wall.Minutes()}
	report.Goodput, _ = goodput.Float64()
	if self.passed > 0 {
		cost := float64(self.cost) / float64(self.passed)
		report.CostPerSolveNanoUsd = &cost
	}
	return report, goodput, nil
}

// The supported levels in order. Off is its own one-level model. Minimal precedes the sweep's low floor.
func calibrationEfforts(supported []string) ([]string, error) {
	if slices.Equal(supported, []string{"off"}) {
		return nil, nil
	}
	levels := []string{"low", "medium", "high", "xhigh", "max"}
	seen := map[string]bool{}
	for _, level := range supported {
		if seen[level] || level != "minimal" && !slices.Contains(levels, level) {
			return nil, errors.New("unknown or duplicate effort in calibration")
		}
		seen[level] = true
	}
	levels = slices.DeleteFunc(levels, func(level string) bool { return !seen[level] })
	if len(levels) == 0 {
		return nil, errors.New("no supported effort at or above low")
	}
	return levels, nil
}

// The effort of the best goodput among those whose success rate is within the paired margin of the best one's, in points.
// A tie stays with the lower effort. An effort more than the margin behind is out however cheap it is.
func bestEffort(efforts []SettingReport, goodputs []*big.Rat, settings scoreSettings) string {
	top := big.NewRat(0, 1)
	rates := make([]*big.Rat, len(efforts))
	for i, report := range efforts {
		rates[i] = big.NewRat(100*int64(report.Passed), int64(report.Runs))
		if rates[i].Cmp(top) > 0 {
			top = rates[i]
		}
	}
	margin := big.NewRat(int64(-settings.MinPairedScorePercentagePoints), 1)
	best, effort := (*big.Rat)(nil), ""
	for i, report := range efforts {
		if new(big.Rat).Sub(top, rates[i]).Cmp(margin) > 0 {
			continue
		}
		if best == nil || goodputs[i].Cmp(best) > 0 {
			best, effort = goodputs[i], report.Value
		}
	}
	return effort
}

// Runs one sweep on a fixed third of the canonical task list, then one full budget round at the winning
// effort. Record-derived spend and time cover all runs. Comparisons of other settings follow this step.
func CalibrateModel(ctx context.Context, pins Provenance, strength Strength, supported []string, run CalibrationRunner) (*ModelCalibration, error) {
	tasks := taskDefinitions(pins.Milestone)
	if run == nil || len(tasks) == 0 || (strength != StrengthWeak && strength != StrengthStrong) ||
		!hasPin(pins.Model) || !hasPin(pins.ModelVersion) || !hasPin(pins.FixtureVersion) || !hasPin(pins.HarnessVersion) ||
		(pins.Billing != BillingLocal && pins.Billing != BillingPlan && pins.Billing != BillingMetered) {
		return nil, errors.New("calibration requires the model, fixture, harness, billing and task pins")
	}
	efforts, err := calibrationEfforts(supported)
	if err != nil {
		return nil, err
	}
	result := &ModelCalibration{Provenance: pins, Strength: strength, Effort: "off", settings: defaultScoreSettings(), pins: pins, defaultStrength: strength}
	config := defaultModelCalibrationSettings()
	seen := map[RunId]bool{}
	profiles := map[string]taskProfile{}
	passing := map[taskSize][]uint64{}
	measure := func(effort string, calibrating bool) (SettingReport, *big.Rat, error) {
		totals := settingTotals{}
		for i, task := range tasks {
			if !calibrating && i%config.EffortSampleDivisor != 0 {
				continue
			}
			if err := ctx.Err(); err != nil {
				return SettingReport{}, nil, err
			}
			request := CalibrationRequest{Provenance: pins, Strength: strength, TaskId: task.id, Effort: effort, BudgetCalibration: calibrating,
				Limit: result.settings.runLimit(task.size, pins.Billing)}
			if calibrating {
				request.Limit.BudgetNanoUsd *= config.BudgetMultiplier
			}
			observation, err := run(ctx, request)
			if err != nil {
				return SettingReport{}, nil, err
			}
			if observation.Request != request {
				return SettingReport{}, nil, fmt.Errorf("changed calibration request for %s", task.id)
			}
			expected := map[string]expectedTask{task.id: {limit: request.Limit, requiredProfile: task.requiredProfile}}
			score := Score{ChargeMeasured: true}
			if err := scoreRound(&score, []TaskRun{observation.Run}, expected, seen, profiles); err != nil {
				return SettingReport{}, nil, err
			}
			if err := totals.add(observation); err != nil {
				return SettingReport{}, nil, err
			}
			if calibrating && score.PassedRunCount == 1 {
				passing[task.size] = append(passing[task.size], observation.SpentNanoUsd)
			}
		}
		return totals.report(effort)
	}
	bestPassCount := 0
	var goodputs []*big.Rat
	for _, effort := range efforts {
		report, goodput, err := measure(effort, false)
		if err != nil {
			return nil, err
		}
		result.Efforts = append(result.Efforts, report)
		bestPassCount = max(bestPassCount, report.Passed)
		goodputs = append(goodputs, goodput)
	}
	if len(efforts) > 0 && bestPassCount == 0 {
		return nil, errors.New("no effort solved a calibration task")
	}
	if len(efforts) > 0 {
		result.Effort = bestEffort(result.Efforts, goodputs, result.settings)
	}
	result.selectedEffort = result.Effort
	result.Budgets, _, err = measure(result.Effort, true)
	if err != nil {
		return nil, err
	}
	for _, size := range []taskSize{taskSizeSmall, taskSizeMedium, taskSizeLarge} {
		samples := passing[size]
		tier := result.settings.TaskTiers[size]
		budget := SizeBudget{Size: string(size), PassingRuns: len(samples), SetBy: BudgetSourceTime, Duration: tier.localDuration}
		if pins.Billing != BillingLocal {
			budget.SetBy, budget.Duration, budget.TierNanoUsd = BudgetSourceTier, 0, tier.budgetNanoUsd
		}
		if pins.Billing != BillingLocal && len(samples) != 0 {
			slices.Sort(samples)
			value := samples[(len(samples)*config.PassingPercentile-1)/100]
			const dollar = uint64(1_000_000_000)
			if value > math.MaxUint64-(dollar-1) {
				return nil, errors.New("calibration price overflows the next dollar")
			}
			budget.PassingSpendNanoUsd, budget.PassingSpendPercent = value, config.PassingPercentile
			if rounded := (value + dollar - 1) / dollar * dollar; tier.budgetNanoUsd < rounded {
				tier.budgetNanoUsd, budget.SetBy = rounded, BudgetSourceCalibrated
				result.settings.TaskTiers[size] = tier
			}
		}
		if pins.Billing != BillingLocal {
			budget.BudgetNanoUsd = tier.budgetNanoUsd
		}
		result.Sizes = append(result.Sizes, budget)
	}
	result.runIds, result.profiles = seen, profiles
	return result, nil
}

// The frozen limit to give a measured task, unavailable outside the pinned rollout.
func (self *ModelCalibration) Limit(taskId string) (RunLimit, bool) {
	for _, task := range taskDefinitions(self.pins.Milestone) {
		if task.id == taskId && self.settings.TaskTiers != nil {
			return self.settings.runLimit(task.size, self.pins.Billing), true
		}
	}
	return RunLimit{}, false
}

// The model's budgets by size, as its tag cells take them (§42.11).
func (self *ModelCalibration) TagBudgets() map[string]int64 {
	budgets := map[string]int64{}
	for _, size := range self.Sizes {
		if size.BudgetNanoUsd != 0 && size.BudgetNanoUsd <= math.MaxInt64 {
			budgets[size.Size] = int64(size.BudgetNanoUsd)
		}
	}
	return budgets
}

// The paired runner uses the same calibrated limit on both arms, never limits named by incoming evidence.
func (self *ModelCalibration) ComparePaired(rounds []Round) (PairedComparison, error) {
	if self.settings.TaskTiers == nil {
		return PairedComparison{}, errors.New("model calibration is incomplete")
	}
	return self.settings.comparePaired(self.pins, rounds)
}
