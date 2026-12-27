// Held-out per-model trials (§42.9). Effort comes from the earlier calibration, the two arms use
// identical tasks and limits, and resampling keeps each task's rounds and controls together.

package harnessbench

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/urnetwork/sidecar/bench/paired"
)

// The switch and round the runner must vary. Trial, including the chosen effort, stays the same.
type SettingRequest struct {
	Trial   CalibrationRequest
	Setting string
	Enabled bool
	Round   int
}

// A verified record reader or the bench's deterministic fixture.
type SettingRunner func(context.Context, SettingRequest) (CalibrationObservation, error)

// A measured switch has two reports. An unresolved comparison retains the existing value. Parallel
// attempts and the reviewer have their own decisions and are reported only.
type SettingDecision struct {
	Setting                    string
	Off, On                    SettingReport
	GoodputLower, GoodputUpper float64
	SuccessLower, SuccessUpper float64
	Enabled                    bool
	Measured                   bool
	Retired                    bool
	Reason                     string
}

// Only optional structure can be retired. No policy or evidence can switch off a boundary.
func optionalSetting(name string) bool {
	switch name {
	case "phase_only", "deadline_drift", "deadline_correction", "deadline_wrap", "deadline_effort",
		"delayed_results", "park_calls", "ask_and_continue", "jobs", "push_child_answers",
		"step_checks", "fresh_retries", "parse_gates", "command_syntax", "no_progress_turns", "cost_stop_nano_usd",
		"fresh_sessions", "refuse_later", "step_reviews", "typed_tools", "summary_reminders", "plan_reminders",
		"batch_reminders", "deadline_reminders", "require_intent", "require_asks", "require_passes", "taught_prompt", "guards",
		"teacher_pack", "tuned_prompt", "edit_format", "memory", "question_cap", "phase_steers":
		return true
	}
	return false
}

// Each cell holds the matched off/on records for all rounds for this task.
type settingTask struct {
	off, on []CalibrationObservation
}

// Runs only tasks held out of the effort sweep. Require a new run identity for every observation and
// reject a different effort, budget, task, profile or model pin before counting anything.
func (self *ModelCalibration) MeasureSetting(ctx context.Context, name string, current bool, run SettingRunner) (*SettingDecision, error) {
	if self == nil || self.selectedEffort == "" || run == nil || !optionalSetting(name) && name != "parallel_attempts" && name != "reviewer" {
		return nil, errors.New("setting requires a calibrated model and a measurable switch")
	}
	config := defaultModelCalibrationSettings()
	seen := maps.Clone(self.runIds)
	profiles := maps.Clone(self.profiles)
	var rows []settingTask
	for index, task := range taskDefinitions(self.pins.Milestone) {
		if index%config.EffortSampleDivisor == 0 {
			continue
		}
		trial := CalibrationRequest{Provenance: self.pins, TaskId: task.id, Strength: self.defaultStrength, Effort: self.selectedEffort, Limit: self.settings.runLimit(task.size, self.pins.Billing)}
		expected := map[string]expectedTask{task.id: {limit: trial.Limit, requiredProfile: task.requiredProfile}}
		row := settingTask{}
		for round := 1; round <= self.settings.RoundCount; round++ {
			for _, enabled := range []bool{false, true} {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				observation, err := run(ctx, SettingRequest{Trial: trial, Setting: name, Enabled: enabled, Round: round})
				if err != nil {
					return nil, err
				}
				if observation.Request != trial {
					return nil, fmt.Errorf("the setting changed the trial for %s", task.id)
				}
				if err := scoreRound(&Score{ChargeMeasured: true}, []TaskRun{observation.Run}, expected, seen, profiles); err != nil {
					return nil, err
				}
				if enabled {
					row.on = append(row.on, observation)
				} else {
					row.off = append(row.off, observation)
				}
			}
		}
		rows = append(rows, row)
	}
	return self.settings.decideSetting(ctx, name, current, rows, config.BootstrapDrawCount)
}

// A ratio of totals over the sampled tasks, never a mean of per-task ratios.
func settingReports(tasks []settingTask) (SettingReport, SettingReport, error) {
	var off, on settingTotals
	for _, task := range tasks {
		for _, obs := range task.off {
			if err := off.add(obs); err != nil {
				return SettingReport{}, SettingReport{}, err
			}
		}
		for _, obs := range task.on {
			if err := on.add(obs); err != nil {
				return SettingReport{}, SettingReport{}, err
			}
		}
	}
	a, _, err := off.report("off")
	if err != nil {
		return SettingReport{}, SettingReport{}, err
	}
	b, _, err := on.report("on")
	return a, b, err
}

// The paired central interval must show a goodput gain without crossing the allowed success loss. The rule and the
// resampling are bench/paired's, which a person's own tuning reads too (DESIGN-THIRD-PASS entry 4).
func (self scoreSettings) decideSetting(ctx context.Context, name string, current bool, tasks []settingTask, draws int) (*SettingDecision, error) {
	off, on, err := settingReports(tasks)
	if err != nil {
		return nil, err
	}
	result := &SettingDecision{Setting: name, Off: off, On: on, Enabled: current}
	if name == "parallel_attempts" || name == "reviewer" {
		result.Reason = "reported only, separate decision"
		return result, nil
	}
	pairs := make([]paired.Task, len(tasks))
	for i, task := range tasks {
		pairs[i] = paired.Task{Off: settingRuns(task.off), On: settingRuns(task.on)}
	}
	intervals, err := paired.Resample(ctx, pairs, draws, self.PairedConfidencePercent)
	if err != nil {
		return nil, err
	}
	result.GoodputLower, result.GoodputUpper = intervals.Goodput.Lower, intervals.Goodput.Upper
	result.SuccessLower, result.SuccessUpper = intervals.Success.Lower, intervals.Success.Upper
	margin := float64(self.MinPairedScorePercentagePoints) / 100
	verdict, reason := (&paired.Rule{SuccessLower: margin, SuccessMeasured: -1, SuccessLost: margin}).Decide(intervals, on.Success-off.Success)
	result.Measured = verdict != paired.CantTell
	if result.Measured {
		result.Enabled = verdict == paired.Better
	}
	switch reason {
	case paired.ReasonGain:
		result.Reason = "higher goodput within the success margin"
	case paired.ReasonNoGain:
		result.Reason = "no goodput gain"
	case paired.ReasonSuccess:
		result.Reason = "success below the margin"
	default:
		result.Reason = "interval inconclusive, kept current setting"
	}
	result.Retired = current && result.Measured && !result.Enabled
	return result, nil
}

// The observations as the comparison counts them. Their evidence was checked when they were reported.
func settingRuns(observations []CalibrationObservation) []paired.Run {
	runs := make([]paired.Run, len(observations))
	for i, observation := range observations {
		runs[i] = observation.paired()
	}
	return runs
}

// A release with no usage is a removal candidate only after two complete catalog snapshots. A later
// benchmark must still confirm removal. Missing evidence never counts as absence.
func RemovalCandidates(previous, current []map[string]bool) []string {
	if len(previous) == 0 || len(current) == 0 {
		return nil
	}
	var names []string
	for name := range previous[0] {
		if !optionalSetting(name) {
			continue
		}
		unused := true
		for _, catalog := range [][]map[string]bool{previous, current} {
			for _, model := range catalog {
				if enabled, known := model[name]; !known || enabled {
					unused = false
					break
				}
			}
		}
		if unused {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}
