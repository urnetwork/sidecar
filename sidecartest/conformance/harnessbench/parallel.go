// Paired experiments for the delayed delivery mechanisms in §34.12.
// Observations come from the same pinned benchmark source as calibration.
// No user prompt, tool arguments or result text enter the reports.
package harnessbench

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"
)

// A measured interval in dependency order. Needs indexes earlier intervals
// in this task, including serialization constraints at a contested key.
type ParallelStep struct {
	Duration time.Duration
	Needs    []int
	Child    bool
}

// Numeric counters from the task's native meter plus its fixture's timeline.
// PollCompletion is the elapsed time to the end of a job the worker polled.
type ParallelTrace struct {
	Steps             []ParallelStep
	Work              time.Duration
	Tools             time.Duration
	Waits             map[string]time.Duration
	PollCompletion    time.Duration
	AnswerChangedWork bool
}

// A single matched request. SingleCall selects the isolated one-call
// fixture for a mechanism after the joint arm crossed the loss margin.
type ParallelRequest struct {
	SettingRequest
	SingleCall bool
}

// Returns the verified observation and its corresponding numeric trace.
type ParallelRunner func(context.Context, ParallelRequest) (CalibrationObservation, ParallelTrace, error)

// An individual task's cost, outcome and observed timings. A nil
// ChildrenHelped means that the enabled arm launched no child.
type ParallelTask struct {
	TaskId         string
	Round          int
	Setting        string
	Enabled        bool
	Passed         bool
	SpentNanoUsd   uint64
	Wall           time.Duration
	CriticalPath   time.Duration
	Waits          map[string]time.Duration
	ToolShare      float64
	Parallel       float64
	ChildrenHelped *bool
}

// A release recommendation under exactly the model and provider pins
// calibrated above. Reports retain both arms and their measured deltas.
type ParallelReport struct {
	Provenance Provenance
	Effort     string
	Decisions  map[string]SettingDecision
	Tasks      []ParallelTask
	Foreground time.Duration
	Enabled    map[string]bool
	Pass3      map[string]PairedPassCount
}

// Longest dependency path. A cycle, future dependency, or path exceeding
// elapsed time makes the evidence incomplete.
func (self ParallelTrace) criticalPath(wall time.Duration) (time.Duration, bool, error) {
	if len(self.Steps) == 0 || wall <= 0 || self.Work < 0 || self.Tools < 0 || wall < self.Tools || self.Tools > self.Work ||
		self.PollCompletion < 0 || self.PollCompletion > wall {
		return 0, false, errors.New("invalid task times")
	}
	for cause, elapsed := range self.Waits {
		switch cause {
		case "person", "approval", "job", "agent", "provider", "store", "session", "device", "key", "host":
		default:
			return 0, false, errors.New("unknown wait cause")
		}
		if elapsed < 0 {
			return 0, false, errors.New("negative wait time")
		}
	}
	longest := time.Duration(0)
	ends := make([]time.Duration, len(self.Steps))
	children := false
	for i, step := range self.Steps {
		children = children || step.Child
		start := time.Duration(0)
		for _, need := range step.Needs {
			if need < 0 || i <= need {
				return 0, false, errors.New("invalid dependency in task trace")
			}
			start = max(start, ends[need])
		}
		if step.Duration < 0 || wall-start < step.Duration {
			return 0, false, errors.New("invalid critical path duration")
		}
		ends[i] = start + step.Duration
		longest = max(longest, ends[i])
	}
	return longest, children, nil
}

// Preserve numeric evidence for a validated trial. Comparing with the
// paired baseline avoids treating parallel cost alone as a time saving.
func parallelTaskOf(request SettingRequest, obs CalibrationObservation, trace ParallelTrace, baseline time.Duration) (ParallelTask, error) {
	if obs.Run.Elapsed == nil || obs.Request != request.Trial {
		return ParallelTask{}, errors.New("unmatched parallel observation")
	}
	wall := *obs.Run.Elapsed
	path, children, err := trace.criticalPath(wall)
	if err != nil {
		return ParallelTask{}, err
	}
	task := ParallelTask{Setting: request.Setting, TaskId: request.Trial.TaskId, Round: request.Round, Enabled: request.Enabled,
		SpentNanoUsd: obs.SpentNanoUsd, Passed: obs.Run.Record == RecordClean && obs.Run.Checker == CheckerPass,
		Wall: wall, CriticalPath: path, Waits: maps.Clone(trace.Waits), ToolShare: float64(trace.Tools) / float64(wall), Parallel: float64(trace.Work) / float64(wall)}
	if children && request.Enabled {
		helped := path < baseline
		task.ChildrenHelped = &helped
	}
	return task, nil
}

// Exact counts distinguish three points from a loss greater than three.
func (self scoreSettings) costsParallelPoints(decision *SettingDecision) bool {
	return (decision.On.Passed-decision.Off.Passed)*100 < self.MinPairedScorePercentagePoints*decision.On.Runs
}

// Pair all mechanisms first. Isolate them only after a loss above the
// allowed margin. Keep unmeasured defaults for an unchanged mechanism.
func (self *ModelCalibration) MeasureParallel(ctx context.Context, run ParallelRunner) (*ParallelReport, error) {
	if self == nil || self.selectedEffort == "" || run == nil {
		return nil, errors.New("a calibrated model and benchmark runner are required")
	}
	report := &ParallelReport{Provenance: self.pins, Effort: self.selectedEffort, Foreground: 30 * time.Second,
		Decisions: map[string]SettingDecision{}, Enabled: map[string]bool{}, Pass3: map[string]PairedPassCount{}}
	seen := maps.Clone(self.runIds)
	mechanisms := []string{"park_calls", "ask_and_continue", "jobs", "push_child_answers"}
	for _, name := range mechanisms {
		report.Enabled[name] = true
	}
	changed := false
	measure := func(name string, single, current bool) (*SettingDecision, error) {
		baseline := time.Duration(0)
		passes := map[string]int{}
		decision, err := self.MeasureSetting(ctx, name, current, func(ctx context.Context, request SettingRequest) (CalibrationObservation, error) {
			obs, trace, err := run(ctx, ParallelRequest{SettingRequest: request, SingleCall: single})
			if err != nil {
				return CalibrationObservation{}, err
			}
			if seen[obs.Run.RunId] || single && (obs.Run.Turns == nil || *obs.Run.Turns != 1) {
				return CalibrationObservation{}, errors.New("reused or non-isolated parallel trial")
			}
			seen[obs.Run.RunId] = true
			task, err := parallelTaskOf(request, obs, trace, baseline)
			if err != nil {
				return CalibrationObservation{}, err
			}
			if !request.Enabled {
				baseline = task.CriticalPath
			}
			if name == "delayed_results" && request.Enabled {
				changed = changed || trace.AnswerChangedWork
				report.Foreground = max(report.Foreground, trace.PollCompletion)
			}
			if name == "delayed_results" && request.Round <= 3 {
				key := fmt.Sprintf("%s/%t", task.TaskId, task.Enabled)
				if task.Passed {
					passes[key]++
				}
				if request.Round == 3 {
					arm := fmt.Sprintf("%t", task.Enabled)
					count := report.Pass3[arm]
					count.Total++
					if passes[key] == 3 {
						count.Passed++
					}
					report.Pass3[arm] = count
				}
			}
			report.Tasks = append(report.Tasks, task)
			return obs, nil
		})
		if err != nil {
			return nil, err
		}
		report.Decisions[name] = *decision
		return decision, nil
	}
	both, err := measure("delayed_results", false, true)
	if err != nil {
		return nil, err
	}
	if self.settings.costsParallelPoints(both) {
		for _, name := range mechanisms {
			one, err := measure(name, true, true)
			if err != nil {
				return nil, err
			}
			report.Enabled[name] = !self.settings.costsParallelPoints(one)
		}
	}
	if changed {
		report.Enabled["ask_and_continue"] = false
	}
	reminders, err := measure("batch_reminders", false, true)
	if err != nil {
		return nil, err
	}
	report.Enabled["batch_reminders"] = reminders.On.Success >= reminders.Off.Success && reminders.On.Goodput >= reminders.Off.Goodput
	reviews, err := measure("step_reviews", false, false)
	if err != nil {
		return nil, err
	}
	report.Enabled["step_reviews"] = reviews.Measured && reviews.Enabled && reviews.GoodputLower > 0
	return report, nil
}
