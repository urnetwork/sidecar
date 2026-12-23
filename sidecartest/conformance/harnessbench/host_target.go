// The CPU target of one class of host, from the deadline tasks run at each candidate target (§35.21, D-DUE-21).
package harnessbench

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
)

// What a comparison of targets needs before one is taken.
type HostTargetSettings struct {
	// Runs each target needs, the same for all. Must be positive.
	MinimumRunCount int
	// Percent by which a slower target still counts as fast as the fastest. Zero takes the fastest alone.
	EqualPercent int
	// Percentage points by which the busiest run may stay under a target that held it. Zero asks for all of it.
	ReachedPoints int
}

func DefaultHostTargetSettings() *HostTargetSettings {
	return &HostTargetSettings{MinimumRunCount: 10, EqualPercent: 5, ReachedPoints: 2}
}

// One run of a deadline task on a host whose scheduler was held to Target.
type HostTargetRun struct {
	Target float64
	Task   DeadlineTask
}

// The runs at one target.
type HostTargetScore struct {
	Target float64
	Runs   int
	// first passes that came by their deadline
	OnTime int
	// the mean time to the first pass, over the runs that delivered one at every target compared
	FirstPass time.Duration
	// how busy the host was over the runs, and in the busiest
	MeanBusyPercent int
	MaxBusyPercent  int
}

// What the bench found for one class of host. Scores holds every target compared, the lowest first.
type HostTargetReport struct {
	Class  sidecar.HarnessHostClass
	Target float64
	Scores []HostTargetScore
}

// The same task, round and arm runs once at every target.
type hostTargetKey struct {
	task     string
	round    int
	frame    DeadlineFrame
	skeleton bool
}

// Compares the targets over the same runs. Only the targets with the most first passes on time stay in, and of those the
// lowest that is about as fast as the fastest is taken, since what a host has left is the person's. A target no run came
// near held nothing back, so its times say nothing of it and it is never taken.
func MeasureHostTarget(settings *HostTargetSettings, class sidecar.HarnessHostClass, runs []HostTargetRun) (*HostTargetReport, error) {
	if settings == nil {
		settings = DefaultHostTargetSettings()
	}
	if settings.MinimumRunCount <= 0 || settings.EqualPercent < 0 || settings.ReachedPoints < 0 || !slices.Contains(sidecar.HarnessHostClasses(), class) {
		return nil, errors.New("invalid host target settings or class of host")
	}
	byTarget := map[float64]map[hostTargetKey]DeadlineTask{}
	for _, run := range runs {
		task := run.Task
		key := hostTargetKey{task: task.Trial.Trial.TaskId, round: task.Trial.Round, frame: task.Trial.Frame, skeleton: task.Trial.Skeleton}
		if !(0 < run.Target && run.Target <= 1) || key.task == "" || key.round < 1 || task.FirstPass != nil && *task.FirstPass <= 0 ||
			task.OnTime && task.FirstPass == nil || task.HostBusyPercent < 0 || 100 < task.HostBusyPercent {
			return nil, errors.New("invalid run at a host target")
		}
		if byTarget[run.Target] == nil {
			byTarget[run.Target] = map[hostTargetKey]DeadlineTask{}
		}
		if _, ok := byTarget[run.Target][key]; ok {
			return nil, fmt.Errorf("task %s ran twice in one arm at one target", key.task)
		}
		byTarget[run.Target][key] = task
	}
	if len(byTarget) < 2 {
		return nil, errors.New("a host target is measured against at least one other")
	}
	report := &HostTargetReport{Class: class}
	var paired map[hostTargetKey]DeadlineTask
	for target, tasks := range byTarget {
		if paired == nil {
			paired = tasks
		}
		score := HostTargetScore{Target: target, Runs: len(tasks)}
		if score.Runs < settings.MinimumRunCount || score.Runs != len(paired) {
			return nil, errors.New("each host target needs the same runs, and enough of them")
		}
		busy := 0
		for key, task := range tasks {
			if _, ok := paired[key]; !ok {
				return nil, errors.New("each host target needs the same runs, and enough of them")
			}
			if task.OnTime {
				score.OnTime++
			}
			busy += task.HostBusyPercent
			score.MaxBusyPercent = max(score.MaxBusyPercent, task.HostBusyPercent)
		}
		score.MeanBusyPercent = busy / score.Runs
		report.Scores = append(report.Scores, score)
	}
	slices.SortFunc(report.Scores, func(a, b HostTargetScore) int {
		if a.Target < b.Target {
			return -1
		}
		return 1
	})

	// each time is compared with the same run's at every other target
	delivered := 0
	totals := map[float64]time.Duration{}
	for key := range paired {
		if slices.ContainsFunc(report.Scores, func(score HostTargetScore) bool { return byTarget[score.Target][key].FirstPass == nil }) {
			continue
		}
		delivered++
		for target, tasks := range byTarget {
			totals[target] += *tasks[key].FirstPass
		}
	}
	if delivered == 0 {
		return nil, errors.New("no run delivered its first pass at every host target")
	}
	onTime, fastest := 0, time.Duration(0)
	for i := range report.Scores {
		score := &report.Scores[i]
		score.FirstPass = totals[score.Target] / time.Duration(delivered)
		if i == 0 || onTime < score.OnTime || onTime == score.OnTime && score.FirstPass < fastest {
			onTime, fastest = score.OnTime, score.FirstPass
		}
	}
	for _, score := range report.Scores {
		if score.OnTime == onTime && float64(score.FirstPass) <= float64(fastest)*(1+float64(settings.EqualPercent)/100) &&
			score.Target*100 <= float64(score.MaxBusyPercent+settings.ReachedPoints) {
			report.Target = score.Target
			return report, nil
		}
	}
	return nil, errors.New("no run came near a host target that was fast enough")
}

// Puts the measured target in a release's settings, for this class of host alone.
func (self *HostTargetReport) Apply(settings *sidecar.HarnessHostSettings) error {
	if self == nil || settings == nil || !slices.Contains(sidecar.HarnessHostClasses(), self.Class) || !(0 < self.Target && self.Target <= 1) {
		return errors.New("no measured host target")
	}
	targets := map[sidecar.HarnessHostClass]float64{self.Class: self.Target}
	for class, target := range settings.ClassCpuTargets {
		if class != self.Class {
			targets[class] = target
		}
	}
	settings.ClassCpuTargets = targets
	return nil
}
