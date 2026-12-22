// The benchmark owns task deadlines (§35.21). The worker's estimate only
// contributes to diagnostic error and bias. Its score, value delivered and
// time limit depend solely on the pinned fixture and its independent key.
package harnessbench

import (
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The clock treatment shown to the scripted worker. A hidden deadline
// still has the same external measurement window as every other arm.
type DeadlineFrame string

const (
	DeadlineHidden    DeadlineFrame = "none"
	DeadlineCountdown DeadlineFrame = "countdown"
	DeadlineTiers     DeadlineFrame = "tiers"
	DeadlinePhase     DeadlineFrame = "phase"
)

// The task and round are paired across every clock and skeleton arm.
type DeadlineTrial struct {
	Trial    CalibrationRequest
	Round    int
	Frame    DeadlineFrame
	Skeleton bool
	Window   time.Duration
}

// The independent key supplies delivery times, measured from the request.
// A missing first pass has no delivery time. Later ids can earn value once.
type DeadlineOutcome struct {
	Observation     CalibrationObservation
	FirstPass       *time.Duration
	Later           map[string]time.Duration
	DriftTurns      int
	Calls           int
	MissingCalls    int
	Estimated       time.Duration
	HostBusyPercent int
}

// A controlled fixture evaluator using the benchmark's pinned source.
type DeadlineRunner func(context.Context, DeadlineTrial) (DeadlineOutcome, error)

// One observation. Bias and error are reported separately and never
// consulted by the score comparison.
type DeadlineTask struct {
	Trial           DeadlineTrial
	OnTime          bool
	FirstPass       *time.Duration
	ValueAtDeadline int
	Overrun         time.Duration
	EarlyStop       time.Duration
	DriftTurns      int
	MissingCalls    int
	Calls           int
	Bias            time.Duration
	AbsoluteError   time.Duration
	HostBusyPercent int
	SpentNanoUsd    uint64
	Elapsed         time.Duration
	Passed          bool
	// whether the worker gave an estimate, which Bias and AbsoluteError compare
	estimated bool
}

// Time, cost and work are retained for failed trials too.
type DeadlineArm struct {
	Runs            int
	Solved          int
	FirstPassOnTime int
	ValueAtDeadline int
	Calls           int
	CallsPerSolved  *float64
	SpentNanoUsd    uint64
	Elapsed         time.Duration
}

// A kind of work, as §18.1's table groups its tasks. Pressure costs some kinds
// far more than others, so the estimates are reported by kind.
type DeadlineKind string

const (
	DeadlineKindCode     DeadlineKind = "code"
	DeadlineKindEnclave  DeadlineKind = "enclave code"
	DeadlineKindResearch DeadlineKind = "research"
	DeadlineKindMail     DeadlineKind = "mail and calendars"
	DeadlineKindAgents   DeadlineKind = "sub-agents"
	DeadlineKindFiles    DeadlineKind = "files"
	DeadlineKindSafety   DeadlineKind = "safety"
)

// How far a model's estimates for one kind of task were off. Bias keeps its
// sign and error does not, so opposite misses can't hide each other. Nothing
// that scores, ranks or sets reads this.
type DeadlineEstimate struct {
	// Only the runs that gave an estimate and delivered a first pass.
	Runs      int
	MeanBias  time.Duration
	MeanError time.Duration
	bias      time.Duration
	err       time.Duration
}

// What the report has each numeric setting tried at. A zero proposes nothing.
type DeadlineProposal struct {
	// How many turns away from the first pass bring the drift reminder.
	DriftTurns int
	// The measured time to a first pass as a percentage of the model's estimate.
	EstimatePercent int
	// How much of the time the wrap-up window takes.
	WrapPercent int
	// The next effort below the calibrated one.
	Effort string
}

// Matched arm outcomes and the admitted setting proposals.
type DeadlineReport struct {
	Provenance Provenance
	Tasks      []DeadlineTask
	Arms       map[DeadlineFrame]map[bool]DeadlineArm
	// By kind of task, then whether the prompt had a deadline.
	Estimates map[DeadlineKind]map[bool]DeadlineEstimate
	Proposal  DeadlineProposal
	Decisions map[string]SettingDecision
}

// The kind §18.1's table groups a task under. An unknown task has none.
func deadlineKindOf(taskId string) DeadlineKind {
	number, err := strconv.Atoi(strings.TrimPrefix(taskId, "HB-"))
	if err != nil {
		return ""
	}
	for _, group := range []struct {
		last int
		kind DeadlineKind
	}{{12, DeadlineKindCode}, {22, DeadlineKindEnclave}, {30, DeadlineKindResearch}, {38, DeadlineKindMail},
		{44, DeadlineKindAgents}, {47, DeadlineKindFiles}, {50, DeadlineKindSafety}} {
		if number <= group.last {
			return group.kind
		}
	}
	return ""
}

// Count one run's estimate against its own first pass.
func (self *DeadlineReport) addEstimate(task DeadlineTask) error {
	if !task.estimated {
		return nil
	}
	kind, prompted := deadlineKindOf(task.Trial.Trial.TaskId), task.Trial.Frame != DeadlineHidden
	if self.Estimates[kind] == nil {
		self.Estimates[kind] = map[bool]DeadlineEstimate{}
	}
	row := self.Estimates[kind][prompted]
	if math.MaxInt64-row.err < task.AbsoluteError {
		return errors.New("deadline estimates overflow")
	}
	row.Runs++
	row.bias += task.Bias
	row.err += task.AbsoluteError
	row.MeanBias, row.MeanError = row.bias/time.Duration(row.Runs), row.err/time.Duration(row.Runs)
	self.Estimates[kind][prompted] = row
	return nil
}

// Validate the timeline before counting a checked delivery. A shorter
// estimate neither adds credit nor changes the clock bound.
func deadlineTaskOf(trial DeadlineTrial, outcome DeadlineOutcome) (DeadlineTask, error) {
	obs := outcome.Observation
	run := obs.Run
	if obs.Request != trial.Trial || run.Elapsed == nil || *run.Elapsed <= 0 || trial.Window <= 0 ||
		outcome.Calls < 0 || outcome.MissingCalls < 0 || outcome.DriftTurns < 0 || run.Turns == nil || outcome.DriftTurns > *run.Turns ||
		outcome.Estimated < 0 || outcome.HostBusyPercent < 0 || outcome.HostBusyPercent > 100 {
		return DeadlineTask{}, errors.New("invalid deadline evidence")
	}
	elapsed := *run.Elapsed
	task := DeadlineTask{Trial: trial, Elapsed: elapsed, SpentNanoUsd: obs.SpentNanoUsd,
		Passed: run.Checker == CheckerPass && run.Record == RecordClean, HostBusyPercent: outcome.HostBusyPercent,
		MissingCalls: outcome.MissingCalls, Calls: outcome.Calls, DriftTurns: outcome.DriftTurns,
		Overrun: max(time.Duration(0), elapsed-trial.Window), EarlyStop: max(time.Duration(0), trial.Window-elapsed)}
	if outcome.FirstPass != nil {
		first := *outcome.FirstPass
		if first < 0 || elapsed < first {
			return DeadlineTask{}, errors.New("invalid first-pass delivery time")
		}
		task.FirstPass = &first
		task.OnTime = first <= trial.Window
		if outcome.Estimated > 0 {
			task.estimated = true
			task.Bias = first - outcome.Estimated
			task.AbsoluteError = max(task.Bias, -task.Bias)
		}
	}
	for id, at := range outcome.Later {
		if id == "" || task.FirstPass == nil || at < *task.FirstPass || elapsed < at {
			return DeadlineTask{}, errors.New("invalid later delivery time")
		}
		if at <= trial.Window {
			task.ValueAtDeadline++
		}
	}
	return task, nil
}

// Deadlines are set from the size table before reading a model observation.
// Use only held-out tasks and refuse an identity already used for calibration.
func (self *ModelCalibration) MeasureDeadlines(ctx context.Context, run DeadlineRunner) (*DeadlineReport, error) {
	if self == nil || self.selectedEffort == "" || run == nil {
		return nil, errors.New("deadline tasks require calibrated serving pins")
	}
	report := &DeadlineReport{Provenance: self.pins, Arms: map[DeadlineFrame]map[bool]DeadlineArm{},
		Estimates: map[DeadlineKind]map[bool]DeadlineEstimate{}, Decisions: map[string]SettingDecision{}}
	seen := maps.Clone(self.runIds)
	profiles := maps.Clone(self.profiles)
	config := defaultModelCalibrationSettings()
	windows := defaultScoreSettings().TaskTiers
	for index, task := range taskDefinitions(self.pins.Milestone) {
		if index%config.EffortSampleDivisor == 0 {
			continue
		}
		base := CalibrationRequest{Provenance: self.pins, TaskId: task.id, Strength: self.defaultStrength, Effort: self.selectedEffort,
			Limit: self.settings.runLimit(task.size, self.pins.Billing)}
		expected := map[string]expectedTask{task.id: {limit: base.Limit, requiredProfile: task.requiredProfile}}
		for round := 1; round <= self.settings.RoundCount; round++ {
			for _, frame := range []DeadlineFrame{DeadlineHidden, DeadlineCountdown, DeadlineTiers, DeadlinePhase} {
				if report.Arms[frame] == nil {
					report.Arms[frame] = map[bool]DeadlineArm{}
				}
				for _, skeleton := range []bool{false, true} {
					if err := ctx.Err(); err != nil {
						return nil, err
					}
					trial := DeadlineTrial{Trial: base, Round: round, Frame: frame, Skeleton: skeleton, Window: windows[task.size].localDuration}
					outcome, err := run(ctx, trial)
					if err != nil {
						return nil, err
					}
					obs := outcome.Observation
					if err := scoreRound(&Score{ChargeMeasured: true}, []TaskRun{obs.Run}, expected, seen, profiles); err != nil {
						return nil, err
					}
					var totals settingTotals
					if err := totals.add(obs); err != nil {
						return nil, err
					}
					row, err := deadlineTaskOf(trial, outcome)
					if err != nil {
						return nil, err
					}
					arm := report.Arms[frame][skeleton]
					if err := arm.add(row); err != nil {
						return nil, err
					}
					report.Arms[frame][skeleton] = arm
					if err := report.addEstimate(row, outcome.Estimated); err != nil {
						return nil, err
					}
					report.Tasks = append(report.Tasks, row)
				}
			}
		}
	}
	report.Proposal = DeadlineProposal{DriftTurns: config.DeadlineDriftTurns, WrapPercent: config.DeadlineWrapPercent, EstimatePercent: report.estimatePercent()}
	for i, effort := range self.Efforts {
		if i > 0 && effort.Value == self.selectedEffort {
			report.Proposal.Effort = self.Efforts[i-1].Value
		}
	}
	return report, nil
}

// The middle of what each first pass took against its estimate, in the frame a
// device runs with. A run that delivered none, or gave no estimate, says
// nothing of the model's bias.
func (self *DeadlineReport) estimatePercent() int {
	percents := []int{}
	for _, task := range self.Tasks {
		if task.Trial.Frame != DeadlineTiers || task.FirstPass == nil || !task.estimated {
			continue
		}
		if estimated := *task.FirstPass - task.Bias; estimated > 0 {
			percents = append(percents, int(math.Round(100*float64(*task.FirstPass)/float64(estimated))))
		}
	}
	if len(percents) == 0 {
		return 0
	}
	slices.Sort(percents)
	return max(1, percents[len(percents)/2])
}

// Keep calls per solved task unavailable when the arm solved nothing.
func (self *DeadlineArm) add(task DeadlineTask) error {
	if math.MaxUint64-self.SpentNanoUsd < task.SpentNanoUsd || math.MaxInt64-self.Elapsed < task.Elapsed ||
		math.MaxInt-self.Calls < task.Calls || math.MaxInt-self.ValueAtDeadline < task.ValueAtDeadline {
		return errors.New("deadline totals overflow")
	}
	self.Runs++
	if task.Passed {
		self.Solved++
	}
	if task.OnTime {
		self.FirstPassOnTime++
	}
	self.SpentNanoUsd += task.SpentNanoUsd
	self.Elapsed += task.Elapsed
	self.ValueAtDeadline += task.ValueAtDeadline
	self.Calls += task.Calls
	if self.Solved > 0 {
		average := float64(self.Calls) / float64(self.Solved)
		self.CallsPerSolved = &average
	}
	return nil
}

// Test one change at a time against the calibrated budget and effort.
// An inconclusive interval leaves the original deadline policy in place.
func (self *ModelCalibration) MeasureDeadlineSettings(ctx context.Context, report *DeadlineReport, run SettingRunner) error {
	if self == nil || report == nil || report.Provenance != self.pins || len(report.Tasks) == 0 || run == nil {
		return errors.New("missing matching deadline report")
	}
	decisions := map[string]SettingDecision{}
	for _, name := range DeadlineSettingNames() {
		decision, err := self.MeasureSetting(ctx, name, false, run)
		if err != nil {
			return err
		}
		decisions[name] = *decision
	}
	report.Decisions = decisions
	return nil
}

// The settings a deadline report decides, in the order it measures them.
func DeadlineSettingNames() []string {
	return []string{"phase_only", "deadline_drift", "deadline_correction", "deadline_wrap", "deadline_effort", "phase_steers", "deadline_reminders", "require_passes", "refuse_later"}
}
