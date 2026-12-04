//go:build !ios_extension && !sidecar_http

// Projects an accepted work plan and estimates its remaining work from Harness
// activity. The estimate uses the run's working clock, which stops during waits.

package sidecar

import (
	"math"
	"time"
)

// The units a work indicator displays.
type AgentWorkProgressKind string

const (
	AgentWorkProgressSteps     AgentWorkProgressKind = "steps"
	AgentWorkProgressCount     AgentWorkProgressKind = "count"
	AgentWorkProgressOpenEnded AgentWorkProgressKind = "open_ended"
	AgentWorkProgressNone      AgentWorkProgressKind = "none"
)

// The outcome once a run's indication freezes.
type AgentWorkOutcome string

const (
	AgentWorkOutcomeDone    AgentWorkOutcome = "done"
	AgentWorkOutcomeStopped AgentWorkOutcome = "stopped"
	AgentWorkOutcomeFailed  AgentWorkOutcome = "failed"
	AgentWorkOutcomeEnded   AgentWorkOutcome = "ended"
)

// The same numbers drive local, attached and program views. A single batch can
// display its units directly. Fractions always use the plan's step weights.
type AgentWorkProgress struct {
	Kind      AgentWorkProgressKind `json:"kind"`
	Goal      string                `json:"goal,omitempty"`
	Done      int64                 `json:"done"`
	Failed    int64                 `json:"failed"`
	Skipped   int64                 `json:"skipped"`
	Open      int64                 `json:"open"`
	Total     int64                 `json:"total"`
	Fraction  *float64              `json:"fraction"`
	Unit      string                `json:"unit,omitempty"`
	Added     int                   `json:"added"`
	Done24h   *int                  `json:"done_24h"`
	TimeLeftS *int64                `json:"time_left_s"`
	Ended     *AgentWorkOutcome     `json:"ended"`
	Source    string                `json:"source,omitempty"`
	Updated   time.Time             `json:"updated,omitzero"`
}

// The minimum observations and the vocabulary for rounded estimates.
type AgentWorkEstimateSettings struct {
	MinWorkingTime     time.Duration
	FinishedStepCount  int
	BatchSampleDivisor int64
	MinuteBuckets      []time.Duration
	HourBucket         time.Duration
}

// The pacing and rounding rules from DESIGN-UI, Q-UI-88.
func DefaultAgentWorkEstimateSettings() *AgentWorkEstimateSettings {
	return &AgentWorkEstimateSettings{
		MinWorkingTime:     time.Minute,
		FinishedStepCount:  2,
		BatchSampleDivisor: 10,
		MinuteBuckets: []time.Duration{
			time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute,
			15 * time.Minute, 30 * time.Minute, 45 * time.Minute,
		},
		HourBucket: time.Hour,
	}
}

// The exact units of one step's reported batch or item list.
type agentWorkBatch struct {
	done, failed, skipped, total int64
	unit                         string
	items                        bool
}

// Converts either representation to counts without using the preview length.
func (self agentWorkStepView) batch() agentWorkBatch {
	switch {
	case self.Count != nil:
		return agentWorkBatch{done: self.Count.Done, total: self.Count.Total, unit: self.Count.Unit}
	case self.Items != nil:
		counts := self.Items.Counts
		return agentWorkBatch{
			done: int64(counts.Done), failed: int64(counts.Failed), skipped: int64(counts.Skipped),
			total: int64(self.Items.Total), items: true,
		}
	default:
		return agentWorkBatch{}
	}
}

// Counts all terminal units for the bar and the estimator.
func (self agentWorkBatch) finished() int64 {
	return self.done + self.failed + self.skipped
}

// Projects completion independently of measuring pace. An indefinite indicator
// is static and reports only its counts. A terminal step always weighs one.
func agentWorkProgressOf(plan *agentWorkSnapshot, runningAgents int) AgentWorkProgress {
	if plan == nil {
		return AgentWorkProgress{Kind: AgentWorkProgressNone, Open: int64(runningAgents)}
	}
	counts := plan.Counts
	done, failed, skipped := int64(counts.Done), int64(counts.Failed), int64(counts.Skipped)
	open := int64(counts.Todo) + int64(counts.Doing) + int64(counts.Blocked)
	finished := done + failed + skipped
	progress := AgentWorkProgress{
		Kind: AgentWorkProgressSteps, Goal: plan.Goal, Done: done, Failed: failed, Skipped: skipped,
		Open: open, Total: finished + open, Added: plan.Added, Source: plan.Source, Updated: plan.UpdatedAt,
	}
	if plan.OpenEnded {
		progress.Kind = AgentWorkProgressOpenEnded
		if plan.Done24h != nil {
			done24h := *plan.Done24h
			progress.Done24h = &done24h
		}
		return progress
	}

	completed := float64(finished)
	for _, step := range plan.Steps {
		batch := step.batch()
		if !step.State.finished() && 0 < batch.total {
			completed += float64(batch.finished()) / float64(batch.total)
		}
	}
	fraction := 0.0
	if 0 < progress.Total {
		fraction = completed / float64(progress.Total)
	}
	progress.Fraction = &fraction
	if len(plan.Steps) == 1 && progress.Total == 1 {
		if batch := plan.Steps[0].batch(); 0 < batch.total {
			progress.Kind, progress.Unit = AgentWorkProgressCount, batch.unit
			progress.Done, progress.Failed, progress.Skipped = batch.done, batch.failed, batch.skipped
			progress.Total, progress.Open = batch.total, batch.total-batch.finished()
		}
	}
	return progress
}

// Records when the run ends without treating the remaining steps as complete.
func (self AgentWorkProgress) end(plan *agentWorkSnapshot, stopReason string, at time.Time) AgentWorkProgress {
	var outcome AgentWorkOutcome
	switch stopReason {
	case HarnessStopBackgrounded:
		return self
	case HarnessStopAborted:
		outcome = AgentWorkOutcomeStopped
	case HarnessStopError, HarnessStopDisclosureRequired:
		outcome = AgentWorkOutcomeFailed
	default:
		outcome = AgentWorkOutcomeEnded
		if plan != nil && !plan.OpenEnded && 0 < len(plan.Steps) &&
			plan.Counts.Todo+plan.Counts.Doing+plan.Counts.Blocked == 0 {
			outcome = AgentWorkOutcomeDone
		}
	}
	self.Ended, self.TimeLeftS, self.Updated = &outcome, nil, at
	return self
}

// A view owns its values, including optional values allocated by the estimator.
func (self AgentWorkProgress) copy() AgentWorkProgress {
	if self.Fraction != nil {
		fraction := *self.Fraction
		self.Fraction = &fraction
	}
	if self.Done24h != nil {
		done24h := *self.Done24h
		self.Done24h = &done24h
	}
	if self.TimeLeftS != nil {
		timeLeftS := *self.TimeLeftS
		self.TimeLeftS = &timeLeftS
	}
	if self.Ended != nil {
		ended := *self.Ended
		self.Ended = &ended
	}
	return self
}

// Samples one step in working-clock units. A repeated report does not move the
// last completion. A count decrease or a change of units starts a new sample.
type agentWorkStepPace struct {
	state        AgentWorkState
	batch        agentWorkBatch
	workBegin    time.Duration
	unitBegin    int64
	workFinished time.Duration
	stepFinishAt time.Duration
}

// Owned by the plan's lock. Samples are collected only from accepted reports
// and are discarded on rollover. Replaying a journal restores counts without
// inferring working time from wall-clock timestamps.
type agentWorkEstimator struct {
	observed      bool
	goalRevision  uint64
	planRevision  uint64
	goalWorkBegin time.Duration
	stepIdPaces   map[string]agentWorkStepPace
}

// Primes or advances a goal's pacing samples after accepting a report. A goal
// first reported on a fresh run can credit work observed before that report.
func (self *agentWorkEstimator) observe(plan *agentWorkSnapshot, working time.Duration) {
	if plan == nil || plan.OpenEnded {
		*self = agentWorkEstimator{observed: true, goalWorkBegin: working}
		return
	}
	if self.goalRevision != plan.GoalRevision {
		begin := time.Duration(0)
		if self.observed {
			begin = working
		}
		*self = agentWorkEstimator{observed: true, goalRevision: plan.GoalRevision, goalWorkBegin: begin}
	}
	if plan.Revision <= self.planRevision {
		return
	}

	stepIdPaces := make(map[string]agentWorkStepPace, len(plan.Steps))
	for _, step := range plan.Steps {
		batch := step.batch()
		pace, previous := self.stepIdPaces[step.Id]
		if !previous || pace.batch.items != batch.items || pace.batch.unit != batch.unit ||
			batch.finished() < pace.batch.finished() || pace.state.finished() && !step.State.finished() {
			begin := working
			units := batch.finished()
			if self.planRevision == 0 {
				begin = self.goalWorkBegin
				units = 0
			}
			pace = agentWorkStepPace{workBegin: begin, unitBegin: units, workFinished: begin}
		} else if pace.state == AgentWorkTodo && step.State == AgentWorkDoing && batch.finished() == pace.batch.finished() {
			pace.workBegin, pace.unitBegin, pace.workFinished = working, batch.finished(), working
		}
		if (0 < batch.total && pace.batch.finished() < batch.finished()) || !pace.state.finished() && step.State.finished() {
			pace.workFinished = working
		}
		if !pace.state.finished() && step.State.finished() && (previous || self.planRevision == 0) {
			pace.stepFinishAt = working
		}
		pace.state, pace.batch = step.State, batch
		stepIdPaces[step.Id] = pace
	}
	self.planRevision, self.stepIdPaces = plan.Revision, stepIdPaces
}

// Returns the rounded guess when enough progress and working time are observed.
func (self *agentWorkEstimator) timeLeft(plan *agentWorkSnapshot, working time.Duration, needsPerson bool, settings *AgentWorkEstimateSettings) *int64 {
	if plan == nil || plan.OpenEnded || needsPerson || plan.GoalRevision != self.goalRevision ||
		plan.Revision != self.planRevision || working-self.goalWorkBegin < settings.MinWorkingTime {
		return nil
	}
	finishedSteps, withoutPace := 0, 0
	throughLastStep := time.Duration(0)
	extrapolatedStepSeconds, batchRemainingSeconds := 0.0, 0.0
	batchSamples, enoughBatch := 0, false
	for _, pace := range self.stepIdPaces {
		if pace.state.finished() {
			if self.goalWorkBegin < pace.stepFinishAt {
				throughLastStep = max(throughLastStep, pace.stepFinishAt-self.goalWorkBegin)
				finishedSteps++
			}
			continue
		}
		units := pace.batch.finished() - pace.unitBegin
		duration := pace.workFinished - pace.workBegin
		if units <= 0 || duration <= 0 {
			withoutPace++
			continue
		}
		secondsPerUnit := duration.Seconds() / float64(units)
		batchRemainingSeconds += secondsPerUnit * float64(pace.batch.total-pace.batch.finished())
		extrapolatedStepSeconds += secondsPerUnit * float64(pace.batch.total)
		batchSamples++
		threshold := (pace.batch.total-1)/settings.BatchSampleDivisor + 1
		enoughBatch = enoughBatch || threshold <= units
	}
	if finishedSteps < settings.FinishedStepCount && !enoughBatch {
		return nil
	}

	seconds := batchRemainingSeconds
	if 0 < withoutPace {
		if 0 < finishedSteps {
			seconds += throughLastStep.Seconds() / float64(finishedSteps) * float64(withoutPace)
		} else if 0 < batchSamples {
			seconds += extrapolatedStepSeconds / float64(batchSamples) * float64(withoutPace)
		}
	}
	return roundAgentWorkEstimate(seconds, settings)
}

// Rounds to the closest allowed bucket, preferring the longer one on a tie.
func roundAgentWorkEstimate(seconds float64, settings *AgentWorkEstimateSettings) *int64 {
	if seconds <= 0 {
		return nil
	}
	hour := settings.HourBucket.Seconds()
	seconds = min(seconds, time.Duration(math.MaxInt64).Seconds())
	bucket := max(hour, math.Round(seconds/hour)*hour)
	for _, candidate := range settings.MinuteBuckets {
		value := candidate.Seconds()
		distance, best := math.Abs(seconds-value), math.Abs(seconds-bucket)
		if distance < best || distance == best && bucket < value {
			bucket = value
		}
	}
	rounded := int64(bucket)
	return &rounded
}
