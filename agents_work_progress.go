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
	// When the Harness sampled these live numbers, including the ETA.
	SampledAt time.Time `json:"sampled_at,omitzero"`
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
	if len(plan.Steps) == 1 && progress.Total == 1 && !plan.Steps[0].State.finished() {
		if batch := plan.Steps[0].batch(); 0 < batch.total {
			progress.Kind, progress.Unit = AgentWorkProgressCount, batch.unit
			progress.Done, progress.Failed, progress.Skipped = batch.done, batch.failed, batch.skipped
			progress.Total, progress.Open = batch.total, batch.total-batch.finished()
		}
	}
	return progress
}

// Whether a stop ends the run whatever its parked calls still wait for: the person stopped it, or it failed.
func agentWorkStopFinal(stopReason string) bool {
	switch stopReason {
	case HarnessStopAborted, HarnessStopError, HarnessStopDisclosureRequired:
		return true
	}
	return false
}

// Records when the run ends without treating the remaining steps as complete.
func (self AgentWorkProgress) end(plan *agentWorkSnapshot, stopReason string, at time.Time) AgentWorkProgress {
	var outcome AgentWorkOutcome
	switch stopReason {
	case HarnessStopBackgrounded:
		return self
	case HarnessStopAborted, HarnessStopLostCall:
		outcome = AgentWorkOutcomeStopped
	case HarnessStopError, HarnessStopDisclosureRequired, HarnessStopConnectionUnsafe, HarnessStopSessionUnconfirmed, HarnessStopSessionNotAsked, HarnessStopAgentRefused:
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
		previouslyFinished, previousFinishAt := pace.state.finished(), pace.stepFinishAt
		if !previous || pace.batch.items != batch.items || pace.batch.unit != batch.unit ||
			batch.finished() < pace.batch.finished() || pace.state.finished() && !step.State.finished() {
			begin := working
			units := batch.finished()
			if self.planRevision == 0 {
				begin = self.goalWorkBegin
				if begin < working {
					units = 0
				}
			}
			pace = agentWorkStepPace{workBegin: begin, unitBegin: units, workFinished: begin}
		} else if pace.state == AgentWorkTodo && step.State == AgentWorkDoing && batch.finished() == pace.batch.finished() {
			pace.workBegin, pace.unitBegin, pace.workFinished = working, batch.finished(), working
		}
		if (0 < batch.total && pace.batch.finished() < batch.finished()) || !pace.state.finished() && step.State.finished() {
			pace.workFinished = working
		}
		if step.State.finished() {
			if previouslyFinished {
				pace.stepFinishAt = previousFinishAt
			} else if previous || self.planRevision == 0 {
				pace.stepFinishAt = working
			}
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

// A terminal projection remains paired with the accepted plan it describes.
type agentWorkTerminal struct {
	revision    uint64
	publication uint64
	progress    AgentWorkProgress
}

// A prior queued report keeps its own numbers if the latest one has settled.
func (self *agentWorkTerminal) matches(plan *agentWorkSnapshot) bool {
	return self != nil && (plan == nil || plan.Revision == self.revision)
}

// One instant of measured work for the plan's scope.
type agentWorkMeasurement struct {
	working     time.Duration
	running     int
	parked      int
	needsPerson bool
}

// The entry's measurement uses the overlap-adjusted working clock of the
// entire tree. Helpers have their independent measurements.
func (self *agentWorkActivity) measureWithLock(agentId Id, forRun bool, at time.Time) agentWorkMeasurement {
	measurement := agentWorkMeasurement{}
	if forRun {
		measurement.working = self.clock.duration(at)
	} else if state := self.agentIdStates[agentId]; state != nil {
		measurement.working = state.clock.duration(at)
	}
	for id, state := range self.agentIdStates {
		if !forRun && id != agentId {
			continue
		}
		if state.running {
			measurement.running++
		}
		measurement.parked += state.parked
		for operation := range state.operations {
			for wait := range operation.waitActions {
				measurement.needsPerson = measurement.needsPerson || wait.attention != nil
			}
		}
	}
	return measurement
}

// Samples committed progress once. The publication serial can later advance
// without making the terminal observation another plan revision.
func (self *agentWorkActivity) observePlan(agentId Id, forRun bool, update *HarnessWorkUpdate, at time.Time, restored bool) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.stateWithLock(agentId)
	if update.Revision < state.reportRevision {
		return 0
	}
	if state.reportRevision < update.Revision {
		measurement := self.measureWithLock(agentId, forRun, self.observeWithLock(at))
		if restored {
			state.estimate = agentWorkEstimator{observed: true, goalWorkBegin: measurement.working}
		}
		state.estimate.observe(update.Work, measurement.working)
		state.reportRevision = update.Revision
		state.publication++
	}
	return state.publication
}

// A later prompt can continue a native agent's accepted plan.
func (self *agentWorkActivity) openProgress(agentId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.stateWithLock(agentId)
	reopened := state.terminal != nil
	state.pendingStop, state.terminal = "", nil
	if reopened {
		state.publication++
	}
	return reopened
}

// Freezes a settled plan or a closing agent's last snapshot. An entry can
// settle before its helpers, while closing the entry ends its own run.
func (self *agentWorkActivity) endProgress(agentId Id, forRun bool, plan *agentWorkSnapshot, stopReason string,
	stopping, closingAgent bool, at time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.stateWithLock(agentId)
	if state.terminal != nil {
		return false
	}
	if stopReason != "" {
		state.pendingStop = stopReason
	}
	if stopping && (state.pendingStop != "" || closingAgent && (state.running || plan != nil)) {
		switch state.pendingStop {
		case HarnessStopError, HarnessStopDisclosureRequired, HarnessStopConnectionUnsafe, HarnessStopSessionUnconfirmed, HarnessStopSessionNotAsked, HarnessStopAgentRefused:
			// A failure already observed belongs to the run, including on shutdown.
		case HarnessStopSessionMoved, HarnessStopSessionHeld:
			// nobody stopped it: it goes on on another device, which says how it ends
		default:
			state.pendingStop = HarnessStopAborted
		}
	}
	if state.pendingStop == "" {
		return false
	}
	at = self.observeWithLock(at)
	measurement := self.measureWithLock(agentId, forRun, at)
	if forRun && !closingAgent && 0 < measurement.running {
		return false
	}
	if !stopping && (stopReason == "" && state.running || 0 < measurement.parked && !agentWorkStopFinal(state.pendingStop)) {
		// it goes on already, or a parked call's answer will wake it: it waits, and its bar hasn't ended
		return false
	}
	progress := agentWorkProgressOf(plan, 0).end(plan, state.pendingStop, at.UTC())
	progress.SampledAt = at.UTC()
	revision := state.reportRevision
	if plan != nil {
		revision = plan.Revision
	}
	state.publication++
	state.terminal = &agentWorkTerminal{revision: revision, publication: state.publication, progress: progress}
	return true
}

// Produces progress for a live or queued snapshot without borrowing memory
// owned by the tracker or treating time since replay as earlier working time.
func (self *agentWorkActivity) progress(agentId Id, forRun bool, plan *agentWorkSnapshot, at time.Time) (AgentWorkProgress, uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at = self.observeWithLock(at)
	measurement := self.measureWithLock(agentId, forRun, at)
	state := self.agentIdStates[agentId]
	if state != nil && state.terminal.matches(plan) {
		return state.terminal.progress.copy(), state.terminal.publication
	}
	progress := agentWorkProgressOf(plan, measurement.running)
	progress.SampledAt = at.UTC()
	if plan == nil || state == nil || plan.Revision != state.reportRevision {
		return progress, 0
	}
	progress.TimeLeftS = state.estimate.timeLeft(plan, measurement.working, measurement.needsPerson, DefaultAgentWorkEstimateSettings())
	return progress, state.publication
}

// Reads the entry's shared progress or a helper's own progress.
func (self *harnessAgent) workProgress(plan *agentWorkSnapshot, at time.Time) (AgentWorkProgress, uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closedWorkProgress.matches(plan) {
		return self.closedWorkProgress.progress.copy(), self.closedWorkProgress.publication
	}
	entry := self.workEntryAgent()
	return entry.workActivity.progress(self.id, self == entry, plan, at)
}

// A non-background settlement freezes the agent's bar. Another helper's
// settlement can also complete the entry's pending run.
func (self *harnessAgent) finishWorkProgress(stopReason string) {
	if stopReason == HarnessStopBackgrounded {
		return
	}
	entry := self.workEntryAgent()
	if self != entry {
		self.freezeWorkProgress(stopReason, false)
		stopReason = ""
	}
	entry.freezeWorkProgress(stopReason, false)
}

// Counts a parked call of the agent's. The last one to leave without waking the agent ends the bar that waited for it.
func (self *harnessAgent) parkWork(delta int) {
	entry := self.workEntryAgent()
	entry.workActivity.addParked(self.id, delta)
	if delta < 0 && !self.isClosed() {
		self.freezeWorkProgress("", false)
		self.refreshEntryWorkProgress()
	}
}

// A helper leaving its work can finish the entry's already-settled run.
func (self *harnessAgent) refreshEntryWorkProgress() {
	entry := self.workEntryAgent()
	if entry != self && !entry.isClosed() {
		entry.freezeWorkProgress("", false)
	}
}

// Whether a retry of the terminal observation can finish an existing run.
func (self *agentWorkActivity) workEndPending(agentId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.agentIdStates[agentId]
	return state != nil && state.pendingStop != "" && state.terminal == nil
}

// Holds the plan's numeric projection at its terminal value, even if the
// open-ended plan's item view ages or the device goes offline.
func (self *harnessAgent) freezeWorkProgress(stopReason string, closingAgent bool) {
	entry := self.workEntryAgent()
	if stopReason == "" && !closingAgent && !entry.workActivity.workEndPending(self.id) {
		return
	}
	self.harness.stateLock.Lock()
	stopping := closingAgent || self.harness.closed
	self.harness.stateLock.Unlock()
	at := self.harness.clock.Now()
	var plan *agentWorkSnapshot
	if update := self.run.workUpdate(at, self.harness.workSettings()); update != nil {
		plan = update.Work
	}
	if entry.workActivity.endProgress(self.id, self == entry, plan, stopReason, stopping, closingAgent, at) {
		self.workProgressChanged()
	}
}

// Reads one exact agent's projection without changing its plan.
func (self *Harness) WorkProgress(agentId Id, runId Id) (AgentWorkProgress, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return AgentWorkProgress{}, err
	}
	at := self.clock.Now()
	var plan *agentWorkSnapshot
	if update := agent.run.workUpdate(at, self.workSettings()); update != nil {
		plan = update.Work
	}
	progress, _ := agent.workProgress(plan, at)
	return progress, nil
}

// Reads the same projection on an already authorized attached agent.
func (self *HarnessRpcWorkView) Progress() (AgentWorkProgress, error) {
	if err := self.admit(); err != nil {
		return AgentWorkProgress{}, err
	}
	return self.harness.WorkProgress(self.agentId, self.runId)
}

// Uses the locally observed entry and its children for the same projection a
// program view uses with authorized remote status members.
func (self *Harness) RunWork(agentId Id, runId Id) (AgentWorkRunProjection, error) {
	entry, err := self.workAgent(agentId, runId)
	if err != nil {
		return AgentWorkRunProjection{}, err
	}
	if entry.workEntryAgent() != entry {
		return AgentWorkRunProjection{}, ErrHarnessAgentUnknown
	}
	at := self.clock.Now()
	agents := func() []*harnessAgent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		agents := make([]*harnessAgent, 0, len(self.agents))
		for _, agent := range self.agents {
			if agent.workEntryAgent() == entry {
				agents = append(agents, agent)
			}
		}
		return agents
	}()
	var plan *agentWorkSnapshot
	if update := entry.run.workUpdate(at, self.workSettings()); update != nil {
		plan = update.Work
	}
	progress, _ := entry.workProgress(plan, at)
	members := make([]AgentWorkMember, 0, len(agents))
	for _, agent := range agents {
		if agent.isClosed() {
			continue
		}
		member, _, _ := agent.workMember(at)
		if agent == entry {
			member.Progress = &progress
		}
		members = append(members, member)
	}
	return ProjectAgentWorkRun(runId, agentId, members, nil), nil
}

// Checks the optional projection before a status reader uses it. Terminal
// snapshots may retain a different daily count from a subsequently aged plan.
func (self AgentWorkProgress) validFor(plan *agentWorkSnapshot, settings *AgentWorkSettings) bool {
	if self.Goal != plan.Goal || self.Source != plan.Source || self.Added != plan.Added || self.Updated.IsZero() ||
		checkAgentWorkText(self.Unit, "unit", settings.TitleCharCount, false) != nil {
		return false
	}
	left := self.Total
	for _, count := range []int64{self.Done, self.Failed, self.Skipped, self.Open} {
		if count < 0 || left < count {
			return false
		}
		left -= count
	}
	if left != 0 {
		return false
	}
	if self.Ended != nil {
		switch *self.Ended {
		case AgentWorkOutcomeDone, AgentWorkOutcomeStopped, AgentWorkOutcomeFailed, AgentWorkOutcomeEnded:
		default:
			return false
		}
	}
	if plan.OpenEnded {
		return self.Kind == AgentWorkProgressOpenEnded && self.Fraction == nil && self.TimeLeftS == nil &&
			(self.Done24h == nil || 0 <= *self.Done24h)
	}
	return (self.Kind == AgentWorkProgressSteps || self.Kind == AgentWorkProgressCount) &&
		self.Fraction != nil && 0 <= *self.Fraction && *self.Fraction <= 1 && self.Done24h == nil &&
		(self.TimeLeftS == nil || self.Ended == nil && 0 < *self.TimeLeftS)
}
