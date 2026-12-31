//go:build !ios_extension && !sidecar_http

// A slow tool can finish after the calling turn (§34.6). Its invocation
// owns its slot and mutation keys until the tool returns. Neither reading
// it nor stopping it starts a second invocation.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"
	"unicode/utf8"
)

// Per-agent job ids and the ordered admission queue. The same lock protects every job in the set.
type harnessJobs struct {
	stateLock sync.Mutex
	// jobs with a slot; a call still in the foreground is no job and is not counted
	active  int
	queued  []*harnessJob
	idJobs  map[string]*harnessJob
	changed chan struct{}
	workers sync.WaitGroup
}

// A single execution, still tied to its originating tool call after promotion.
type harnessJob struct {
	schedule *programScheduledRun
	entered  bool
	limited  bool
	early    *harnessEarlyRead
	agent    *harnessAgent
	call     *HarnessPiToolCall
	// whom the agent worked for as the job began, for its result (harness_guest_budget.go)
	work   *harnessWork
	cancel context.CancelFunc
	// a job from its start; sent says whether the model asked for the background
	background bool
	// a read that was sent to the background, and stays with its turn for a moment first
	briefly    bool
	later      bool
	ready      chan struct{}
	foreground chan *harnessCallResult
	done       chan struct{}
	// All following fields are protected by agent.jobs.stateLock.
	id      string
	slot    bool
	counted bool
	stopped bool
	partial string
	// how many of its crossings wait for the person, and whether its foreground limit ended meanwhile (stay)
	staying      int
	limitOver    bool
	snapshot     func() string
	stopProgress func() bool
	lastOutput   string
	why          string
	result       *harnessCallResult
	started      time.Time
	queuedAt     time.Time
	finished     time.Time
	revision     uint64
	lastStatus   string
	// the result is in the conversation, and whether the model answered after that
	consumed bool
	read     bool
	// the open thread that keeps the result until the model reads it
	threadId Id
	// the completion reached the agent's queue, or could not (harness_agent_rest.go)
	told bool
	// the person stopped it (harness_run_act.go)
	personStopped bool
}

// The model-visible output, without the tool's private event details.
type harnessJobView struct {
	Job    string `json:"job"`
	Call   string `json:"call"`
	Status string `json:"status"`
	SoFar  string `json:"so_far,omitempty"`
	Result string `json:"result,omitempty"`
	Error  bool   `json:"error,omitempty"`
	// "person": they stopped it themselves (harness_run_act.go), so the agent doesn't start it again by itself
	StoppedBy string `json:"stopped_by,omitempty"`
	// The tool whose answer gave the whole result earlier in the run, on a message that leaves it out.
	GivenBy string `json:"given_by,omitempty"`
}

// How the message of a completed job opens, before its view.
const harnessJobNoticePrefix = "Job result\n"

// Whether the model sent the call to the background, a read that stays with its turn for a moment first among them. Such
// a call is no quick one (§35.13): it may take as long as it likes.
func (self *harnessJob) sent() bool {
	return self.background || self.briefly
}

// Wake every observer of the preceding snapshot.
func (self *harnessJobs) changedWithLock() {
	if self.changed != nil {
		close(self.changed)
		self.changed = nil
	}
}

// First-pass invocations retain their arrival order ahead of later work.
// Only stoppable later background jobs can release a busy slot early.
func (self *harnessJobs) enqueueWithLock(job *harnessJob, limit int) context.CancelFunc {
	if job.later {
		self.queued = append(self.queued, job)
		return nil
	}
	index := slices.IndexFunc(self.queued, func(queued *harnessJob) bool { return queued.later })
	if index < 0 {
		index = len(self.queued)
	}
	self.queued = slices.Insert(self.queued, index, job)
	if self.active >= limit {
		for _, current := range self.idJobs {
			if current.later && current.sent() && current.slot && current.result == nil && !current.stopped {
				current.stopped = true
				return current.cancel
			}
		}
	}
	return nil
}

// Admit queued invocations in order while slots remain.
func (self *harnessJobs) fillWithLock(limit int) {
	for self.active < limit && len(self.queued) > 0 {
		next := self.queued[0]
		self.queued = slices.Delete(self.queued, 0, 1)
		if !next.stopped {
			next.startWithLock()
			next.countWithLock()
		}
	}
}

// The call runs from now on.
func (self *harnessJob) startWithLock() {
	self.slot = true
	self.started = self.agent.harness.clock.Now()
	close(self.ready)
}

// The running call is one of the agent's jobs from now on.
func (self *harnessJob) countWithLock() {
	if self.slot && !self.counted {
		self.counted = true
		self.agent.jobs.active += 1
	}
}

// The call runs no more, and gives back the slot a job held.
func (self *harnessJob) leaveWithLock() {
	if self.counted {
		self.agent.jobs.active -= 1
	}
	self.slot, self.counted = false, false
}

// A queued or promoted call may outlive the reporting turn. Acquire its
// reservation once, before publishing an id or admitting work.
func (self *harnessJob) enter() error {
	if self.entered {
		return nil
	}
	schedule := self.agent.run.schedule
	if err := schedule.enter(); err != nil {
		return err
	}
	self.schedule, self.entered = schedule, true
	return nil
}

// Publish a call that waits for room on a host, which holds no slot yet, so
// that a full host holds up neither the batch nor the turn (K-97).
func (self *harnessJob) hold() error {
	if err := self.enter(); err != nil {
		return err
	}
	jobs := &self.agent.jobs
	jobs.stateLock.Lock()
	if self.queuedAt.IsZero() {
		self.queuedAt = self.agent.harness.clock.Now()
	}
	if self.id == "" {
		self.why = "queued"
		self.publishWithLock()
	}
	event := self.eventWithLock()
	jobs.stateLock.Unlock()
	self.emitUpdate(event)
	return nil
}

// Give up the slot of a call its host stopped to recover memory. The same
// job keeps its keys and waits for room again.
func (self *harnessJob) requeue() {
	jobs := &self.agent.jobs
	limit := self.agent.harness.jobLimit()
	jobs.stateLock.Lock()
	if self.slot {
		self.leaveWithLock()
		self.ready = make(chan struct{})
		self.queuedAt, self.started = self.agent.harness.clock.Now(), time.Time{}
		self.snapshot, self.partial = nil, ""
		jobs.fillWithLock(limit)
	}
	event := self.eventWithLock()
	jobs.stateLock.Unlock()
	self.emitUpdate(event)
}

// This point is reached only after the ordinary approval, tier, profile
// and key checks, directly before Execute. A parked call never starts a job.
func (self *harnessJob) begin(ctx context.Context) error {
	if err := self.enter(); err != nil {
		return err
	}
	jobs := &self.agent.jobs
	jobs.stateLock.Lock()
	if self.queuedAt.IsZero() {
		self.queuedAt = self.agent.harness.clock.Now()
	}
	var preempt context.CancelFunc
	if self.background || self.id != "" {
		limit := self.agent.harness.jobLimit()
		preempt = jobs.enqueueWithLock(self, limit)
		jobs.fillWithLock(limit)
	} else {
		// Only jobs are limited (§34.6). A response's calls start together,
		// however many they are, and one that outlives its foreground limit
		// is counted then.
		self.startWithLock()
	}
	if !self.slot || self.background {
		self.why = "background"
		if !self.slot {
			self.why = "queued"
		}
		self.publishWithLock()
	}
	event := self.eventWithLock()
	jobs.stateLock.Unlock()
	if preempt != nil {
		preempt()
	}
	self.emitUpdate(event)
	if err := self.agent.harness.Wait(ctx, &HarnessWait{Row: "K-23", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsCall, On: "an active job slot", AgentId: self.agent.id, RunId: self.agent.run.Id(), CallId: self.call.Id}, self.ready, nil); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	jobs.stateLock.Lock()
	timed := self.id == "" && !self.limited
	self.limited = self.limited || timed
	event = self.eventWithLock()
	jobs.stateLock.Unlock()
	self.emitUpdate(event)
	if timed {
		self.limitForeground(ctx, self.started)
	}
	return nil
}

// The foreground call becomes a job JobForegroundLimit after since, unless it has ended, and one sent to the background that
// only reads after JobReadForegroundLimit.
func (self *harnessJob) limitForeground(ctx context.Context, since time.Time) {
	jobs, harness := &self.agent.jobs, self.agent.harness
	limit, why := harness.settings.parallelFor(self.agent.controls).JobForegroundLimit, "foreground_limit"
	if self.briefly {
		limit, why = min(limit, harness.settings.JobReadForegroundLimit), "background"
	}
	deadline := since.Add(limit)
	jobs.workers.Go(func() {
		_ = harness.Wait(ctx, &HarnessWait{Row: "K-21", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsCall, On: self.call.Name, AgentId: self.agent.id, RunId: self.agent.run.Id(), CallId: self.call.Id, Deadline: deadline}, self.done, func() error {
			jobs.stateLock.Lock()
			if self.result == nil && !self.stopped && ctx.Err() == nil {
				if 0 < self.staying {
					self.limitOver = true
					jobs.changedWithLock()
				} else {
					self.why = why
					self.publishWithLock()
					self.countWithLock()
				}
			}
			event := self.eventWithLock()
			jobs.stateLock.Unlock()
			self.emitUpdate(event)
			return nil
		})
	})
}

// Whether the call is a job, whose run goes on. Nil is none.
func (self *harnessJob) published() bool {
	if self == nil {
		return false
	}
	self.agent.jobs.stateLock.Lock()
	defer self.agent.jobs.stateLock.Unlock()
	return self.id != ""
}

// Keeps the call in the foreground until the answered func it returns is called once, from where its limit starts
// again. For a crossing (§7.8): the person's yes is for the entry the run stands at, and the run goes on from there
// when the call becomes a job, which would void a yes they took longer than the limit to give. Nil stays too, for a
// call no job runs.
func (self *harnessJob) stay(ctx context.Context) (answered func()) {
	if self == nil {
		return func() {}
	}
	jobs := &self.agent.jobs
	jobs.stateLock.Lock()
	defer jobs.stateLock.Unlock()
	self.staying += 1
	return func() {
		jobs.stateLock.Lock()
		self.staying -= 1
		again := self.staying == 0 && self.limitOver
		if again {
			self.limitOver = false
		}
		jobs.stateLock.Unlock()
		if again {
			self.limitForeground(ctx, self.agent.harness.clock.Now())
		}
	}
}

// What of the job's output shows within limit bytes, checked whole before a part of it is left out.
func (self *harnessJob) excerpt(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return harnessJobExcerpt(self.agent.run.checkedText(text), limit)
}

// Keep the head and tail on character boundaries even for a narrow card.
func harnessJobExcerpt(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	if limit <= 5 {
		return text[:harnessCutAtRune(text, limit)]
	}
	half := (limit - 5) / 2
	first, last := harnessCutAtRune(text, half), len(text)-half
	for last < len(text) && !utf8.RuneStart(text[last]) {
		last += 1
	}
	return text[:first] + "\n...\n" + text[last:]
}

// Pipe readers are sampled only for a visible job or a live read. In
// particular, a command never waits on a listener to drain its streams.
func (self *harnessJob) watch(snapshot func() string) {
	jobs := &self.agent.jobs
	jobs.stateLock.Lock()
	defer jobs.stateLock.Unlock()
	self.snapshot = snapshot
}

// The same progress interval covers native streams and tools reporting
// partial results. A completion cancels the timer and sends the end at once.
func (self *harnessJob) progress() {
	jobs := &self.agent.jobs
	jobs.stateLock.Lock()
	self.stopProgress = nil
	var event *HarnessEvent
	if self.result == nil && !self.stopped {
		event = self.eventWithLock()
	}
	jobs.stateLock.Unlock()
	self.emitUpdate(event)
}

// Replace the partial output with the latest update while the tool is live.
func (self *harnessJob) update(text string) {
	jobs := &self.agent.jobs
	jobs.stateLock.Lock()
	defer jobs.stateLock.Unlock()
	if self.result == nil {
		self.partial = text
	}
}

// Only retained results may cross from a completed job into a new message.
func (self *harnessJob) viewWithLock() (*harnessJobView, bool) {
	view := &harnessJobView{Job: self.id, Call: self.call.Id, Status: "queued"}
	if self.slot {
		view.Status = "running"
	}
	if self.stopped {
		view.Status = "stopping"
	}
	if self.personStopped {
		view.StoppedBy = "person"
	}
	if self.result == nil {
		view.SoFar = self.partial
		if self.snapshot != nil {
			view.SoFar = self.snapshot()
		}
		if !self.stopped {
			view.SoFar = self.agent.run.checkedSoFar(view.SoFar)
		}
		return view, view.SoFar != ""
	}
	view.Status = "done"
	if self.stopped {
		view.Status = "stopped"
	}
	view.Error = self.result.isError
	if self.result.keep {
		view.Result = self.result.text
	}
	if self.stopped && self.partial != "" && self.result.keep {
		view.SoFar = self.partial
	}
	return view, self.result.untrusted || view.SoFar != ""
}

// Exactly one of the timer and completion sends the foreground result.
// The job id is scoped to this agent. An unknown id reveals nothing about
// another run, even in the same local Harness.
func (self *harnessJob) publishWithLock() {
	jobs := &self.agent.jobs
	if self.id != "" {
		return
	}
	if jobs.idJobs == nil {
		jobs.idJobs = map[string]*harnessJob{}
	}
	self.id = NewId().String()
	jobs.idJobs[self.id] = self
	view, untrusted := self.viewWithLock()
	view.SoFar = self.excerpt(view.SoFar, self.agent.harness.settings.JobExcerptByteCount)
	data, _ := json.Marshal(view)
	self.foreground <- &harnessCallResult{toolCall: self.call, keep: true, text: string(data), details: data, untrusted: untrusted, isReceipt: true}
	jobs.changedWithLock()
}

// Release capacity and deliver the result exactly once, either inline or as a new message.
func (self *harnessJob) finish(result *harnessCallResult) {
	// A delivered result must join the current prompt or start its own
	// before the scheduler can settle this occurrence.
	defer self.schedule.leave(nil)
	jobs := &self.agent.jobs
	visible := func() bool {
		jobs.stateLock.Lock()
		defer jobs.stateLock.Unlock()
		if self.stopProgress != nil {
			self.stopProgress()
			self.stopProgress = nil
		}
		if self.snapshot != nil {
			if self.stopped {
				self.partial = self.agent.run.checkedStart(self.snapshot())
			}
			self.snapshot = nil
		}
		self.result = result
		close(self.done)
		self.finished = self.agent.harness.clock.Now()
		if self.slot {
			self.leaveWithLock()
		} else if i := slices.Index(jobs.queued, self); i >= 0 {
			jobs.queued = slices.Delete(jobs.queued, i, i+1)
		}
		jobs.fillWithLock(self.agent.harness.jobLimit())
		if self.id == "" {
			self.foreground <- result
			return false
		}
		jobs.changedWithLock()
		return true
	}()
	if !visible {
		return
	}
	if self.early != nil {
		self.early.routeJob(self, 0)
		return
	}
	self.deliverCompletion()
}

// The tool and the response both permit the completion to reach the model.
func (self *harnessJob) deliverCompletion() {
	defer self.tell()
	// A delivered completion is a message. A cut early job takes the
	// other path and journals its own sibling before dropping its links.
	self.result.files.discard()
	jobs := &self.agent.jobs
	jobs.stateLock.Lock()
	view, untrusted := self.viewWithLock()
	event := self.eventWithLock()
	jobs.stateLock.Unlock()
	self.emitUpdate(event)
	limit := self.agent.harness.settings.JobExcerptByteCount
	view.Result = self.excerpt(view.Result, limit)
	view.SoFar = self.excerpt(view.SoFar, limit)
	data, err := json.Marshal(view)
	if err != nil {
		return
	}
	origin := HarnessRunOrigin(self.agent.run.Id(), self.agent.id, untrusted)
	origin.work = self.work
	if err := self.agent.deliverWake(self.agent.lifeCtx, &harnessQueued{wake: true, origin: origin, text: harnessJobNoticePrefix + string(data),
		job: self.id, resultOf: []string{self.call.Id}}); err != nil && self.agent.lifeCtx.Err() == nil {
		self.agent.harness.log.Warningf("[harness]a job result was not delivered: %v", err)
	}
}

// Retain the caller's values for tool identity, approval and accounting.
// Once a call becomes a job the ending turn cannot cancel it. The job
// still ends with the agent, an explicit stop, or its tool's hard limit.
func (self *harnessAgent) runJobCall(ctx context.Context, call *HarnessPiToolCall, background bool,
	execute func(context.Context, *harnessJob) *harnessCallResult) *harnessCallResult {
	jobCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	early, _ := ctx.Value(harnessEarlyJobKey{}).(*harnessEarlyRead)
	briefly := background && 0 < self.harness.settings.JobReadForegroundLimit && self.onlyReads(call.Name)
	job := &harnessJob{early: early, agent: self, call: call, work: self.currentWork(), cancel: cancel, background: background && !briefly, briefly: briefly, ready: make(chan struct{}),
		done: make(chan struct{}), foreground: make(chan *harnessCallResult, 1)}
	stopLife := context.AfterFunc(self.lifeCtx, cancel)
	stopTurn := context.AfterFunc(ctx, func() {
		self.jobs.stateLock.Lock()
		defer self.jobs.stateLock.Unlock()
		if job.id == "" {
			cancel()
		}
	})
	self.jobs.workers.Go(func() {
		defer stopLife()
		defer stopTurn()
		defer cancel()
		job.finish(execute(jobCtx, job))
	})
	result := <-job.foreground
	// The inline result already has a persisted read on this exact job.
	// A published view or independently constructed result has no witness.
	if result.untrusted && result.taintJob != job {
		if err := self.run.taintReading(ctx, result.text); err != nil {
			return &harnessCallResult{toolCall: call, isError: true, keep: true, text: "The job's untrusted output could not be marked."}
		}
	}
	return result
}

// Whether every call of the tool only reads.
func (self *harnessAgent) onlyReads(name string) bool {
	tool, _, ok := self.toolSet.tool(name)
	return ok && harnessOnlyReads(tool)
}

// Whether a tool is of the read tier at every call: one whose tier turns on its run never is.
func harnessOnlyReads(tool HarnessTool) bool {
	_, runTier := tool.(HarnessRunTier)
	return !runTier && tool.Tier() == HarnessToolTierRead
}

// All identities, times and status come from the host. A listener uses the
// revision to discard an out-of-order update and treats output as tool data.
func (self *harnessJob) eventWithLock() *HarnessEvent {
	if self.id == "" {
		return nil
	}
	view, _ := self.viewWithLock()
	if self.slot && !self.stopped && self.stopProgress == nil {
		interval := self.agent.harness.settings.JobProgressInterval
		if interval <= 0 {
			interval = DefaultHarnessSettings().JobProgressInterval
		}
		self.stopProgress = self.agent.harness.clock.AfterFunc(interval, self.progress)
	}
	output := view.SoFar
	if view.Result != "" && (output == "" || !self.stopped) {
		output = view.Result
	}
	output = self.excerpt(output, self.agent.harness.settings.JobExcerptByteCount)
	if self.lastStatus == view.Status && self.lastOutput == output {
		return nil
	}
	kind := HarnessEventJobUpdate
	if self.result != nil {
		kind = HarnessEventJobEnd
	} else if self.revision == 0 {
		kind = HarnessEventJobStart
	}
	self.lastOutput = output
	self.lastStatus = view.Status
	self.revision += 1
	until := self.finished
	if until.IsZero() {
		until = self.agent.harness.clock.Now()
	}
	started := self.started
	if started.IsZero() {
		started = until
	}
	event := newHarnessEventOf(kind,
		"run", self.agent.run.Id().String(), "job", self.id, "revision", self.revision,
		"call", self.call.Id, "tool", self.call.Name, "status", view.Status, "error", view.Error,
		"queuedMs", max(int64(0), started.Sub(self.queuedAt).Milliseconds()),
		"elapsedMs", max(int64(0), until.Sub(started).Milliseconds()), "why", self.why)
	if output != "" {
		event.SetField("output", output)
	}
	if kind == HarnessEventJobEnd {
		reason := view.Status
		if self.result.isError && !self.stopped {
			reason = "failed"
		}
		if self.call.Name == harnessToolBash && self.result.builtIn && !self.stopped {
			var result harnessBashResult
			if json.Unmarshal(self.result.details, &result) == nil && result.TimedOut {
				reason = "timed_out"
			}
		}
		event.SetField("stopReason", reason)
	}
	return event
}

// A synchronous observer can query the job, so emit after releasing its lock.
func (self *harnessJob) emitUpdate(event *HarnessEvent) {
	if event != nil {
		self.agent.emit(event)
	}
}
