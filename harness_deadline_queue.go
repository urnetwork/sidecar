//go:build !ios_extension && !sidecar_http

// Admission under the run backstops (§35.13). The queue orders prompts,
// leaving tool batches and response streams intact once admitted.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// This sample belongs to the queued step. Equal ranks keep arrival order.
type harnessWorkRank struct {
	later    bool
	critical bool
	slack    time.Duration
}

// Compare pass first, then remaining slack and critical-path membership.
func (self *harnessWorkRank) ahead(other *harnessWorkRank) bool {
	if self.later != other.later {
		return !self.later
	}
	if self.slack != other.slack {
		return self.slack < other.slack
	}
	return self.critical && !other.critical
}

// Whether the work in hand is the later pass's: the first pass is delivered, the agent is a later step's own, or every
// step under way is a later one, which a weak model may take first (§42.14).
func (self *harnessAgent) laterWork(reading HarnessDeadline) bool {
	if self.spec != nil && self.spec.laterStep || !reading.FirstReady.IsZero() {
		return true
	}
	if reading.Revision == 0 || self.run == nil {
		return false
	}
	plan, _ := self.run.work.deadlinePlan()
	if plan == nil {
		return false
	}
	first, later := false, false
	for _, step := range plan.Steps {
		if step.State == AgentWorkDoing {
			later = later || step.Pass == AgentWorkLater
			first = first || step.Pass != AgentWorkLater
		}
	}
	return later && !first
}

// Whether all that is left of a child is the answer its parent's first pass waits for. Its own first pass is then
// delivered with nothing after it, and its parent's isn't until it has answered (§35.13).
func (self *harnessAgent) owesFirstPass(reading HarnessDeadline, now time.Time) bool {
	return self.parent != nil && (self.spec == nil || !self.spec.laterStep) && !reading.FirstReady.IsZero() && reading.LaterCount == 0 &&
		!self.parent.laterWork(self.parent.deadlineSnapshot(now))
}

// Slack uses time left less the unsatisfied path. A child inherits the
// position of its parent's step even when its own first pass is still open.
func (self *harnessAgent) workRank() *harnessWorkRank {
	now := self.harness.clock.Now()
	reading := self.deadlineSnapshot(now)
	rank := &harnessWorkRank{later: self.laterWork(reading) && !self.owesFirstPass(reading, now), slack: time.Duration(1<<63 - 1)}
	if self.parent != nil && self.step != nil {
		plan, _ := self.parent.run.work.deadlinePlan()
		if plan != nil {
			if graph, err := plan.Graph(); err == nil {
				rank.critical = slices.Contains(graph.CriticalPath, self.step.Step)
			}
		}
	}
	if !reading.Due.IsZero() {
		rank.slack = max(0, reading.Due.Sub(now)) - harnessCorrectedMinutes(reading.RemainingMinutes, 100)
	}
	return rank
}

// One capacity may be shared by unrelated runs when the host is smaller
// than their backstops. Each prompt enters just once, before its first wait.
func (self *Harness) enterWorkWithLock(slots chan struct{}, rank *harnessWorkRank) {
	if self.workQueue == nil {
		self.workQueue = map[chan struct{}][]*harnessWorkRank{}
	}
	queue := self.workQueue[slots]
	i := slices.IndexFunc(queue, rank.ahead)
	if i < 0 {
		i = len(queue)
	}
	self.workQueue[slots] = slices.Insert(queue, i, rank)
}

// An aborted head must also wake the next waiter when capacity is already free.
func (self *Harness) leaveWorkWithLock(slots chan struct{}, rank *harnessWorkRank) {
	queue := self.workQueue[slots]
	i := slices.Index(queue, rank)
	if i < 0 {
		return
	}
	queue = slices.Delete(queue, i, i+1)
	if len(queue) == 0 {
		delete(self.workQueue, slots)
	} else {
		self.workQueue[slots] = queue
	}
	if i == 0 && len(slots) < cap(slots) && self.workSlotChanged != nil {
		close(self.workSlotChanged)
		self.workSlotChanged = nil
	}
}

// The channel is the capacity limit. Only the eligible head can claim
// it. Room promised to a first pass cannot be taken by a racing new arrival.
func (self *harnessAgent) waitForWork(ctx context.Context, observed bool) error {
	slots := self.workCapacity()
	if cap(slots) == 0 {
		return ErrHarnessNoWorkSlots
	}
	rank := self.workRank()
	harness := self.harness
	harness.stateLock.Lock()
	harness.enterWorkWithLock(slots, rank)
	for {
		if err := ctx.Err(); err != nil {
			harness.leaveWorkWithLock(slots, rank)
			harness.stateLock.Unlock()
			return err
		}
		if harness.workQueue[slots][0] == rank && len(slots) < cap(slots) {
			slots <- struct{}{}
			self.countAtWorkWithLock(1)
			harness.leaveWorkWithLock(slots, rank)
			harness.stateLock.Unlock()
			self.stateLock.Lock()
			self.workSlotHeld = true
			self.stateLock.Unlock()
			return nil
		}
		if harness.workSlotChanged == nil {
			harness.workSlotChanged = make(chan struct{})
		}
		changed := harness.workSlotChanged
		harness.stateLock.Unlock()
		if observed {
			self.workActivityChanged()
			observed = false
		}
		wait := &HarnessWait{Row: "K-33", Cause: HarnessWaitAgent, Holds: HarnessWaitHoldsAgent, RunId: self.run.Id(), AgentId: self.id, On: "a free agent slot"}
		// Each slot given back wakes every waiting agent, and one takes it.
		wait.again = func() <-chan struct{} {
			harness.stateLock.Lock()
			defer harness.stateLock.Unlock()
			if ctx.Err() != nil || harness.workQueue[slots][0] == rank && len(slots) < cap(slots) {
				return nil
			}
			if harness.workSlotChanged == nil {
				harness.workSlotChanged = make(chan struct{})
			}
			return harness.workSlotChanged
		}
		err := harness.Wait(ctx, wait, changed, nil)
		harness.stateLock.Lock()
		if err != nil {
			harness.leaveWorkWithLock(slots, rank)
			harness.stateLock.Unlock()
			return err
		}
	}
}

// At a response boundary, hand a core back if a first pass needs it.
// The in-flight model call and the previous batch have both finished.
func (self *harnessAgent) pauseLaterWork(ctx context.Context) error {
	self.stateLock.Lock()
	held := self.workSlotHeld
	self.stateLock.Unlock()
	if !held || !self.workRank().later {
		return nil
	}
	slots := self.workCapacity()
	self.harness.stateLock.Lock()
	waiting := self.harness.workQueue[slots]
	yield := len(waiting) > 0 && !waiting[0].later && len(slots) == cap(slots)
	self.harness.stateLock.Unlock()
	if yield {
		self.releaseWorkSlot()
		return self.takeWorkSlotObserved(ctx)
	}
	return nil
}

// A launch can be a graph step, or an explicit child naming paths of a
// declared later step. Use the same normalized keys as the mutation queue.
func (self *harnessAgent) childPass(paths []string, receipt *harnessStepReceipt, reading HarnessDeadline, now time.Time) (bool, error) {
	later := self.spec != nil && self.spec.laterStep || !reading.FirstReady.IsZero()
	if reading.Revision == 0 {
		return later, nil
	}
	if reading.Phase == "stop" || reading.Phase == "wrap-up" {
		return false, errors.New("finish the step in hand before delivery")
	}
	plan, _ := self.run.work.deadlinePlan()
	if plan == nil {
		return later, nil
	}
	keys := make([]HarnessToolKey, 0, len(paths))
	for _, path := range paths {
		keys = append(keys, harnessWorkspaceKey(path, true))
	}
	overlap := false
	for _, step := range plan.Steps {
		if step.State.finished() {
			continue
		}
		matches := receipt != nil && receipt.Step == step.Id
		if step.Pass != AgentWorkLater && len(step.Makes) == 0 {
			overlap = true
		}
		for _, name := range step.Makes {
			if _, ok := harnessCallsConflict(keys, []HarnessToolKey{harnessWorkspaceKey(name, true)}); ok {
				matches = true
			}
		}
		if !matches {
			continue
		}
		if step.Pass == AgentWorkLater {
			later = true
			if !reading.Due.IsZero() && (step.Estimate <= 0 || now.Add(self.correctedDuration(step.Estimate)).After(reading.FinalizeAt)) {
				return false, errors.New("this later child would not finish before finalize")
			}
		} else {
			overlap = true
		}
	}
	if later && (reading.Phase == "Overdue" || reading.Phase == "finalize") {
		return false, errors.New("leave later work for the next run")
	}
	// a child that shares a key with the open first pass is refused as the step itself is
	if later && overlap && (self.spec == nil || !self.spec.laterStep) {
		if err := self.firstPassOpen(reading); err != nil {
			return false, err
		}
	}
	return later, nil
}

// A weak model orders its own steps, and a later one it sets to doing starts only in idle capacity, behind the
// first-pass work that waits for room (§35.6, §42.14). The report waits here, before it holds the plan, and no longer
// than the step may still start: the report's own check then says why it didn't. The lease admits the start alone,
// since every call the step makes takes its own.
func (self *harnessAgent) admitLaterSteps(ctx context.Context, call *HarnessPiToolCall, settings *AgentWorkSettings) error {
	if call.Name != AgentToolWorkPlan || !self.weakHarness() || self.harness.hostPool() == nil {
		return nil
	}
	report, err := decodeAgentWorkUpdate(call.Name, call.workArguments(settings), settings)
	if err != nil || report.Plan == nil {
		return nil
	}
	now := self.harness.clock.Now()
	reading := self.deadlineSnapshot(now)
	if reading.Revision == 0 {
		return nil
	}
	current, _ := self.run.work.deadlinePlan()
	started := map[string]bool{}
	if current != nil {
		for _, step := range current.Steps {
			started[step.Id] = step.State == AgentWorkDoing
		}
	}
	starts := false
	var longest time.Duration
	for _, step := range report.Plan.Steps {
		if step.Pass != AgentWorkLater || step.State != AgentWorkDoing || started[step.Id] {
			continue
		}
		if self.canStartStep(step, reading, now) != nil {
			// the report is refused whatever room there is
			return nil
		}
		starts, longest = true, max(longest, self.correctedDuration(step.Estimate))
	}
	if !starts {
		return nil
	}
	waiting, end := context.WithCancel(ctx)
	defer end()
	limit := self.watchLaterStart(func(clock HarnessDeadline) time.Time {
		return clock.laterStartLimit(longest, self.harness.settings.Deadline)
	}, end)
	defer limit.close()
	lease, err := self.localLease(waiting, harnessHostWork{kind: "later step", rank: harnessHostLater, short: true, bounded: true,
		on: HarnessWait{CallId: call.Id}})
	lease.close()
	if err != nil && ctx.Err() == nil && !limit.available() {
		return nil
	}
	return err
}

// The first instant at which canStartStep refuses a later step that takes duration. Zero where the run has no deadline.
func (self *HarnessDeadline) laterStartLimit(duration time.Duration, settings HarnessDeadlineSettings) time.Time {
	if self.Due.IsZero() {
		return time.Time{}
	}
	limit := self.FinalizeAt.Add(-duration)
	if target := self.firstPassTarget(settings); self.FirstReady.IsZero() && target.Before(limit) {
		limit = target
	}
	return limit.Add(time.Nanosecond)
}

// Reapply the same parent ceiling at a person change or accepted proposal.
// Clock locks nest only from parent to child. Timers move before a shortened
// deadline is published, even when the child's model is still replying.
func (self *harnessAgent) boundDescendants(at time.Time) []*harnessAgent {
	self.harness.stateLock.Lock()
	var children []*harnessAgent
	for _, child := range self.harness.agents {
		if child.parent == self {
			children = append(children, child)
		}
	}
	self.harness.stateLock.Unlock()
	var changed []*harnessAgent
	for _, child := range children {
		if child.isClosed() {
			continue
		}
		self.deadline.lock.Lock()
		parent := self.deadline.current
		state := &child.deadline
		state.lock.Lock()
		state.limit = parent.WrapAt
		reading := state.current
		if reading.Revision != 0 && !reading.Stopped {
			switch {
			case parent.Stopped:
				reading.Stopped, reading.StoppedAt = true, parent.StoppedAt
			case !state.limit.IsZero() && (reading.Due.IsZero() || state.limit.Before(reading.Due) ||
				reading.Source == HarnessDeadlineParent && child.spec.Deadline.IsZero()):
				reading.Due, reading.Source = state.limit, HarnessDeadlineParent
			}
			if reading != state.current {
				child.setDeadlineWithLock(reading, at)
				changed = append(changed, child)
			}
		}
		state.lock.Unlock()
		self.deadline.lock.Unlock()
		changed = append(changed, child.boundDescendants(at)...)
	}
	return changed
}
