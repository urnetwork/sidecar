//go:build !ios_extension && !sidecar_http

// A deadline withdraws one run's later invocation. It never signs a
// cancellation, impersonates a person or releases a reserved use (§35.9).
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// One invocation keeps its original pass and prompt across rechecks of the
// action's keys or its approval. The agent's deadline lock guards the fields.
type harnessTimedAction struct {
	child    bool
	itemStop time.Time
	first    bool
	agent    *harnessAgent
	due      time.Time
	finished bool
	cancel   func()
	stop     func() bool
	// The instant this one ends at under a clock, in place of the run's deadline.
	until func(HarnessDeadline) time.Time
}

// Bind the clock early enough to cover a tool's preflight and its job queue.
func (self *harnessAgent) watchLater(cancel func()) *harnessTimedAction {
	return self.watchRunLimit(false, cancel)
}

// A remote child has no local parent pointer on its executing host.
// The source tracks changes to the parent's wrap-up independently.
func (self *harnessAgent) watchChildLimit(cancel func()) *harnessTimedAction {
	item := self.activeItemClock(self.harness.clock.Now())
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	action := &harnessTimedAction{agent: self, child: true, cancel: cancel, itemStop: item.Due}
	if state.actions == nil {
		state.actions = map[*harnessTimedAction]bool{}
	}
	state.actions[action] = true
	action.armWithLock(state.current)
	return action
}

// The start of a later step waits only while it may still start. until sees the clock with its lock held.
func (self *harnessAgent) watchLaterStart(until func(HarnessDeadline) time.Time, cancel func()) *harnessTimedAction {
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	action := &harnessTimedAction{agent: self, until: until, cancel: cancel}
	if state.actions == nil {
		state.actions = map[*harnessTimedAction]bool{}
	}
	state.actions[action] = true
	action.armWithLock(state.current)
	return action
}

// First-pass waits get the same grace decision as the next turn boundary.
// A queued wait and an invocation use this one absolute, re-armable limit.
func (self *harnessAgent) watchRunLimit(first bool, cancel func()) *harnessTimedAction {
	item := self.activeItemClock(self.harness.clock.Now())
	itemStop := item.Due
	if first && !item.GraceEnd.IsZero() {
		itemStop = item.GraceEnd
	}
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	action := &harnessTimedAction{agent: self, cancel: cancel, first: first, itemStop: itemStop}
	if state.actions == nil {
		state.actions = map[*harnessTimedAction]bool{}
	}
	state.actions[action] = true
	action.armWithLock(state.current)
	return action
}

// A change moves only pending timers on this prompt. Once due, a change
// can start new work but cannot reinstate an earlier timed-out invocation.
func (self *harnessTimedAction) armWithLock(clock HarnessDeadline) {
	now := self.agent.harness.clock.Now()
	if self.finished || !self.due.IsZero() && !now.Before(self.due) {
		return
	}
	if self.stop != nil {
		self.stop()
		self.stop = nil
	}
	self.due = clock.Due
	if self.until != nil {
		self.due = self.until(clock)
	}
	if self.child {
		self.due = clock.WrapAt
	}
	if self.first && clock.FirstReady.IsZero() && !clock.GraceEnd.IsZero() {
		self.due = clock.GraceEnd
	}
	if !self.itemStop.IsZero() && (self.due.IsZero() || self.itemStop.Before(self.due)) {
		self.due = self.itemStop
	}
	if clock.Stopped {
		self.due = now
	}
	if !self.due.IsZero() {
		self.stop = ClockAfterFuncAtAsync(self.agent.harness.clock, self.due, self.expire)
	}
}

// A callback for an older deadline may arrive after a later timer is armed, and one for this deadline before the clock
// reads it: a timer counts elapsed time, and a wall clock is set back now and then. Either way the wait starts again.
func (self *harnessTimedAction) expire() {
	state := &self.agent.deadline
	state.lock.Lock()
	if self.finished || self.due.IsZero() {
		state.lock.Unlock()
		return
	}
	if self.agent.harness.clock.Now().Before(self.due) {
		if self.stop != nil {
			self.stop()
		}
		self.stop = ClockAfterFuncAtAsync(self.agent.harness.clock, self.due, self.expire)
		state.lock.Unlock()
		return
	}
	if self.first && state.actions[self] {
		reading := state.current
		state.lock.Unlock()
		grace := self.agent.deadlineGrace(reading)
		state.lock.Lock()
		now := self.agent.harness.clock.Now()
		if self.finished || self.due.IsZero() || now.Before(self.due) {
			state.lock.Unlock()
			return
		}
		if state.actions[self] && state.current.Revision == reading.Revision && now.Before(grace) {
			reading.GraceEnd = grace
			self.agent.setDeadlineWithLock(reading, now)
		}
		if state.actions[self] && !state.current.Stopped && state.current.FirstReady.IsZero() && now.Before(state.current.GraceEnd) {
			self.due = state.current.GraceEnd
			self.stop = ClockAfterFuncAtAsync(self.agent.harness.clock, self.due, self.expire)
			state.lock.Unlock()
			return
		}
	}
	self.finished = true
	delete(state.actions, self)
	state.lock.Unlock()
	self.cancel()
}

// The host clock wins even while a timer callback is waiting on another goroutine.
func (self *harnessTimedAction) available() bool {
	if self == nil {
		return true
	}
	state := &self.agent.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	return !self.finished && (self.due.IsZero() || self.agent.harness.clock.Now().Before(self.due))
}

// Detach the invocation. No timer survives its job or pending request.
func (self *harnessTimedAction) close() {
	if self == nil {
		return
	}
	state := &self.agent.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	if self.stop != nil {
		self.stop()
		self.stop = nil
	}
	self.finished = true
	delete(state.actions, self)
}

// A call belongs to a later step by its declared output keys. Unknown
// outward and background calls follow the active pass, never a model flag.
func (self *harnessAgent) laterCall(tool HarnessTool, args []byte) bool {
	if self == nil || self.run == nil || self.harness == nil {
		return false
	}
	reading := self.deadlineSnapshot(self.harness.clock.Now())
	if reading.Revision == 0 {
		return false
	}
	if self.laterWork(reading) {
		return true
	}
	plan, _ := self.run.work.deadlinePlan()
	if plan == nil {
		return false
	}
	keys := self.callKeys(tool, args)
	for _, step := range plan.Steps {
		if step.State != AgentWorkDoing || step.Pass != AgentWorkLater {
			continue
		}
		for _, name := range step.Makes {
			if _, matches := harnessCallsConflict(keys, []HarnessToolKey{harnessWorkspaceKey(name, true)}); matches {
				return true
			}
		}
	}
	return false
}

// A native entry on a side branch remains outside the model's context.
// It is written before starting the watcher and on replacement. A restart
// which missed the deadline callback still has the exact closed invocation.
const harnessTimedParkEntry = "ur_later_call"

// The journal pointer, approval and run together identify one local retirement.
type harnessTimedPark struct {
	Run       Id            `json:"run"`
	Agent     Id            `json:"agent"`
	Call      string        `json:"call"`
	Tool      string        `json:"tool,omitempty"`
	Parked    Id            `json:"parked"`
	Approval  Id            `json:"approval"`
	Pass      AgentWorkPass `json:"pass"`
	Withdrawn bool          `json:"local_withdrawal,omitempty"`
}

// Replay creates no approval watcher and runs no formerly pending effect. A call that was not withdrawn is retired too,
// until a reopened run's own watcher takes it up (readmitPark).
func (self *harnessAgent) retireParkWithLock(record harnessTimedPark) {
	state := &self.deadline
	if state.retired == nil {
		state.retired = map[Id]bool{}
		state.retiredCalls = map[Id]bool{}
	}
	if record.Approval != (Id{}) {
		state.retired[record.Approval] = true
	}
	state.retiredCalls[record.Parked] = true
	if record.Withdrawn && record.Tool != "" {
		state.withdrawn = append(state.withdrawn, record.Tool)
	}
}

// Fail closed on malformed, copied or reattributed retirement entries.
func (self *harnessAgent) restoreTimedPark(node *HarnessJournalNode) error {
	var record harnessTimedPark
	if node.Untrusted || node.untrustedAccounting || json.Unmarshal(node.Entry.Field("data"), &record) != nil ||
		record.Pass != AgentWorkLater || record.Parked == (Id{}) || record.Call == "" ||
		record.Agent != self.id || record.Run != self.run.Id() || record.Agent != node.AgentId || record.Run != node.RunId {
		return ErrHarnessReopenUnread
	}
	self.retireParkWithLock(record)
	return nil
}

// Keep only identity and disposition in the journal. No action bytes or secrets.
func (self *harnessAgent) recordTimedPark(view HarnessParkedCall) error {
	record := harnessTimedPark{Run: view.RunId, Agent: view.AgentId, Call: view.CallId, Tool: view.ToolName, Parked: view.Id, Approval: view.ApprovalId,
		Pass: AgentWorkLater, Withdrawn: view.LocalWithdrawal}
	if record.Withdrawn {
		self.deadline.lock.Lock()
		self.retireParkWithLock(record)
		self.deadline.lock.Unlock()
	}
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), harnessTimedParkEntry, data)
	return self.appendJournalNode(self.lifeCtx, entry, nil, false, "", nil)
}

// Check inside the approval's mutex immediately before a fresh reservation.
// This restriction can only veto, never authorize. Existing uses reconcile normally.
func (self *HarnessCall) mayReserve(approval Id) bool {
	if self.agent == nil {
		return true
	}
	state := &self.agent.deadline
	state.lock.Lock()
	blocked := state.retired[approval] || state.retiredCalls[self.parkedInvocation]
	state.lock.Unlock()
	return !blocked && self.timer.available()
}

// Atomically retire the current request. A replacement is recorded separately
// on the same parked id and observed after its preflight returns.
func (self *harnessParkedCalls) withdrawLater(entry *harnessParkedCall) {
	self.stateLock.Lock()
	view := entry.view
	if self.agents[view.AgentId][view.Id] != entry || !view.Later || entry.executing ||
		view.Outcome != "" && view.Outcome != HarnessParkedChanged {
		self.stateLock.Unlock()
		return
	}
	entry.view.Outcome = HarnessParkedWithdrawn
	entry.view.LocalWithdrawal = true
	view = entry.view
	self.stateLock.Unlock()
	entry.cancel()
	if err := entry.agent.recordTimedPark(view); err != nil && !errors.Is(err, context.Canceled) {
		self.harness.log.Warningf("[harness]later withdrawal journal: %v", err)
	}
	if view.ApprovalId != (Id{}) {
		entry.agent.run.emitResolved(view.ApprovalId)
	}
	self.emit(view.AgentId, newHarnessParkedEvent(HarnessEventCallResumed, &view))
}

// A parked request has its own absolute expiry. A later parked action
// also has its withdrawal timer, which covers rechecking keys and jobs.
type harnessParkedDeadlineKey struct{}

// Marks a wait with a bound of its own that the run's limit leaves be: for a stopped command to end, which begins as the
// limit is reached, and for a started enclave to have its import's files back.
type harnessPastRunLimitKey struct{}

// Apply the run limit to cancellable waits. A parked approval can extend
// its call alone. Streams already decoding finish before the next boundary.
// Journal writes must finish their durable append or return their own error.
// A question that pauses the run stands past it (failureChoice).
func (self *harnessAgent) waitLimit(ctx context.Context, wait *HarnessWait, interrupt func(error)) (<-chan struct{}, *harnessTimedAction) {
	if wait.pausesRun || ctx.Value(harnessParkedDeadlineKey{}) != nil || ctx.Value(harnessCheckoutSaveKey{}) != nil ||
		ctx.Value(harnessPastRunLimitKey{}) != nil || wait.Cause == HarnessWaitApproval {
		return nil, nil
	}
	switch wait.Row {
	case "K-5", "K-6", "K-26":
		return nil, nil
	}
	fired := make(chan struct{})
	limit := self.watchCallLimit(func() {
		interrupt(errHarnessWaitRunLimit)
		close(fired)
	})
	if limit == nil {
		return nil, nil
	}
	return fired, limit
}

// Calls end at the run's limit, which a first pass may have in its grace. Nil for a run with no deadline.
func (self *harnessAgent) watchCallLimit(end func()) *harnessTimedAction {
	reading := self.deadlineSnapshot(self.harness.clock.Now())
	if reading.Revision == 0 {
		return nil
	}
	return self.watchRunLimit(reading.FirstReady.IsZero() && (self.spec == nil || !self.spec.laterStep), end)
}

// ctx until the run's limit, for a wait on the person that holds the agent. A parked call's holds nobody, and has the
// approval's own expiry (waitLimit). The returned func ends the watch.
func (self *harnessAgent) withinRunLimit(ctx context.Context) (context.Context, func()) {
	limited, end := context.WithCancelCause(ctx)
	limit := self.watchCallLimit(func() { end(errHarnessWaitRunLimit) })
	return limited, func() {
		limit.close()
		end(nil)
	}
}
