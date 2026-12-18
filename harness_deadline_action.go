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
	agent    *harnessAgent
	due      time.Time
	finished bool
	cancel   func()
	stop     func() bool
}

// Bind the clock early enough to cover a tool's preflight and its job queue.
func (self *harnessAgent) watchLater(cancel func()) *harnessTimedAction {
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	action := &harnessTimedAction{agent: self, cancel: cancel}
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
	if clock.Stopped {
		self.due = now
	}
	if !self.due.IsZero() {
		self.stop = ClockAfterFuncAtAsync(self.agent.harness.clock, self.due, self.expire)
	}
}

// A callback for an older deadline may arrive after a later timer is armed.
func (self *harnessTimedAction) expire() {
	state := &self.agent.deadline
	state.lock.Lock()
	if self.finished || self.due.IsZero() || self.agent.harness.clock.Now().Before(self.due) {
		state.lock.Unlock()
		return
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
	if !reading.FirstReady.IsZero() || self.spec != nil && self.spec.laterStep {
		return true
	}
	plan, _ := self.run.work.deadlinePlan()
	if plan == nil {
		return false
	}
	first, later := false, false
	keys := harnessCallKeys(tool, args)
	for _, step := range plan.Steps {
		if step.State != AgentWorkDoing {
			continue
		}
		if step.Pass != AgentWorkLater {
			first = true
			continue
		}
		later = true
		for _, name := range step.Makes {
			if _, matches := harnessCallsConflict(keys, []HarnessToolKey{harnessWorkspaceKey(name, true)}); matches {
				return true
			}
		}
	}
	return later && !first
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
	Parked    Id            `json:"parked"`
	Approval  Id            `json:"approval"`
	Pass      AgentWorkPass `json:"pass"`
	Withdrawn bool          `json:"local_withdrawal,omitempty"`
}

// Replay never creates an approval watcher or runs a formerly pending effect.
func (self *harnessAgent) retireParkWithLock(record harnessTimedPark) {
	state := &self.deadline
	if state.retired == nil {
		state.retired = map[Id]bool{}
		state.retiredCalls = map[string]bool{}
	}
	if record.Approval != (Id{}) {
		state.retired[record.Approval] = true
	}
	state.retiredCalls[record.Call] = true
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
	record := harnessTimedPark{Run: view.RunId, Agent: view.AgentId, Call: view.CallId, Parked: view.Id, Approval: view.ApprovalId,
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
	blocked := state.retired[approval] || state.retiredCalls[self.toolCallId]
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
