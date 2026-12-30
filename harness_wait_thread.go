//go:build !ios_extension && !sidecar_http

// A thread holds an opaque parked id. Only the original approval can
// authorize execution, even when the person chooses Finish (§36.7).
package sidecar

import (
	"context"
	"maps"
	"slices"
)

// A decision can land during File. Attach the thread or close it on the spot.
func (self *harnessAgent) fileParkedThreads(ctx context.Context) {
	threads, pending := self.harness.threads, self.harness.parked
	if threads == nil || pending == nil {
		return
	}
	for _, view := range self.harness.ParkedCalls(self.run.Id()) {
		if view.AgentId != self.id || view.Outcome != "" && view.Outcome != HarnessParkedChanged {
			continue
		}
		thread := &Thread{
			Kind: ThreadKindWork, What: ThreadWhatParkedCall, Source: harnessThreadSourceOf(self.run.Id(), self.id, self),
			State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson, Found: true,
			Title: "Action waiting for your decision", Why: "The run ended while an action was waiting.",
			Next: "Review the request or drop this action.", Where: ThreadWhere{Message: view.Id.String(), ApprovalIds: pending.asked(view)},
		}
		filing, err := threads.store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved})
		if err != nil {
			self.harness.log.Warningf("[harness]the pending action could not be filed: %v", err)
			continue
		}
		version := filing.Version
		id := version.Thread.Id
		pending.stateLock.Lock()
		entry := pending.agents[self.id][view.Id]
		if entry != nil {
			entry.threadId = id
		}
		pending.stateLock.Unlock()
		if version.Thread.State == ThreadStateDropped {
			pending.dropThread(version)
		} else if entry == nil && version.Thread.State.Counted() {
			pending.closeThread(id, nil)
		}
	}
}

// Closes the threads of the run's calls that no longer wait, which a daemon that died as one was decided left open. It
// runs before the calls a restart took up are watched, since a watched call's own end says what came of it.
func (self *harnessAgent) closeSettledParks(ctx context.Context) {
	// the threads first: a call is known before its thread is filed, so one that parks meanwhile keeps its own
	versions, err := self.harness.threads.store.List(ctx)
	if err != nil {
		if ctx.Err() == nil {
			self.harness.log.Warningf("[harness]the decided actions' threads could not be read: %v", err)
		}
		return
	}
	waiting := map[string]bool{}
	for _, view := range self.harness.ParkedCalls(self.run.Id()) {
		waiting[view.Id.String()] = true
	}
	if ctx.Err() != nil {
		// the agent closes, and its calls leave to wait for the next daemon
		return
	}
	for _, version := range versions {
		thread := version.Thread
		if version.Flagged || !thread.State.Counted() || thread.What != ThreadWhatParkedCall || waiting[thread.Where.Message] ||
			thread.Source.RunId == nil || *thread.Source.RunId != self.run.Id() ||
			thread.Source.AgentId == nil || *thread.Source.AgentId != self.id {
			continue
		}
		self.harness.parked.closeThread(thread.Id, nil)
	}
}

// What settled a parked call, as its thread's evidence says it (§36.7: its Finish is the approval).
func harnessParkedEvidence(call *HarnessParkedCall) string {
	if call == nil {
		return harnessParkedSettled
	}
	if call.isUnknown {
		return "the action may have run, and nothing says how it ended"
	}
	switch call.Outcome {
	case HarnessParkedRan:
		if call.ApprovalId != (Id{}) {
			return "approved, and the action ran"
		}
		return "decided, and the action ran"
	case HarnessParkedRefused:
		return "the action was refused"
	case HarnessParkedDenied:
		return "the request was denied"
	case HarnessParkedExpired:
		return "the request expired"
	case HarnessParkedWithdrawn:
		return "the request was withdrawn"
	}
	return harnessParkedSettled
}

// A decision is evidence of settlement, with what came of it where the call is known. Answers the thread as it then
// stands, nil where it can't be read.
func (self *harnessParkedCalls) closeThread(id Id, call *HarnessParkedCall) *ThreadVersion {
	if id == (Id{}) || self.harness.threads == nil {
		return nil
	}
	store := self.harness.threads.store
	ctx, cancel := context.WithTimeout(context.Background(), store.Settings().EndCheckTimeout)
	defer cancel()
	close := &ThreadClose{By: ThreadCloserEvidence, AtMillis: store.Now().UnixMilli(), Evidence: ThreadEvidenceSettled,
		Text: harnessParkedEvidence(call)}
	version, err := store.Close(ctx, id, ThreadStateFinished, close, RecordSourceObserved)
	if err != nil {
		self.harness.log.Warningf("[harness]the decided action's thread did not close: %v", err)
		return nil
	}
	return version
}

// Every request a parked call waited on, the newest last.
func (self *harnessParkedCalls) asked(view *HarnessParkedCall) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry := self.agents[view.AgentId][view.Id]; entry != nil {
		return entry.askedWithLock()
	}
	return threadApprovalIds(nil, []Id{view.ApprovalId})
}

// The same of the call itself, never nil, with the registry's lock held. One read back after a restart knows its last
// request alone (harness_wait_reopen.go).
func (self *harnessParkedCall) askedWithLock() []Id {
	return threadApprovalIds(append([]Id{}, self.approvalIds...), []Id{self.view.ApprovalId})
}

// Whether a call of the agent that asked for the request still waits on it, and not one that waits on another's.
func (self *harnessParkedCalls) waitsOn(agentId, approvalId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range self.agents[agentId] {
		if entry.view.ApprovalId == approvalId && !entry.shared && (entry.view.Outcome == "" || entry.view.Outcome == HarnessParkedChanged) {
			return true
		}
	}
	return false
}

// The request a trusted thread's parked call waits on, false where the call no longer waits on one here.
func (self *harnessParkedCalls) requestOf(version *ThreadVersion) (Id, bool) {
	thread := version.Thread
	if self == nil || version.Flagged || thread.What != ThreadWhatParkedCall || thread.Source.AgentId == nil {
		return Id{}, false
	}
	id, err := ParseId(thread.Where.Message)
	if err != nil {
		return Id{}, false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.agents[*thread.Source.AgentId][id]
	if entry == nil || entry.threadId != thread.Id || entry.executing || entry.view.ApprovalId == (Id{}) {
		return Id{}, false
	}
	return entry.view.ApprovalId, true
}

// Withdraw an action still waiting. Answers every request it waited on, nil where no such call is held here, for the
// caller to take back, and whether it is withdrawn, now or before. Cancel outside the registry lock.
func (self *harnessParkedCalls) withdraw(agentId, runId, id Id) ([]Id, bool) {
	self.stateLock.Lock()
	entry := self.agents[agentId][id]
	if entry == nil || entry.view.RunId != runId {
		self.stateLock.Unlock()
		return nil, false
	}
	approvalIds := entry.askedWithLock()
	if withdrawn := entry.view.Outcome == HarnessParkedWithdrawn; withdrawn || entry.executing ||
		entry.view.Outcome != "" && entry.view.Outcome != HarnessParkedChanged {
		self.stateLock.Unlock()
		return approvalIds, withdrawn
	}
	entry.view.Outcome = HarnessParkedWithdrawn
	view, cancel := entry.view, entry.cancel
	self.stateLock.Unlock()
	cancel()
	// no message says so, and a restarted daemon must not take the call up
	self.keep(entry, view, false)
	self.emit(agentId, newHarnessParkedEvent(HarnessEventCallResumed, &view))
	return approvalIds, true
}

// Withdraws every call of a stopped agent that still waits, and ends one that runs again now. Answers every request the
// withdrawn ones waited on.
func (self *harnessParkedCalls) stop(agentId Id) []Id {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	entries := slices.Collect(maps.Values(self.agents[agentId]))
	self.stateLock.Unlock()
	asked := []Id{}
	for _, entry := range entries {
		// the ids of an entry never change
		approvalIds, withdrawn := self.withdraw(agentId, entry.view.RunId, entry.view.Id)
		if !withdrawn {
			entry.cancel()
			continue
		}
		for _, approvalId := range approvalIds {
			if !slices.Contains(asked, approvalId) {
				asked = append(asked, approvalId)
			}
		}
	}
	return asked
}

// Recheck after acquiring the invocation keys. A late approval cannot
// consume an authorization after Drop won the race.
func (self *harnessParkedCalls) beginRemake(entry *harnessParkedCall) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry.view.Outcome == HarnessParkedWithdrawn {
		return false
	}
	entry.executing = true
	return true
}

// A replacement request can be withdrawn after the renewed preflight.
func (self *harnessParkedCalls) endRemake(entry *harnessParkedCall) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry.executing = false
}
