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
			pending.closeThread(id)
		}
	}
}

// A decision is evidence of settlement. It never claims successful execution.
func (self *harnessParkedCalls) closeThread(id Id) {
	if id == (Id{}) || self.harness.threads == nil {
		return
	}
	store := self.harness.threads.store
	ctx, cancel := context.WithTimeout(context.Background(), store.Settings().EndCheckTimeout)
	defer cancel()
	close := &ThreadClose{By: ThreadCloserEvidence, AtMillis: store.Now().UnixMilli(), Evidence: ThreadEvidenceSettled,
		Text: "The request is no longer waiting."}
	if _, err := store.Close(ctx, id, ThreadStateFinished, close, RecordSourceObserved); err != nil {
		self.harness.log.Warningf("[harness]the decided action's thread did not close: %v", err)
	}
}

// Every request a parked call waited on, the newest last.
func (self *harnessParkedCalls) asked(view *HarnessParkedCall) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry := self.agents[view.AgentId][view.Id]; entry != nil {
		return slices.Clone(entry.approvalIds)
	}
	return threadApprovalIds(nil, []Id{view.ApprovalId})
}

// Only the person's Drop on a matching thread withdraws an action, and with it what it asked for (§36.13): the call
// where it still waits here, and its requests after a restart too, which ended the wait and not them. A thread of a
// tainted run counts as any: a Drop only takes away, and only what that agent of that run asked.
func (self *harnessParkedCalls) dropThread(version *ThreadVersion) {
	thread := version.Thread
	if self == nil || thread.Kind != ThreadKindWork || thread.What != ThreadWhatParkedCall ||
		thread.State != ThreadStateDropped || thread.Close == nil || thread.Close.By != ThreadCloserPerson ||
		thread.Source.AgentId == nil || thread.Source.RunId == nil {
		return
	}
	id, err := ParseId(thread.Where.Message)
	if err != nil {
		return
	}
	agentId, runId := *thread.Source.AgentId, *thread.Source.RunId
	approvalIds, withdrawn := self.withdraw(agentId, runId, id)
	if approvalIds != nil && !withdrawn || self.harness.approvals == nil {
		// it was decided, or runs now
		return
	}
	for _, approvalId := range threadApprovalIds(thread.Where.ApprovalIds, approvalIds) {
		if self.waitsOn(agentId, approvalId) {
			// another call that does the same waits on it too, and it wasn't dropped
			continue
		}
		if err := self.harness.approvals.Withdraw(runId, agentId, approvalId, true); err != nil {
			self.harness.log.Warningf("[harness]approval %s of a dropped call was not taken back: %v", approvalId, err)
		}
	}
}

// Whether a call of the agent still waits on the request.
func (self *harnessParkedCalls) waitsOn(agentId, approvalId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range self.agents[agentId] {
		if entry.view.ApprovalId == approvalId && (entry.view.Outcome == "" || entry.view.Outcome == HarnessParkedChanged) {
			return true
		}
	}
	return false
}

// Withdraw an action still waiting. Answers every request it waited on, nil where no such call is held here, for the
// caller to take back, and whether it still waited. Cancel outside the registry lock.
func (self *harnessParkedCalls) withdraw(agentId, runId, id Id) ([]Id, bool) {
	self.stateLock.Lock()
	entry := self.agents[agentId][id]
	if entry == nil || entry.view.RunId != runId {
		self.stateLock.Unlock()
		return nil, false
	}
	approvalIds := append([]Id{}, entry.approvalIds...)
	if entry.executing || entry.view.Outcome != "" && entry.view.Outcome != HarnessParkedChanged {
		self.stateLock.Unlock()
		return approvalIds, false
	}
	entry.view.Outcome = HarnessParkedWithdrawn
	view, cancel := entry.view, entry.cancel
	self.stateLock.Unlock()
	cancel()
	self.emit(agentId, newHarnessParkedEvent(HarnessEventCallResumed, &view))
	return approvalIds, true
}

// Withdraws every call of a stopped agent that still waits, and ends one that runs again now.
func (self *harnessParkedCalls) stop(agentId Id) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	entries := slices.Collect(maps.Values(self.agents[agentId]))
	self.stateLock.Unlock()
	for _, entry := range entries {
		// the ids of an entry never change
		if _, withdrawn := self.withdraw(agentId, entry.view.RunId, entry.view.Id); !withdrawn {
			entry.cancel()
		}
	}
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
