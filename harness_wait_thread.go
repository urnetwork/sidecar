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

// A decision is evidence of settlement. It never claims successful execution. Answers the thread as it then stands, nil
// where it can't be read.
func (self *harnessParkedCalls) closeThread(id Id) *ThreadVersion {
	if id == (Id{}) || self.harness.threads == nil {
		return nil
	}
	store := self.harness.threads.store
	ctx, cancel := context.WithTimeout(context.Background(), store.Settings().EndCheckTimeout)
	defer cancel()
	close := &ThreadClose{By: ThreadCloserEvidence, AtMillis: store.Now().UnixMilli(), Evidence: ThreadEvidenceSettled,
		Text: harnessParkedSettled}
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
		return slices.Clone(entry.approvalIds)
	}
	return threadApprovalIds(nil, []Id{view.ApprovalId})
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
// caller to take back, and whether it is withdrawn, now or before. Cancel outside the registry lock.
func (self *harnessParkedCalls) withdraw(agentId, runId, id Id) ([]Id, bool) {
	self.stateLock.Lock()
	entry := self.agents[agentId][id]
	if entry == nil || entry.view.RunId != runId {
		self.stateLock.Unlock()
		return nil, false
	}
	approvalIds := append([]Id{}, entry.approvalIds...)
	if withdrawn := entry.view.Outcome == HarnessParkedWithdrawn; withdrawn || entry.executing ||
		entry.view.Outcome != "" && entry.view.Outcome != HarnessParkedChanged {
		self.stateLock.Unlock()
		return approvalIds, withdrawn
	}
	entry.view.Outcome = HarnessParkedWithdrawn
	view, cancel := entry.view, entry.cancel
	self.stateLock.Unlock()
	cancel()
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
