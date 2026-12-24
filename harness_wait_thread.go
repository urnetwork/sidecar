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
			Next: "Review the request or drop this action.", Where: ThreadWhere{Message: view.Id.String()},
		}
		filing, err := threads.store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved})
		if err != nil {
			self.harness.log.Warningf("[harness]the pending action could not be filed: %v", err)
			continue
		}
		version := filing.Version
		if version.Flagged {
			continue
		}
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

// Only the person's Drop on a matching trusted thread can withdraw an action.
func (self *harnessParkedCalls) dropThread(version *ThreadVersion) {
	thread := version.Thread
	if self == nil || version.Flagged || thread.Kind != ThreadKindWork || thread.What != ThreadWhatParkedCall ||
		thread.State != ThreadStateDropped || thread.Close == nil || thread.Close.By != ThreadCloserPerson ||
		thread.Source.AgentId == nil || thread.Source.RunId == nil {
		return
	}
	id, err := ParseId(thread.Where.Message)
	if err != nil {
		return
	}
	view, withdrawn := self.withdraw(*thread.Source.AgentId, *thread.Source.RunId, id, thread.Id)
	if !withdrawn || view.ApprovalId == (Id{}) || self.harness.approvals == nil {
		return
	}
	// the call is gone, and with it what it asked for (§36.13)
	if err := self.harness.approvals.Withdraw(view.ApprovalId, true); err != nil {
		self.harness.log.Warningf("[harness]approval %s of a dropped call was not taken back: %v", view.ApprovalId, err)
	}
}

// Withdraw an action still waiting, and answer it as it stood. Its request
// for approval is the caller's to take back. Cancel outside the registry lock.
func (self *harnessParkedCalls) withdraw(agentId, runId, id, threadId Id) (HarnessParkedCall, bool) {
	self.stateLock.Lock()
	entry := self.agents[agentId][id]
	if entry == nil || entry.view.RunId != runId || entry.executing ||
		threadId != (Id{}) && entry.threadId != threadId ||
		entry.view.Outcome != "" && entry.view.Outcome != HarnessParkedChanged {
		self.stateLock.Unlock()
		return HarnessParkedCall{}, false
	}
	entry.view.Outcome = HarnessParkedWithdrawn
	view, cancel := entry.view, entry.cancel
	self.stateLock.Unlock()
	cancel()
	self.emit(agentId, newHarnessParkedEvent(HarnessEventCallResumed, &view))
	return view, true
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
		if _, withdrawn := self.withdraw(agentId, entry.view.RunId, entry.view.Id, Id{}); !withdrawn {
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
