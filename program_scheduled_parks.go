//go:build !ios_extension && !sidecar_http

// K-86 applies to the whole scheduled occurrence. A child and a later
// approval both use the deadline set by the very first parked call.
package sidecar

import "time"

// Share the policy itself. A copy would start an independent countdown
// when a child first encounters a parked action.
func (self *HarnessRun) inheritScheduledParks(parent *HarnessRun) error {
	if self == nil || self.schedule == nil || parent == nil || self.schedule != parent.schedule {
		return ErrProgramScheduleRefused
	}
	policy := parent.parkPolicy.Load()
	if policy == nil || policy.row != "K-86" || policy.limit != self.schedule.pauseLimit {
		return ErrProgramScheduleRefused
	}
	self.parkPolicy.Store(policy)
	return nil
}

// An individual request may expire before the shared limit. Return its
// answer to the agent as usual. A K-86 expiry records the terminal result
// without launching another model turn to report the absence of an answer.
func (self *HarnessRun) scheduledPauseExpired(view *HarnessParkedCall, now time.Time) bool {
	if self == nil || self.schedule == nil || view == nil || view.Outcome != HarnessParkedExpired || view.RunId != self.Id() {
		return false
	}
	policy := self.parkPolicy.Load()
	// This view is only published after expiresAt initializes the policy.
	if policy == nil || policy.row != "K-86" || !view.Expires.Equal(policy.deadline) || now.Before(view.Expires) {
		return false
	}
	life := &self.schedule.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	life.pauseExpired = true
	return true
}

// What a scheduled occurrence takes from a parked call whose watch ended with the call unsettled: its agent closed
// because the device lost the session, as it does when it sleeps. The call never ran, so the occurrence did not
// complete. Past the shared limit it ended there (K-86). Before it, it stopped. An agent closed for another reason,
// such as a child its parent is done with, leaves the occurrence to the work that goes on.
func (self *harnessParkedCalls) unsettledEnd(entry *harnessParkedCall) error {
	run := entry.agent.run
	if run == nil || run.schedule == nil {
		return nil
	}
	self.stateLock.Lock()
	view := entry.view
	self.stateLock.Unlock()
	if view.Outcome != "" && view.Outcome != HarnessParkedChanged {
		return nil
	}
	view.Outcome = HarnessParkedExpired
	if run.scheduledPauseExpired(&view, self.harness.clock.Now()) {
		return ErrProgramSchedulePausedTimeout
	}
	if !entry.agent.lease.admitsWork() {
		return ErrProgramScheduledStopped
	}
	return nil
}

// QD-2192. The failed agent owns a separate reservation for the exact
// linked review. Leave that reservation in place until its registered
// watcher completes. Never create another one on a receipt or a retry.
func (self *programScheduledRun) failedDelivery(agent *harnessAgent, failed *HarnessReview) error {
	if self == nil || agent == nil || agent.run == nil || agent.run.schedule != self || agent.harness == nil ||
		agent.lifeCtx == nil || agent.lifeCtx.Err() != nil || failed == nil || failed.Verdict.Pass {
		return ErrProgramScheduledStopped
	}
	live := agent.harness.parked.pendingDelivery(agent, failed)
	life := &self.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	if !life.started || life.closed || life.outcome != nil || life.pending == 0 {
		return ErrProgramScheduledStopped
	}
	for _, registered := range life.agents {
		if registered != agent {
			continue
		}
		if life.pauseExpired {
			return ErrProgramSchedulePausedTimeout
		}
		if live {
			life.reviewFailed = true
			return nil
		}
	}
	return ErrProgramScheduledStopped
}

// A verdict pointer belongs to one batch on this agent. Match it and
// the run, live approval, original action and outstanding call. A
// canceled entry which has not left the registry is already ineligible.
func (self *harnessParkedCalls) pendingDelivery(agent *harnessAgent, failed *HarnessReview) bool {
	if self == nil || self.harness != agent.harness || self.harness.clock == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.harness.clock.Now()
	for id, entry := range self.agents[agent.id] {
		if entry == nil || entry.agent != agent || entry.failedDelivery != failed || entry.pending == nil ||
			entry.pending.Err() != nil || !entry.reviewRequired || entry.review == nil || entry.review.failed != failed ||
			entry.review.review == nil || entry.review.review.approval == nil || entry.toolCall == nil {
			continue
		}
		view := entry.view
		proof := entry.review.review.approval
		if view.Id == id && id != (Id{}) && view.AgentId == agent.id && view.RunId == agent.run.Id() &&
			view.ApprovalId != (Id{}) && view.CallId != "" && view.CallId == entry.toolCall.Id &&
			(view.Outcome == "" || view.Outcome == HarnessParkedChanged) && now.Before(view.Expires) &&
			proof.RunId == view.RunId && proof.CallId != (Id{}) && proof.ActionSha256 == entry.review.digest &&
			now.UnixMilli() >= proof.CreatedMillis && now.UnixMilli() < proof.ExpiresMillis {
			return true
		}
	}
	return false
}
