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
