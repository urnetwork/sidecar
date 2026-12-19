//go:build !ios_extension && !sidecar_http

// A signed reviewer belongs to one scheduled agent. Neither a provider
// asking for a disclosure nor a worker can enter this role.
package sidecar

import "context"

// Marks the non-dispatching quote during a fresh signed grant check.
type programScheduledReviewRefreshKey struct{}

// Identifies one reviewer call. A worker-model selection clears this key.
type programScheduledReviewKey struct{}

// Only the local origin carries this snapshot. No wire or tool supplies it.
type programScheduledReview struct {
	owner       *programScheduledRun
	name        string
	worker      string
	card        ProgramStandingReviewer
	appointment *harnessReviewAppointment
}

// Copy the exact card for this agent, including family, price and disclosure.
func (self *programScheduledRun) role(name string) programScheduledReview {
	return programScheduledReview{owner: self, name: name, worker: self.models[name], card: self.reviewers[name]}
}

// The private appointment distinguishes separate instances of the same
// agent. No such instance exists on the inner quote path.
func (self programScheduledReview) sameRole(origin *programScheduledRun) bool {
	self.appointment = nil
	return origin != nil && self == origin.role(self.name)
}

// A worker has no reviewer selection.
func scheduledReviewOf(ctx context.Context) programScheduledReview {
	role, _ := ctx.Value(programScheduledReviewKey{}).(programScheduledReview)
	return role
}

// Set only on an individual reviewer check, never the worker's lifetime.
func (self programScheduledReview) context(ctx context.Context) context.Context {
	return context.WithValue(self.owner.modelContext(ctx, self.card.Model), programScheduledReviewKey{}, self)
}

// Return only the reviewer's disclosure. Even where two peers of the same
// family use the same company the grant names the exact selection.
func (self programScheduledReview) disclosed(origin *programScheduledRun, model string) (ProgramStandingAgent, bool) {
	card := self.card
	if self.owner != origin || self.name == "" || self.worker == "" || !self.sameRole(origin) ||
		card.Model != model || model == "" || card.Label != string(ComputeLabelNone) || card.DisclosureId == "" ||
		card.DisclosureVersion == 0 || card.check(DefaultProgramActionSettings()) != nil {
		return ProgramStandingAgent{}, false
	}
	return ProgramStandingAgent{Name: self.name, Model: model, Label: card.Label, DisclosureId: card.DisclosureId, DisclosureVersion: card.DisclosureVersion}, true
}

// Only the enrolled agent that received this appointment may use it.
func (self programScheduledReview) matches(origin *programScheduledRun, agent *harnessAgent) bool {
	return self.owner == origin && self.sameRole(origin) && agent.spec.Name == self.name &&
		agent.spec.Model == self.worker && self.appointment != nil && agent.reviewStart.standing == self.appointment && self.appointment.card == self.card
}

// Never adopt a replacement signed grant, a refreshed deadline or another
// agent's model between a quote and a check. All refreshes run unlocked.
func (self *programScheduledRun) reviewAppointment(name string, worker string) *harnessReviewAppointment {
	role := self.role(name)
	appointment := &harnessReviewAppointment{card: role.card}
	role.appointment = appointment
	appointment.bind = func(ctx context.Context, card ProgramStandingReviewer) (context.Context, error) {
		if ctx.Value(approvalScheduleContextKey{}) != self || ctx.Value(programScheduledReviewRefreshKey{}) != nil ||
			worker == "" || role.worker != worker || !role.sameRole(self) || card != role.card ||
			self.checkWindow(ctx) != nil || !self.currentInference(ctx) {
			return nil, ErrProgramScheduleRefused
		}
		life := &self.life
		life.stateLock.Lock()
		defer life.stateLock.Unlock()
		if !life.started || life.closed || life.outcome != nil || life.pauseExpired || self.checkWindow(ctx) != nil {
			return nil, ErrProgramScheduleRefused
		}
		for _, agent := range life.agents {
			if agent != nil && agent.run != nil && agent.run.schedule == self && agent.run.scheduleRestricted &&
				agent.lifeCtx != nil && agent.lifeCtx.Err() == nil && agent.spec != nil && role.matches(self, agent) {
				return role.context(ctx), nil
			}
		}
		return nil, ErrProgramScheduleRefused
	}
	return appointment
}
