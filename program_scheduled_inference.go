//go:build !ios_extension && !sidecar_http

// The signed schedule names a model and its current provider disclosure.
// Only the internal model context carries that selection into the router.
package sidecar

import (
	"context"
	"maps"
)

// The exact Check call. Dispatch resolves a separate call every time.
type programScheduledCheckKey struct{}

// Repeat the daemon's signed checks outside the execution lock. A
// newer grant, occurrence, version or selection cannot replace this one.
func (self *programScheduledRun) currentInference(ctx context.Context) bool {
	if self.refresh == nil || self.runnerId == (Id{}) || ctx.Err() != nil {
		return false
	}
	if ctx.Value(programScheduledReviewRefreshKey{}) != nil {
		return false
	}
	start, err := self.refresh(context.WithValue(ctx, programScheduledReviewRefreshKey{}, self))
	if err != nil || start == nil || start.Version == nil || start.Approval == nil || ctx.Err() != nil ||
		start.Approval.Schedule.CheapestBy != self.cheapestBy || !start.Deadline.Equal(self.deadline) || start.RunId != self.root || start.ApprovalId != self.approval ||
		start.Version.EntryId != self.version || start.Approval.Schedule.ProgramId != self.program ||
		start.Approval.Schedule.ScheduleId != self.schedule || start.Approval.Schedule.RunnerSidecarId != self.runnerId ||
		start.Approval.Schedule.ManifestSha256 != self.manifest || start.Approval.RunBudget.Amount < self.runNanoUsd ||
		start.Approval.MonthBudget.Amount < self.monthNanoUsd || !self.namesAgents(start.Approval.Agents) {
		return false
	}
	for _, agent := range start.Approval.Agents {
		if agent == nil {
			return false
		}
	}
	current := start.origin()
	return maps.Equal(current.models, self.models) && maps.Equal(current.fallbacks, self.fallbacks) && maps.Equal(current.disclosures, self.disclosures) && maps.Equal(current.reviewers, self.reviewers)
}

// A preflight may check a declared child before creating it. An actual
// call also needs its own registered agent, run and unchanged model. onPage
// says that the tiers' page asks for the provider, not its own disclosure.
func (self *programScheduledRun) coversInference(ctx context.Context, call *InferCall, disclosure *ComputePolicyDisclosure, onPage bool) bool {
	if self == nil || self.program == (Id{}) || self.schedule == (Id{}) || self.approval == (Id{}) ||
		self.root == (Id{}) || self.version == (Id{}) || ctx.Err() != nil || call == nil || call.Entry == nil ||
		call.Request == nil || call.Request.Binding != nil || disclosure == nil || disclosure.Version == 0 ||
		disclosure.Id != call.Entry.DisclosureId() ||
		call.Entry.Kind != InferCatalogKindDirect && !call.Entry.Kind.personal() {
		return false
	}
	model, _ := ctx.Value(programScheduledModelKey{}).(string)
	role := scheduledReviewOf(ctx)
	approved, found := self.modelDisclosure(model)
	if role.owner != nil {
		approved, found = role.disclosed(self, model)
		if call.Name != model || call.Request.Model != model || len(call.Request.Tools) != 0 {
			return false
		}
	}
	if !found || model == "" || approved.Model != model || approved.Label != string(ComputeLabelNone) ||
		approved.DisclosureId != disclosure.Id {
		return false
	}
	// the approval names who reads the work. Once one page asks for them all, a new wording of the provider's text pauses
	// nothing
	if approved.DisclosureVersion != disclosure.Version && !onPage {
		return false
	}
	// An alias denotes only the catalog's default resolution here. A
	// different explicit effort changes a named model in the manifest.
	if model != call.Name && (model != call.Entry.Alias() || call.Effort != call.Entry.DefaultEffort) {
		return false
	}
	checkOnly := ctx.Value(programScheduledCheckKey{}) == call
	if refresh := ctx.Value(programScheduledReviewRefreshKey{}); refresh != nil {
		// Only the inner quote may use the outer activation. It never
		// opens an agent or dispatches a request to a provider.
		return refresh == self && role.owner == self && role.appointment == nil && checkOnly && call.Request.RunId == nil && call.Request.AgentId == nil &&
			self.checkWindow(ctx) == nil
	}
	if !self.currentInference(ctx) {
		return false
	}
	request := call.Request
	life := &self.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	if life.closed || life.outcome != nil || life.pauseExpired || ctx.Err() != nil {
		return false
	}
	if request.RunId == nil || request.AgentId == nil {
		return role.owner == nil && checkOnly && request.RunId == nil && request.AgentId == nil && self.checkWindow(ctx) == nil
	}
	if !life.started {
		return false
	}
	for _, agent := range life.agents {
		if agent != nil && agent.run != nil && agent.lifeCtx != nil && agent.run.scheduleRestricted &&
			agent.id == *request.AgentId && agent.run.Id() == *request.RunId && agent.run.schedule == self &&
			agent.lifeCtx.Err() == nil && agent.spec != nil {
			if role.owner != nil {
				return role.matches(self, agent) && (checkOnly || request.ToolChoice == "none")
			}
			return checkOnly || self.covers(agent.spec.Name, model)
		}
	}
	return false
}
