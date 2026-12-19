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
	start, err := self.refresh(ctx)
	if err != nil || start == nil || start.Version == nil || start.Approval == nil || ctx.Err() != nil ||
		!start.Deadline.Equal(self.deadline) || start.RunId != self.root || start.ApprovalId != self.approval ||
		start.Version.EntryId != self.version || start.Approval.Schedule.ProgramId != self.program ||
		start.Approval.Schedule.ScheduleId != self.schedule || start.Approval.Schedule.RunnerSidecarId != self.runnerId ||
		start.Approval.Schedule.ManifestSha256 != self.manifest || start.Approval.RunBudget.Amount < self.runNanoUsd ||
		start.Approval.MonthBudget.Amount < self.monthNanoUsd || len(start.Approval.Agents) != len(self.models) {
		return false
	}
	for _, agent := range start.Approval.Agents {
		if agent == nil {
			return false
		}
	}
	current := start.origin()
	return maps.Equal(current.models, self.models) && maps.Equal(current.disclosures, self.disclosures)
}

// A preflight may check a declared child before creating it. An actual
// call also needs its own registered agent, run and unchanged model.
func (self *programScheduledRun) coversInference(ctx context.Context, call *InferCall, disclosure *ComputePolicyDisclosure) bool {
	if self == nil || self.program == (Id{}) || self.schedule == (Id{}) || self.approval == (Id{}) ||
		self.root == (Id{}) || self.version == (Id{}) || ctx.Err() != nil || call == nil || call.Entry == nil ||
		call.Request == nil || call.Request.Binding != nil || disclosure == nil || disclosure.Version == 0 ||
		disclosure.Id != call.Entry.DisclosureId() ||
		call.Entry.Kind != InferCatalogKindDirect && call.Entry.Kind != InferCatalogKindPlan {
		return false
	}
	model, _ := ctx.Value(programScheduledModelKey{}).(string)
	approved, found := self.modelDisclosure(model)
	if !found || model == "" || approved.Model != model || approved.Label != string(ComputeLabelNone) ||
		approved.DisclosureId != disclosure.Id || approved.DisclosureVersion != disclosure.Version {
		return false
	}
	// An alias denotes only the catalog's default resolution here. A
	// different explicit effort changes a named model in the manifest.
	if model != call.Name && (model != call.Entry.Alias() || call.Effort != call.Entry.DefaultEffort) {
		return false
	}
	checkOnly := ctx.Value(programScheduledCheckKey{}) == call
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
		return checkOnly && request.RunId == nil && request.AgentId == nil && self.checkWindow(ctx) == nil
	}
	if !life.started {
		return false
	}
	for _, agent := range life.agents {
		if agent != nil && agent.run != nil && agent.lifeCtx != nil && agent.run.scheduleRestricted &&
			agent.id == *request.AgentId && agent.run.Id() == *request.RunId && agent.run.schedule == self &&
			agent.lifeCtx.Err() == nil && agent.spec != nil {
			return checkOnly || self.models[agent.spec.Name] == model
		}
	}
	return false
}
