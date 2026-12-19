//go:build !ios_extension && !sidecar_http

// The signed schedule names a model and its current provider disclosure.
// Only the internal model context carries that selection into the router.
package sidecar

import "context"

// The exact Check call. Dispatch resolves a separate call every time.
type programScheduledCheckKey struct{}

// A preflight may check a declared child before creating it. An actual
// call also needs its own registered agent, run and unchanged model.
func (self *programScheduledRun) coversInference(ctx context.Context, call *InferCall, disclosure *ComputePolicyDisclosure) bool {
	if self == nil || self.program == (Id{}) || self.schedule == (Id{}) || self.approval == (Id{}) ||
		self.root == (Id{}) || self.version == (Id{}) || ctx.Err() != nil || call == nil || call.Entry == nil ||
		call.Request == nil || call.Request.Binding != nil || disclosure == nil || disclosure.Version == 0 ||
		disclosure.Id != call.Entry.DisclosureId() || call.Entry.Kind != InferCatalogKindDirect {
		return false
	}
	model, _ := ctx.Value(programScheduledModelKey{}).(string)
	approved, found := self.disclosures[model]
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
	request := call.Request
	life := &self.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	if life.closed || life.outcome != nil {
		return false
	}
	if request.RunId == nil || request.AgentId == nil {
		return checkOnly && request.RunId == nil && request.AgentId == nil
	}
	for _, agent := range life.agents {
		if agent.id == *request.AgentId && agent.run.Id() == *request.RunId && agent.run.schedule == self &&
			agent.lifeCtx.Err() == nil && agent.spec != nil {
			return checkOnly || self.models[agent.spec.Name] == model
		}
	}
	return false
}
