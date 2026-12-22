//go:build !ios_extension && !sidecar_http

// QD-2179. A private, single-operation witness. It can only observe
// the scheduled dispatch. It never selects a tier or authorizes a call.
package sidecar

import (
	"context"
	"sync"
)

// A private key set only on the chosen call and its batch wait.
type inferTeeWaitCaptureKey struct{}

// The selected call must be unique and have one complete, matched
// broker charge. A retry or an alternate cannot inherit a lower price.
type inferTeeWaitCapture struct {
	stateLock sync.Mutex
	agent     Id
	run       Id
	original  inferTeeOffer
	offer     inferTeeOffer
	catalog   uint64
	request   Id
	sent      bool
	ambiguous bool
	receipt   *inferTeeWaitReceipt
	complete  func(*inferTeeWaitReceipt)
}

// An ordinary interactive call has no observation.
func inferTeeWaitCaptureOf(ctx context.Context) *inferTeeWaitCapture {
	capture, _ := ctx.Value(inferTeeWaitCaptureKey{}).(*inferTeeWaitCapture)
	return capture
}

// Only an ordinary worker in its live scheduled run may attribute
// a saving. The model call's own admission is independent.
func (self *inferTeeScheduleStep) savingDispatch(ctx context.Context, offer, original inferTeeOffer, eligible bool) (context.Context, *inferTeeWaitCapture) {
	agent := self.agent
	if !eligible || agent == nil || agent.run == nil || agent.run.schedule == nil || !agent.run.scheduleRestricted ||
		scheduledReviewOf(ctx).owner != nil || ctx.Value(approvalScheduleContextKey{}) != agent.run.schedule {
		return ctx, nil
	}
	complete := scheduleSavingSink(ctx, agent, offer)
	if complete == nil {
		return ctx, nil
	}
	capture := &inferTeeWaitCapture{agent: agent.id, run: agent.run.Id(), original: original, offer: offer, complete: complete}
	return context.WithValue(ctx, inferTeeWaitCaptureKey{}, capture), capture
}

// Both of these prices came through the same verified seller selection.
// Do not match calls by their model name or their totals alone.
func (self *inferTeeWaitCapture) matches(call *InferCall, plan *inferTeePlan) bool {
	return call != nil && call.dueOffer != nil && *call.dueOffer == self.original && call.offer != nil && *call.offer == self.offer &&
		call.Name == self.offer.name && call.Entry != nil && call.Entry.Kind == InferCatalogKindTee && call.Entry.Remote != nil &&
		call.Entry.Provider == self.offer.provider && call.Entry.Remote.Weights == self.offer.weights &&
		plan != nil && plan.requestId != (Id{}) && plan.catalogVersion != 0 && plan.scope != nil &&
		plan.scope.provider == self.offer.provider && plan.scope.name == self.offer.name &&
		plan.scope.providerModelId != "" && plan.scope.providerModelId == call.Entry.Remote.ProviderModelId &&
		call.Request != nil && call.Request.AgentId != nil && *call.Request.AgentId == self.agent &&
		call.Request.RunId != nil && *call.Request.RunId == self.run && self.agent != (Id{}) && self.run != (Id{})
}

// An extra attempt includes the case where the first instance was busy.
func (self *inferTeeWaitCapture) begin(call *InferCall, plan *inferTeePlan) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.sent || !self.matches(call, plan) {
		self.ambiguous = true
		return
	}
	self.sent = true
	self.request = plan.requestId
	self.catalog = plan.catalogVersion
}

// Called only at a completely opened model answer after its charge
// check. A tolerated discrepancy still cannot support an amount.
func (self *inferTeeWaitCapture) end(call *InferCall, plan *inferTeePlan, charge *inferTeeCharge, sealed *InferUsage) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.sent || self.ambiguous || self.receipt != nil || !self.matches(call, plan) || plan.requestId != self.request ||
		self.catalog != plan.catalogVersion || charge == nil || !charge.exact || charge.ChargeId == (Id{}) ||
		charge.Usage == nil || sealed == nil || sealed.CacheMiss != nil ||
		sealed.ChargeNanoUsd != 0 || sealed.ProviderChargeNanoUsd != 0 || sealed.CoveredNanoUsd != 0 {
		self.ambiguous = true
		return
	}
	units := *charge.Usage
	units.ChargeNanoUsd, units.ProviderChargeNanoUsd, units.CoveredNanoUsd = 0, 0, 0
	if units != *sealed || units.InputTokens == 0 || units.CachedTokens > units.InputTokens ||
		units.ReasoningTokens > units.OutputTokens || units.CacheWriteTokens != 0 || units.CacheWriteLongTokens != 0 {
		self.ambiguous = true
		return
	}
	self.receipt = &inferTeeWaitReceipt{request: self.request, charge: charge.ChargeId, original: self.original, offer: self.offer, usage: *charge.Usage}
}

// Publish no partial result. An otherwise successful wait whose cost
// cannot be verified marks this device's coverage incomplete.
func (self *inferTeeWaitCapture) publish() {
	self.stateLock.Lock()
	complete := self.complete
	self.complete = nil
	receipt := self.receipt
	if self.ambiguous {
		receipt = nil
	}
	self.stateLock.Unlock()
	if complete != nil {
		complete(receipt)
	}
}
