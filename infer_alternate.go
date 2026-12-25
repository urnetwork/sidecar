//go:build !ios_extension && !sidecar_http

// An alternate changes the route, while the rendered request and its recorded
// SHA-256 stay the same (§34.9). The private route comes only from a confirmed
// choice. The path receives the actual entry, name, policy and effort as usual.

package sidecar

import (
	"context"
	"slices"
)

// Private routing authorization, outside the model-visible request.
type inferAlternate struct {
	name string
	once bool
	// The run's own choice of a verified seller (infer_tee_seller_run.go), which no alternate the person named covers.
	seller *inferTeeRunSeller
}

// Capacity includes the provider's rate refusal. A provider stop or pending
// provider decision permits the same move. No other refusal authorizes one,
// and no failure of a call that may have been paid.
func inferCanFailOver(failure *InferError) bool {
	if failure == nil || failure.taken {
		return false
	}
	switch failure.Code {
	case InferErrorCapacity:
		return true
	case InferErrorModelRefused:
		return failure.Reason == "provider_stopped" || failure.Reason == "provider_paused"
	}
	return false
}

// The provider must stay explicitly approved through the last access check.
// A different provider-specific egress cannot weaken the chosen route.
func inferAlternateRefusal(call *InferCall, key *HarnessModelsKeyRead, settings *InferSettings) *InferError {
	if call.Request == nil || call.Request.alternate == nil {
		return nil
	}
	route := call.Request.alternate
	model := call.Request.Model
	if route.seller != nil {
		return route.seller.refusal(call, key, settings)
	}
	primary, err := InferParseModelName(model, settings)
	if err != nil || primary.IsAlias() || primary.Provider == computeLocalProvider || model == call.Name ||
		primary.Model != call.Entry.Model || primary.Effort != call.Effort || route.name != call.Name ||
		key == nil || key.Unreadable || key.Key == nil ||
		!route.once && !slices.Contains(key.Key.Alternates[model], call.Name) {
		return inferRefused(call, "alternate", "this provider is not an approved alternate for this model")
	}
	if key.Key.ModelEgressFor(primary.Provider, false) != key.Key.ModelEgressFor(call.Entry.Provider, false) {
		return inferRefused(call, inferRefusedRuleModelEgress, "the alternate would change the model's egress")
	}
	return nil
}

// Read current policy and the confirmed model choices together.
func (self *inferRouter) alternateSelection(ctx context.Context, primary *InferCatalogResolution, route *inferAlternate) *InferCatalogResolution {
	checker, ok := self.checker.(*inferSourceChecker)
	if !ok || primary == nil || primary.Entry == nil || !primary.Entry.remote() || primary.Entry.Kind.personal() || route == nil {
		return nil
	}
	facts := checker.read(ctx, true)
	return checker.alternateSelection(ctx, self.brokerCatalog(ctx), facts, primary, route)
}

// Check the grant, limits, assurance, egress and disclosure of this exact entry. No run moves to another tier by itself
// (D-PMT-6), so neither does its alternate, its hedge or its other seller.
func (self *inferSourceChecker) alternateSelection(ctx context.Context, catalog *InferCatalog, facts *inferCheckFacts, primary *InferCatalogResolution, route *inferAlternate) *InferCatalogResolution {
	call, err := inferAlternateCall(catalog, primary.Name, route.name)
	if err != nil || primary.Entry.Kind.personal() || call.Entry.Label != primary.Entry.Label || call.Entry.modelTier() != primary.Entry.modelTier() || call.Entry.HarnessStrength != primary.Entry.HarnessStrength ||
		call.Entry.ContextWindow < primary.Entry.ContextWindow || call.Entry.MaxOutput < primary.Entry.MaxOutput ||
		primary.Entry.Tools && !call.Entry.Tools || primary.Entry.StructuredOutput && !call.Entry.StructuredOutput {
		return nil
	}
	call.Request = &InferRequest{Model: primary.Name, alternate: route}
	if _, _, _, refused := self.remoteRefusal(call, facts, false); refused != nil {
		return nil
	}
	if self.checkDisclosure(inferCheckWithoutAsking(ctx), call, facts.policy) != nil {
		return nil
	}
	return &InferCatalogResolution{Name: call.Name, Entry: call.Entry, Effort: call.Effort}
}

// The first eligible provider in the person's order. Read again on each
// attempt so removing one takes effect even while the primary is in flight.
func (self *inferRouter) nextAlternate(ctx context.Context, primary *InferCatalogResolution, tried []string) *InferCatalogResolution {
	checker, ok := self.checker.(*inferSourceChecker)
	if !ok || primary == nil || primary.Entry == nil || !primary.Entry.remote() || primary.Entry.Kind.personal() {
		return nil
	}
	facts := checker.read(ctx, true)
	if facts.keyErr != nil || facts.key == nil || facts.key.Key == nil || facts.key.Unreadable {
		return nil
	}
	var catalog *InferCatalog
	for _, name := range facts.key.Key.Alternates[primary.Name] {
		if slices.Contains(tried, name) {
			continue
		}
		if catalog == nil {
			catalog = self.brokerCatalog(ctx)
		}
		if selection := checker.alternateSelection(ctx, catalog, facts, primary, &inferAlternate{name: name}); selection != nil {
			return selection
		}
	}
	return nil
}

// Recover the original rendering selection only for a stopped or paused
// provider with a callable alternate. The router still refuses that primary.
func (self *inferRouter) refusedPrimary(ctx context.Context, name string) *InferCatalogResolution {
	checker, ok := self.checker.(*inferSourceChecker)
	if !ok {
		return nil
	}
	primary, err := self.baseForModel(ctx, name).Resolve(name, "")
	if err != nil || !primary.Entry.remote() || primary.Entry.Kind.personal() {
		return nil
	}
	call := &InferCall{Entry: primary.Entry, Name: primary.Name, Effort: primary.Effort}
	_, _, _, refused := checker.remoteRefusal(call, checker.read(ctx, true), false)
	if !inferCanFailOver(refused) || self.nextAlternate(ctx, primary, nil) == nil {
		return nil
	}
	return primary
}

// Expose a native router only through a local Harness binding.
func (self *Harness) turnRouter() *inferRouter {
	switch router := self.router.(type) {
	case *inferRouter:
		return router
	case *harnessSidecarRouter:
		actual, err := router.router()
		if err == nil {
			native, _ := actual.(*inferRouter)
			return native
		}
	}
	return nil
}

// Retain the original rendering selection when the primary has an authorized substitute.
func (self *Harness) turnModelEntry(ctx context.Context, name string) (*InferCatalogResolution, error) {
	selection, err := self.modelEntry(ctx, name)
	if err != nil && ctx.Err() == nil {
		if router := self.turnRouter(); router != nil {
			if primary := router.refusedPrimary(ctx, name); primary != nil {
				return primary, nil
			}
		}
	}
	return selection, err
}
