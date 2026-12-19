//go:build !ios_extension && !sidecar_http

// Check private request lifetimes at the personal subscription boundary.
package sidecar

import (
	"context"
	"testing"
)

// A subscription must stay on its own authorization and payment path.
// No route, token count or broker capacity check is needed.
func TestHarnessHedgeSkipsPlan(t *testing.T) {
	world := newTestAlternateWorld(t)
	route := testHedgeRoute(t, world, HarnessHedgeOn)
	primary := *route.primary
	primary.Entry = primary.Entry.clone()
	primary.Entry.Kind = InferCatalogKindPlan
	if selected := route.agent.turnRoute(t.Context(), route.request, &primary); selected != nil {
		t.Fatal("opened a broker turn for a subscription")
	}
	if world.router.nextAlternate(t.Context(), &primary, nil) != nil ||
		world.router.alternateSelection(t.Context(), &primary, &inferAlternate{name: testAlternateOther, once: true}) != nil {
		t.Fatal("looked up broker routes for a subscription")
	}
	if world.dispatched() != 0 {
		t.Fatal("dispatched a subscription through a broker")
	}
}

// A broker capacity move copies only the ordinary request. Its two attempts
// require independent settlement, and neither can inherit a gateway plan grant.
func TestHarnessHedgeDropsGatewayPlan(t *testing.T) {
	world := newTestAlternateWorld(t)
	route := testHedgeRoute(t, world, HarnessHedgeOff)
	route.request.gatewayPlan = func(string) bool { return true }
	world.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		if call.Name == testAlternatePrimary {
			return newInferError(InferErrorCapacity, "rate limited")
		}
		return testInferAnswer("moved")(ctx, call, emit)
	}
	winner, event, err := route.choose(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer winner.cancel()
	if winner.hedge || winner.selection.Name != testAlternateOther || event.Text != "moved" {
		t.Fatal("missing approved capacity move")
	}
	testInferDrain(t, winner.events)
	calls := world.direct.called()
	if len(calls) != 2 || route.request.gatewayPlan == nil {
		t.Fatal("expected two attempts and an unchanged original request")
	}
	first, second := calls[0].Request, calls[1].Request
	if first.gatewayPlan != nil || second.gatewayPlan != nil {
		t.Fatal("broker received the private plan grant")
	}
	if first.turnCharge == nil || second.turnCharge == nil || first.turnCharge == second.turnCharge {
		t.Fatal("broker attempts shared their settlements")
	}
}
