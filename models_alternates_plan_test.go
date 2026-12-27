//go:build !ios_extension && !sidecar_http

// Personal subscriptions and broker routes have different authorization paths.
package sidecar

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A compatible name, assurance, effort and saved choice cannot move a
// subscription through the broker checker in either direction.
func TestInferAlternatePlanIsolation(t *testing.T) {
	ctx := t.Context()
	world := newTestAlternateWorld(t)
	world.acks.acknowledge("inference:saygm", 1)
	checker := world.router.checker.(*inferSourceChecker)
	change := &InferModelsChange{Alternates: map[string][]string{testAlternatePrimary: {testAlternateOther}}}
	broker := world.router.brokerCatalog(ctx)
	save, err := checker.alternateChange(ctx, broker, change)
	if err != nil {
		t.Fatal(err)
	}
	if err := save(world.key.read.Key); err != nil {
		t.Fatal(err)
	}
	facts := checker.read(ctx, true)
	primary, err := broker.Resolve(testAlternatePrimary, "")
	if err != nil {
		t.Fatal(err)
	}
	route := &inferAlternate{name: testAlternateOther}
	if got := checker.alternateSelection(ctx, broker, facts, primary, route); got == nil || got.Name != testAlternateOther {
		t.Fatalf("authorized broker control failed: %#v", got)
	}
	for _, name := range []string{testAlternatePrimary, testAlternateOther} {
		// Change only the route kind. Independent policy, disclosure, context
		// or model mismatches must not be the reason for this refusal.
		catalog := broker.derive(func(entry *InferCatalogEntry) *InferCatalogEntry {
			if entry.Name(InferEffortHigh) != name {
				return entry
			}
			alternate := entry.clone()
			alternate.Kind = InferCatalogKindPlan
			return alternate
		})
		personal, err := catalog.Resolve(name, "")
		if err != nil || personal.Entry.Kind != InferCatalogKindPlan {
			t.Fatalf("missing plan row for %s: %v", name, err)
		}
		candidate, err := catalog.Resolve(testAlternatePrimary, "")
		if err != nil {
			t.Fatal(err)
		}
		if save, err := checker.alternateChange(ctx, catalog, change); save != nil || !errors.Is(err, ErrModelsKeyInvalid) {
			t.Errorf("accepted plan %s for the alternate list: %v", name, err)
		}
		for _, once := range []bool{false, true} {
			choice := &inferAlternate{name: testAlternateOther, once: once}
			if got := checker.alternateSelection(ctx, catalog, facts, candidate, choice); got != nil {
				t.Errorf("selected a plan route for %s, once %v: %#v", name, once, got)
			}
		}
	}
	if world.dispatched() != 0 || len(world.asker.asked()) != 0 {
		t.Fatal("checking mixed routes reached a provider or asked for disclosure")
	}
}

// The person is told why a subscription's model takes no alternate and is none, though their list of models shows it.
func TestInferAlternatePlanRefusalSaysWhy(t *testing.T) {
	world := newTestAlternateWorld(t)
	checker := world.router.checker.(*inferSourceChecker)
	subscription := PlanIdChatGpt + "-glm-5.2-high"
	for name, alternate := range map[string]string{testAlternatePrimary: subscription, subscription: testAlternatePrimary} {
		change := &InferModelsChange{Alternates: map[string][]string{name: {alternate}}}
		_, err := checker.alternateChange(t.Context(), world.router.brokerCatalog(t.Context()), change)
		if !errors.Is(err, ErrModelsKeyInvalid) || !strings.Contains(err.Error(), subscription+" is a subscription's model, which has one provider") {
			t.Errorf("naming %s for %s: %v", alternate, name, err)
		}
	}
}

// A gateway's local permission and a turn's private route and charge never
// belong to the wire request or change the recorded request digest.
func TestInferAlternatePrivateMetadata(t *testing.T) {
	request := testInferRequest(testAlternatePrimary, "")
	before, err := SessionRequestSha256Of(request)
	if err != nil {
		t.Fatal(err)
	}
	original, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	request.gatewayPlan = func(string) bool { return true }
	request.turnCharge = &inferTurnCharge{}
	request.alternate = &inferAlternate{name: testAlternateOther, once: true}
	after, err := SessionRequestSha256Of(request)
	if err != nil || before != after {
		t.Fatalf("private metadata changed the request digest: %v", err)
	}
	decorated, err := json.Marshal(request)
	if err != nil || string(decorated) != string(original) {
		t.Fatalf("private metadata reached the wire: %v", err)
	}
	decoded := &InferRequest{}
	if err := json.Unmarshal([]byte(`{"model":"engy-glm-5.2-high","gatewayPlan":true,"turnCharge":{},"alternate":{"name":"saygm-glm-5.2-high","once":true}}`), decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.gatewayPlan != nil || decoded.turnCharge != nil || decoded.alternate != nil {
		t.Fatal("untrusted JSON set private routing or billing metadata")
	}
}
