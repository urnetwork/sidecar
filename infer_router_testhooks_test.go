//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// A router with a test around its calls (infer_router_testhooks.go).

import (
	"context"
	"errors"
	"testing"
)

// A bound router that keeps what each call was admitted under.
type testAroundRouter struct {
	InferRouter
	admitted []*InferCatalogResolution
	observed []*inferDispatchedCall
}

// A call nobody observes, kept with no resolution.
func (self *testAroundRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	return self.inferObserved(ctx, request, nil, nil)
}

// Keeps what the call was admitted under, and answers nothing.
func (self *testAroundRouter) inferObserved(_ context.Context, _ *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error) {
	self.admitted, self.observed = append(self.admitted, expected), append(self.observed, observed)
	return nil, nil
}

// A router with a test around its calls still tells a weak model from a strong one: it binds each call to the selection
// and dispatch the Harness gives, and a router that binds none is refused.
func TestInferRouterAroundKeepsTheSelection(t *testing.T) {
	inner, seen, held := &testAroundRouter{}, 0, errors.New("the test answered")
	router, err := NewInferRouterAroundForTest(inner, func(ctx context.Context, request *InferRequest, open InferOpenForTest) (<-chan *InferEvent, error) {
		seen++
		if request.Model == "held" {
			return nil, held
		}
		return open(ctx, request)
	})
	if err != nil {
		t.Fatal(err)
	}
	selection := &InferCatalogResolution{Name: "weak", Entry: &InferCatalogEntry{HarnessStrength: HarnessStrengthWeak}}
	if strength := (&Harness{router: router}).selectionStrength(selection); strength != HarnessStrengthWeak {
		t.Fatalf("the weak model runs as %s", strength)
	}
	bound, dispatched := router.(harnessSelectionRouter), &inferDispatchedCall{}
	if _, err := bound.inferObserved(t.Context(), &InferRequest{Model: "weak"}, selection, dispatched); err != nil {
		t.Fatal(err)
	}
	if _, err := bound.inferObserved(t.Context(), &InferRequest{Model: "held"}, selection, dispatched); !errors.Is(err, held) {
		t.Fatalf("the test's own answer became %v", err)
	}
	if seen != 2 || len(inner.admitted) != 1 || inner.admitted[0] != selection || inner.observed[0] != dispatched {
		t.Fatalf("%d calls passed the test and the router admitted %d under another selection", seen, len(inner.admitted))
	}
	if _, err := NewInferRouterAroundForTest(struct{ InferRouter }{InferRouter: inner}, func(ctx context.Context, request *InferRequest, open InferOpenForTest) (<-chan *InferEvent, error) {
		return open(ctx, request)
	}); err == nil {
		t.Fatal("a router that binds no selection was taken")
	}
}
