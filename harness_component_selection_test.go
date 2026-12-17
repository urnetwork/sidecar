//go:build !ios_extension && !sidecar_http

package sidecar

import "testing"

// The native adapter requires a selection and passes it through signed policy admission before dispatching.
func TestHarnessSidecarRouterForwardsSignedSelection(t *testing.T) {
	const name = "directtest-test-model-35b-high"
	ctx := t.Context()
	world, measured, _ := testInferHarnessStrengthCheck(t)
	host := &Sidecar{log: NewNoopLogger()}
	registration := newSidecarComputeRegistration(computeInferComponentName, func(_ *Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: world.router}, nil
	}, nil)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration}))
	t.Cleanup(host.closeComputeComponents)
	router := &harnessSidecarRouter{sidecar: host}
	resolve := func() *InferCatalogResolution {
		t.Helper()
		catalog, err := router.Catalog(ctx)
		if err != nil {
			t.Fatal(err)
		}
		selected, err := catalog.Resolve(name, "")
		if err != nil {
			t.Fatal(err)
		}
		return selected
	}
	selected := resolve()
	if entry := selected.Entry; !entry.matchesPolicyModel() || entry.policyModel.policy != measured ||
		entry.HarnessStrength != HarnessStrengthWeak || entry.Remote.ProviderModelId != "test/model-35b" {
		t.Fatalf("initial selection = %+v", entry)
	}
	request := testInferRequest(name, "")
	events, err := router.infer(ctx, request, nil)
	testInferErrorOf(t, err, InferErrorModelRefused)
	if events != nil || world.dispatched() != 0 {
		t.Fatal("the wrapper dispatched without a selection")
	}

	replacement := testInferHarnessStrengthReplacement(t)
	world.policy.setPolicy(replacement, nil)
	events, err = router.infer(ctx, request, selected)
	refused := testInferErrorOf(t, err, InferErrorModelRefused)
	if events != nil || refused.Reason != inferRefusedRuleSelectionChanged || refused.Model != name ||
		world.dispatched() != 0 || world.budgets.asked != 0 || len(world.policy.operations) != 0 {
		t.Fatalf("stale wrapper selection reached admission or dispatch: %s for %s", refused.Reason, refused.Model)
	}

	fresh := testInferRequest(name, "")
	events, err = router.infer(ctx, fresh, resolve())
	if err != nil || events == nil {
		t.Fatalf("fresh selection did not dispatch: %v", err)
	}
	received := testInferDrain(t, events)
	if len(received) == 0 || received[len(received)-1].Kind != InferEventEnd {
		t.Fatalf("fresh selection did not complete: %+v", received)
	}
	calls := world.direct.called()
	if len(calls) != 1 || world.dispatched() != 1 || calls[0].Name != name || calls[0].Request != fresh ||
		calls[0].Policy != replacement || calls[0].Entry.HarnessStrength != HarnessStrengthStrong ||
		calls[0].Entry.Remote.ProviderModelId != "test/repinned-model" {
		t.Fatalf("the wrapper did not dispatch the new pin and strength: %+v", calls)
	}
}
