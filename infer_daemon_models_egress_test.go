//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"encoding/json"
	"errors"
	"testing"
)

// Only the control preview carries the selected id. The set compares its explicit id to the resolved network.
func TestDaemonModelsEgressNetworkBinding(t *testing.T) {
	var settings, set *DaemonMethod
	for _, method := range DaemonInferMethods(nil) {
		switch method.Name {
		case DaemonMethodModelsSettings:
			settings = method
		case DaemonMethodModelsSet:
			set = method
		}
	}
	if settings == nil || !settings.Network || set == nil || !set.Network || !set.Confirm {
		t.Fatal("the daemon's network-scoped model settings methods are missing their guards")
	}
	world := newTestMemberConfigWorld(t)
	core := &Sidecar{}
	registration := newSidecarComputeRegistration(sidecarModelsComponentName, func(core *Sidecar) (*sidecarModels, error) {
		return &sidecarModels{sidecar: core, settings: world.settings, infer: world.infer, store: world.store}, nil
	}, nil)
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{registration}))
	world.vault.put(world.phone, []byte(`{"version":1,"models":{"egress":{"default":"auto"}}}`))

	networkA, networkB := Id{15: 1}, Id{15: 2}
	call := &DaemonCall{
		Hello:     &DaemonHello{Mode: DaemonModeControl},
		Params:    json.RawMessage(`{"network":"lab","egress_preview":true}`),
		Network:   "lab",
		NetworkId: networkA,
		Sidecar:   core,
	}
	result, err := settings.Handler(t.Context(), call)
	preview, ok := result.(*DaemonModelsEgressPreview)
	if err != nil || !ok || preview.NetworkId != networkA || preview.Egress["default"] != ModelEgressAuto {
		t.Fatalf("preview for the resolved network: %+v, %v", result, err)
	}
	call.NetworkId = Id{}
	if _, err := settings.Handler(t.Context(), call); !errors.Is(err, errDaemonModelsEgressNetwork) {
		t.Fatalf("preview without a resolved network: %v", err)
	}
	call.NetworkId = networkA
	call.Hello = &DaemonHello{Mode: DaemonModeHook}
	if _, err := settings.Handler(t.Context(), call); !errors.Is(err, errDaemonModelsEgressNetwork) {
		t.Fatalf("hook preview: %v", err)
	}
	call.Params = json.RawMessage(`{"network":"lab"}`)
	if result, err := settings.Handler(t.Context(), call); err != nil {
		t.Fatal(err)
	} else if _, ok := result.(*InferModelsSettings); !ok {
		t.Fatalf("ordinary settings reply changed type: %T", result)
	}

	call.Hello = &DaemonHello{Mode: DaemonModeControl}
	call.Confirmed = true
	for _, fixture := range []struct {
		requested string
		resolved  Id
		refusal   error
	}{
		{resolved: networkA, refusal: errDaemonModelsEgressNetwork},
		{requested: "lab", resolved: networkB, refusal: errDaemonModelsEgressNetwork},
		{requested: networkA.String(), resolved: networkB, refusal: errDaemonModelsEgressNetwork},
		{requested: networkA.String(), resolved: networkA, refusal: errDaemonModelsSetUnderHarness},
	} {
		params := &DaemonModelsSetParams{Network: fixture.requested, InferModelsChange: InferModelsChange{
			Egress: &InferModelEgressChange{Provider: "default", Choice: ModelEgressDevice},
		}}
		raw, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		call.Params = raw
		call.Network, call.NetworkId = fixture.requested, fixture.resolved
		if _, err := set.Handler(t.Context(), call); !errors.Is(err, fixture.refusal) {
			t.Fatalf("write %q against %s: %v", fixture.requested, fixture.resolved, err)
		}
	}
	if world.vault.writeCount != 0 {
		t.Fatal("a refused change reached the vault")
	}
}
