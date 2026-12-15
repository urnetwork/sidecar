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

// models.egresses answers what Sidecar.ModelEgresses lists on the call's network, once this device stands on its read
// policy, and refuses before then; it is a network-scoped read, no Confirm method, and its params are read strictly.
func TestDaemonModelsEgresses(t *testing.T) {
	var egresses *DaemonMethod
	for _, method := range DaemonInferMethods(nil) {
		if method.Name == DaemonMethodModelsEgresses {
			egresses = method
		}
	}
	if egresses == nil || !egresses.Network || egresses.Confirm {
		t.Fatal("models.egresses is missing or not a network-scoped read")
	}
	call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: json.RawMessage(`{"network":"lab"}`), Network: "lab", Sidecar: &Sidecar{}}
	if _, err := egresses.Handler(t.Context(), call); !errors.Is(err, ErrComputePolicyUnread) {
		t.Fatalf("models.egresses before the policy is read: %v", err)
	}

	world, install := testModelEgressStandingDevice(t)
	install()
	call.Sidecar = world.sidecar
	result, err := egresses.Handler(t.Context(), call)
	reply, ok := result.(*DaemonModelsEgressesReply)
	if err != nil || !ok || len(reply.Choices) != 2 || reply.Choices[0].Egress != ModelEgressDevice || reply.Choices[0].RefusedBy != "" ||
		reply.Choices[1].Egress != ModelEgressAuto || reply.Choices[1].RefusedBy != "" {
		t.Fatalf("models.egresses on a standing device: %+v, %v", result, err)
	}
	encoded, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(encoded), `{"choices":[{"egress":"device","address_kind":"device"},{"egress":"auto","address_kind":"network_exit"}]}`; got != want {
		t.Fatalf("models.egresses's json %s, want %s", got, want)
	}

	call.Params = json.RawMessage(`{"network":"lab","provider":"engy"}`)
	if _, err := egresses.Handler(t.Context(), call); !errors.Is(err, errDaemonInferParams) {
		t.Fatalf("models.egresses with a param it does not take: %v", err)
	}
}
