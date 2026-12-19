//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"strings"
	"testing"
)

// End to end through the guarded daemon path and the signed member
// config. Unknown fields, including unrelated nested values, survive.
func TestInferCacheLongerDaemon(t *testing.T) {
	var set *DaemonMethod
	for _, method := range DaemonInferMethods(nil) {
		if method.Name == DaemonMethodModelsSet {
			set = method
		}
	}
	if set == nil || !set.Confirm || !set.Network {
		t.Fatal("missing network or confirmation guard")
	}
	world := newTestMemberConfigWorld(t)
	core := &Sidecar{}
	registration := newSidecarComputeRegistration(sidecarModelsComponentName, func(core *Sidecar) (*sidecarModels, error) {
		return &sidecarModels{sidecar: core, settings: world.settings, infer: world.infer, store: world.store}, nil
	}, nil)
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{registration}))
	world.vault.put(world.phone, []byte(`{"version":1,"harness":{"other":"keep"}}`))
	call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: []byte(`{"network":"lab","cache_longer":"off"}`), Network: "lab", NetworkId: NewId(), Sidecar: core}
	if _, err := set.Handler(t.Context(), call); err == nil {
		t.Fatal("unconfirmed write accepted")
	}
	call.Confirmed = true
	if _, err := set.Handler(t.Context(), call); err == nil {
		t.Fatal("missing peer id accepted")
	}
	off := HarnessCacheLongerOff
	after, err := core.InferSetModels(t.Context(), &InferModelsChange{CacheLonger: &off})
	if err != nil || after.CacheLonger != off || after.CacheLongerLine != HarnessCacheLongerLine {
		t.Fatalf("confirmed app choice %v %v", after, err)
	}
	if got := core.HarnessCacheLonger(t.Context()); got != HarnessCacheLongerOff {
		t.Fatal("setting did not stick")
	}
	config, err := world.store.Read(t.Context())
	if err != nil || !strings.Contains(string(config.Bytes()), `"other":"keep"`) {
		t.Fatal("lost unrelated setting")
	}
	auto := HarnessCacheLongerAuto
	other := true
	if _, err := core.InferSetModels(t.Context(), &InferModelsChange{CacheLonger: &auto, TeeOnly: &other}); err == nil {
		t.Fatal("accepted another change with one confirmation")
	}
}
