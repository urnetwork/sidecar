//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
	"maps"
	"testing"
)

// The models.set change reaches the ordinary models writer and edits only the named egress entry, even on a retry.
func TestInferModelsSetEgress(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	core := &Sidecar{}
	registration := newSidecarComputeRegistration(sidecarModelsComponentName, func(core *Sidecar) (*sidecarModels, error) {
		return &sidecarModels{sidecar: core, settings: world.settings, infer: world.infer, store: world.store}, nil
	}, nil)
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{registration}))

	initial := &InferModelsChange{Egress: &InferModelEgressChange{Provider: "default", Choice: ModelEgressDevice}}
	if _, err := core.InferSetModels(t.Context(), initial); err != nil {
		t.Fatal(err)
	}
	world.vault.beforeWrite = func() {
		world.vault.put(world.laptop, []byte(`{"version":1,"models":{"egress":{"default":"device","other":"auto"},"future":1.00}}`))
	}
	provider := &InferModelsChange{Egress: &InferModelEgressChange{Provider: "fixture", Choice: "exit:studio"}}
	written, err := core.InferSetModels(t.Context(), provider)
	want := map[string]ModelEgress{"default": ModelEgressDevice, "fixture": "exit:studio", "other": ModelEgressAuto}
	if err != nil || !maps.Equal(written.Egress, want) {
		t.Fatalf("written egress: %+v, %v", written, err)
	}
	read, err := ReadHarnessModelsKey(t.Context(), world.storeOf(t, world.laptop), world.settings, world.infer)
	if err != nil || read.Unreadable || !maps.Equal(InferModelsSettingsOf(read.Key, read).Egress, want) {
		t.Fatalf("laptop settings: %+v, %v", read, err)
	}
	if got, want := world.vault.writeCount, 2; got != want {
		t.Fatalf("vault writes = %d, want %d", got, want)
	}
}

// A malformed selection cannot write an entry, and old settings replies still omit the optional field.
func TestInferModelsEgressChangeValidation(t *testing.T) {
	for _, selection := range []InferModelEgressChange{
		{Provider: "default", Choice: ""},
		{Provider: "local", Choice: ModelEgressAuto},
		{Provider: "fixture", Choice: "auto:USA"},
		{Provider: "", Choice: ModelEgressAuto},
	} {
		key := &HarnessModelsKey{}
		err := (&InferModelsChange{Egress: &selection}).Apply(key)
		if !errors.Is(err, ErrModelsKeyInvalid) || key.Egress != nil {
			t.Fatalf("selection %+v left key %+v with %v", selection, key, err)
		}
	}
	encoded, err := json.Marshal(InferModelsSettingsOf(&HarnessModelsKey{}, nil))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	if _, found := fields["egress"]; found {
		t.Fatalf("settings without explicit egress: %s", encoded)
	}
}
