//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The names a statement gives the member's enclaves (enclave_compute_labels.go).

import (
	"context"
	"slices"
	"testing"
)

// A statement names each enclave from the member's own settings, one with no running incarnation too, and an enclave
// that no settings of this member hold stays unknown. ENC's registration is what installs the source.
func TestEnclaveSettingsNameComputeCharges(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	studio, builds, other := testConfigId("studio"), testConfigId("builds"), testConfigId("other member's")
	directory.save(t, world.laptop, studio, "studio")
	directory.save(t, world.laptop, builds, "build-room")
	labeler := NewComputeLabeler(ctx, &ComputeLabelSources{Enclaves: store.computeEnclaveNames}, nil, nil, nil)
	for _, want := range []struct {
		enclaveId *Id
		text      string
		trust     ComputeNameTrust
	}{
		{enclaveId: &studio, text: "studio", trust: ComputeNamePlain},
		{enclaveId: &builds, text: "build-room", trust: ComputeNamePlain},
		{enclaveId: &other, text: computeNameUnknownText, trust: ComputeNameUnknown},
		{enclaveId: nil, text: computeNameNoneText, trust: ComputeNamePlain},
	} {
		if name := labeler.Enclave(want.enclaveId); name.Text != want.text || name.Trust != want.trust {
			t.Fatalf("an enclave is named %+v, want %q %s", name, want.text, want.trust)
		}
	}
	if sources := newComputeLabelSources(&Sidecar{}, computeLabelSourcesRegistrations); sources.Enclaves == nil {
		t.Fatal("no owner installs the enclaves' names")
	}
}

// A removal takes the settings and leaves the charges, which keep the name the member's device wrote last. What an
// enclave wrote in the file names nothing, and an enclave no settings of this member ever held stays unknown.
func TestEnclaveSettingsNameChargesOfRemovedEnclaves(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	kept, removed, forged, other := testConfigId("kept"), testConfigId("removed"), testConfigId("forged"), testConfigId("other member's")
	directory.save(t, world.laptop, kept, "studio")
	directory.save(t, world.laptop, removed, "first-name")
	directory.save(t, world.laptop, removed, "harbor-bench")
	directory.put(EnclaveSettingsPath(removed), world.enclave, []byte("not the member's settings"))
	directory.put(EnclaveSettingsPath(removed), world.laptop, nil)
	directory.put(EnclaveSettingsPath(forged), world.enclave, []byte("not the member's settings"))
	directory.put(EnclaveSettingsPath(forged), world.laptop, nil)
	asked := [][]Id{}
	client := &ComputeClient{sources: &ComputeLabelSources{
		Enclaves: store.computeEnclaveNames,
		RemovedEnclaves: func(ctx context.Context, enclaveIds []Id) (map[Id]string, error) {
			asked = append(asked, enclaveIds)
			return store.computeRemovedEnclaveNames(ctx, enclaveIds)
		},
	}}
	labeler := client.labeler(ctx, &kept, &removed, nil, &removed, &forged, &other)
	for enclaveId, want := range map[Id]string{kept: "studio", removed: "harbor-bench", forged: computeNameUnknownText, other: computeNameUnknownText} {
		if name := labeler.Enclave(&enclaveId); name.Text != want {
			t.Errorf("an enclave is named %+v, want %q", name, want)
		}
	}
	if len(asked) != 1 || !slices.Equal(asked[0], []Id{removed, forged, other}) {
		t.Errorf("the settings were asked for the names of %v", asked)
	}
	// a view whose enclaves are all named reads no removed one's settings
	if name := client.labeler(ctx, &kept, nil).Enclave(&kept); name.Text != "studio" || len(asked) != 1 {
		t.Errorf("a kept enclave is named %+v after %d reads", name, len(asked))
	}
	store.settings.SettingsRemovedNameMaxCount = 0
	if names, err := store.computeRemovedEnclaveNames(ctx, []Id{removed}); err != nil || len(names) != 0 {
		t.Errorf("past the most names one view reads: %v, %v", names, err)
	}
	if sources := newComputeLabelSources(&Sidecar{}, computeLabelSourcesRegistrations); sources.RemovedEnclaves == nil {
		t.Error("no owner installs the removed enclaves' names")
	}
}
