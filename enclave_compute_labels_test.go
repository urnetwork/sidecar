//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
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
