//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The device's own host names an exit only by what its verified config holds, and never calls an enclave's input clean
// (DESIGN-COMPUTE §11.8, QD-1991).
func TestEnclaveDeviceEgressObservesOnlyWhatItCanProve(t *testing.T) {
	world := newTestBridgeFileWorld(t)
	target := EnclaveLifecycleTarget{EnclaveId: NewId(), SidecarId: NewId(), Incarnation: 3}
	view := &protocol.EnclaveView{EnclaveId: target.EnclaveId.Bytes(), Incarnation: 3}
	var viewErr error
	host, err := newEnclaveDeviceEgress(world.sidecar, world.filer, &testEnclaveEgressWorld{}, func(_ context.Context, enclaveId Id) (*protocol.EnclaveView, error) {
		if enclaveId != target.EnclaveId {
			t.Errorf("asked for the view of another enclave")
		}
		return view, viewErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if egress := host.DeviceEgress(); egress == nil || egress.args.Gate != world.sidecar || egress.args.Filer != world.filer {
		t.Fatal("the changes go through another gate or filer")
	}
	tagId := NewId()
	for choice, want := range map[string]EnclaveEgressObservation{
		"none":                  {},
		"auto":                  {},
		"direct":                {},
		world.hostId.String():   {ExitSidecarId: world.hostId},
		"tag:" + tagId.String(): {ExitTagId: tagId},
	} {
		facts, err := host.ObserveEnclaveEgress(t.Context(), target, choice)
		if err != nil {
			t.Fatalf("%s: %v", choice, err)
		}
		want.NetworkId, want.Target, want.View, want.Choice = world.sidecar.currentIdentity().NetworkId, target, view, choice
		if *facts != want {
			t.Errorf("%s: %+v, want %+v", choice, facts, want)
		}
	}
	for _, choice := range []string{"stranger", "tag:exits", "tag:", "exits"} {
		if facts, err := host.ObserveEnclaveEgress(t.Context(), target, choice); !errors.Is(err, ErrEnclaveEgressRefused) || facts != nil {
			t.Errorf("%s: %+v, %v", choice, facts, err)
		}
	}
	viewErr = errors.New("the broker did not answer")
	if facts, err := host.ObserveEnclaveEgress(t.Context(), target, "none"); !errors.Is(err, viewErr) || facts != nil {
		t.Errorf("with no view: %+v, %v", facts, err)
	}
}
