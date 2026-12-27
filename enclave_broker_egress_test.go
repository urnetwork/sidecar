//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A choice's word is a mode's, a tag by its id or a device of the network, and nothing else is guessed at, before the
// device follows a config too (TestEnclaveDeviceEgressObservesOnlyWhatItCanProve has the rest).
func TestEnclaveRoomEgressExit(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	filer, err := NewBridgeFiler(&BridgeFilerArgs{Sidecar: &Sidecar{}, Config: &enclaveDeviceConfig{device: &Sidecar{}}})
	if err != nil {
		t.Fatal(err)
	}
	host := &enclaveBrokerSource{device: world.sidecar, clock: world.sidecar.clock, state: world.sidecar.verifiedConfigState}
	if host.EnclaveDeviceEgress, err = newEnclaveDeviceEgress(&EnclaveDeviceEgressArgs{
		Device: world.sidecar, Peer: host.egressPeer,
		View: func(context.Context, Id) (*protocol.EnclaveView, error) { return &protocol.EnclaveView{}, nil },
	}, filer, &testEnclaveEgressWorld{}); err != nil {
		t.Fatal(err)
	}
	target := EnclaveLifecycleTarget{EnclaveId: NewEnclaveId(), SidecarId: NewId(), Incarnation: 1}
	tagId := NewId()
	for choice, want := range map[string]*EnclaveEgressObservation{
		"auto": {}, "none": {}, "direct": {},
		"tag:" + tagId.String():               {ExitTagId: tagId},
		"exits":                               nil,
		"tag:exit":                            nil,
		"tag:":                                nil,
		"a device before its config is known": nil,
	} {
		facts, err := host.ObserveEnclaveEgress(t.Context(), target, choice)
		if want == nil {
			if !errors.Is(err, ErrEnclaveEgressRefused) {
				t.Errorf("%q: %v", choice, err)
			}
			continue
		}
		if err != nil || facts.ExitTagId != want.ExitTagId || facts.ExitSidecarId != (Id{}) || facts.InputKnown || facts.TookTainted {
			t.Errorf("%q: %+v, %v", choice, facts, err)
		}
	}
}

// A sponsor's device asks no peer for a word of an enclave's input that its config doesn't admit as that incarnation: a
// device with no connection, and one whose config names no such enclave, know nothing of it. What an admitted one says is
// TestEnclaveDeviceEgressAsksTheRunningIncarnation's.
func TestEnclaveInputReport(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	host := &enclaveBrokerSource{device: world.sidecar, clock: world.sidecar.clock, state: world.sidecar.verifiedConfigState}
	target := EnclaveLifecycleTarget{EnclaveId: NewEnclaveId(), SidecarId: world.hostId, Incarnation: 1}
	if host.admits(target) {
		t.Fatal("a device that is no enclave is admitted as one")
	}
	if link, clientId, err := host.egressPeer(t.Context(), target); err == nil || link != nil || clientId != (Id{}) {
		t.Fatalf("a peer that isn't admitted: %v, %v", clientId, err)
	}
}
