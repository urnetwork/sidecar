//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// What a device says of its own exit and of its enclaves' input (enclave_egress_device.go).

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The device's own host names an exit only by what its verified config holds, and never calls an enclave's input clean
// (DESIGN-COMPUTE §11.8, QD-1991).
func TestEnclaveDeviceEgressObservesOnlyWhatItCanProve(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	target := EnclaveLifecycleTarget{EnclaveId: NewId(), SidecarId: NewId(), Incarnation: 3}
	view := &protocol.EnclaveView{EnclaveId: target.EnclaveId.Bytes(), Incarnation: 3}
	var viewErr error
	host, err := newEnclaveDeviceEgress(&EnclaveDeviceEgressArgs{
		Device: world.sidecar,
		View: func(_ context.Context, enclaveId Id) (*protocol.EnclaveView, error) {
			if enclaveId != target.EnclaveId {
				t.Errorf("asked for the view of another enclave")
			}
			return view, viewErr
		},
	}, world.filer, &testEnclaveEgressWorld{})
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

// What the device takes as an incarnation's word: the answer of the very incarnation the settings name, asked by a device
// of its sponsor's. Any other answer, and none, is no report (DESIGN-COMPUTE §11.8, QD-1991).
func TestEnclaveDeviceEgressAsksTheRunningIncarnation(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	pair, _, sponsorIdentity, enclaveIdentity := newTestAdmissionPair(t)
	sponsor, enclave := pair.add(sponsorIdentity, nil), pair.add(enclaveIdentity, nil)
	bootstrap, bootstrapArgs := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	report, sponsored := protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_NONE, true
	held := &EnclaveEgressReport{Mode: EnclaveEgressNone, Reason: EnclaveEgressReasonUnread}
	server, err := NewEnclaveEvidenceServer(&EnclaveEvidenceServerArgs{
		Bootstrap: bootstrap, Authorize: func(Id) bool { return true },
		Quote: func(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
			return &protocol.EnclaveEvidenceAnswer{Evidence: nonce, Keys: keys}, nil
		},
		OfflineInput: func(peerId Id) protocol.EnclaveOfflineInput {
			if peerId != sponsorIdentity.sidecarId || !sponsored {
				return protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_UNSPECIFIED
			}
			return report
		},
		Egress: func(peerId Id) *EnclaveEgressReport {
			if peerId != sponsorIdentity.sidecarId || !sponsored {
				return nil
			}
			return held
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Attach(&SidecarEnv{Ctx: t.Context(), Subprotocol: enclave.subprotocol}); err != nil {
		t.Fatal(err)
	}
	target := EnclaveLifecycleTarget{EnclaveId: bootstrapArgs.EnclaveId, SidecarId: enclaveIdentity.sidecarId, Incarnation: bootstrapArgs.Incarnation}
	state := &EnclaveProvisionState{Incarnation: target.Incarnation, SidecarId: &target.SidecarId, Bootstrap: bootstrap}
	settings := &testEnclaveEgressWorld{file: &EnclaveSettingsFile{EnclaveId: target.EnclaveId, Incarnations: []*EnclaveProvisionState{state}}}
	var peerErr error
	asked := 0
	host, err := newEnclaveDeviceEgress(&EnclaveDeviceEgressArgs{
		Device: world.sidecar,
		View:   func(context.Context, Id) (*protocol.EnclaveView, error) { return &protocol.EnclaveView{}, nil },
		Peer: func(ctx context.Context, target EnclaveLifecycleTarget) (*Subprotocol, Id, error) {
			asked += 1
			if peerErr != nil {
				return nil, Id{}, peerErr
			}
			return sponsor.subprotocol, Id(enclave.clientId), sponsor.subprotocol.EnsureHello(ctx, Id(enclave.clientId))
		},
	}, world.filer, settings)
	if err != nil {
		t.Fatal(err)
	}
	observe := func(when string, choice string, known bool, taken bool) {
		t.Helper()
		facts, err := host.ObserveEnclaveEgress(t.Context(), target, choice)
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if facts.InputKnown != known || facts.TookTainted != taken {
			t.Errorf("%s: known %t, taken %t, want %t, %t", when, facts.InputKnown, facts.TookTainted, known, taken)
		}
	}
	observe("a clean incarnation", "direct", true, false)
	report = protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_TAKEN
	observe("one that took some", "auto", true, true)
	observe("a move to none", "none", false, false)
	if asked != 2 {
		t.Errorf("the incarnation was asked %d times, want 2: a move to none needs no word of it", asked)
	}
	if answer := host.AskEnclaveEgress(t.Context(), target); answer.Report == nil || *answer.Report != *held || !answer.InputKnown || !answer.TookTainted {
		t.Errorf("asked for its mode it said %+v", answer)
	}
	for _, said := range []*EnclaveEgressReport{
		{Mode: "open"}, {Mode: EnclaveEgressExits}, {Mode: EnclaveEgressExits, Exit: "sidecar:me"}, {Mode: EnclaveEgressAuto, Exit: "tag:me"},
		{Mode: EnclaveEgressAuto, Reason: EnclaveEgressReasonUnread}, {Mode: EnclaveEgressNone, Reason: "all is well"},
	} {
		held = said
		if answer := host.AskEnclaveEgress(t.Context(), target); answer.Report != nil || !answer.InputKnown {
			t.Errorf("%+v was taken as %+v", said, answer.Report)
		}
	}
	held = &EnclaveEgressReport{}
	if answer := host.AskEnclaveEgress(t.Context(), target); answer.Report == nil || answer.Report.Mode != "" {
		t.Errorf("between two modes it said %+v", answer)
	}
	sponsored = false
	if answer := host.AskEnclaveEgress(t.Context(), target); *answer != (EnclaveEgressAnswer{}) {
		t.Errorf("another's device was told %+v", answer)
	}
	observe("one that gives another's device no report", "auto", false, false)
	sponsored = true
	state.Bootstrap = append([]byte("another "), bootstrap...)
	observe("one of another boot", "auto", false, false)
	state.Bootstrap = bootstrap
	target.SidecarId = NewId()
	observe("one of another sidecar", "auto", false, false)
	target.SidecarId = enclaveIdentity.sidecarId
	target.Incarnation += 1
	observe("one the settings do not hold", "auto", false, false)
	target.Incarnation -= 1
	peerErr = errors.New("no session with it")
	observe("one out of reach", "auto", false, false)
	peerErr = nil
	observe("the same one again", "auto", true, true)
	server.Close()
	observe("one that stopped answering", "auto", false, false)
}

// An app that hosts no bridge files an enclave's mode too: the device's gate finds the act's lookup, the bridge's own
// where it registered one, and neither once the choices are gone (DESIGN-COMPUTE §11.8, §16.6).
func TestEnclaveEgressLookupsStandWithoutABridge(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	egress, err := NewEnclaveEgress(&EnclaveEgressArgs{Gate: world.sidecar, Filer: world.filer, Settings: &testEnclaveEgressWorld{}})
	if err != nil {
		t.Fatal(err)
	}
	registered := func(kind SidecarActionKind) *sidecarEffectLookupEntry {
		world.sidecar.records.stateLock.Lock()
		defer world.sidecar.records.stateLock.Unlock()
		return world.sidecar.records.effectLookups[kind]
	}
	remove := registerEnclaveEgressLookups(world.sidecar, egress, world.filer)
	if change := registered(SidecarActionEgressChange); change == nil || !change.componentOwned || registered(SidecarActionEnclaveEgressDirect) == nil {
		t.Error("an egress choice's acts have no lookup without a bridge")
	}
	remove()
	if registered(SidecarActionEgressChange) != nil || registered(SidecarActionEnclaveEgressDirect) != nil {
		t.Error("a lookup outlived its choices")
	}
	removeBridge := world.filer.Register()
	bridgeOwn := registered(SidecarActionEgressChange)
	remove = registerEnclaveEgressLookups(world.sidecar, egress, world.filer)
	if registered(SidecarActionEgressChange) != bridgeOwn {
		t.Error("the bridge's own lookup was replaced")
	}
	remove()
	if registered(SidecarActionEgressChange) != bridgeOwn {
		t.Error("the bridge's own lookup went with the choices")
	}
	removeBridge()
}
