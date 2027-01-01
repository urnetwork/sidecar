//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The device's look at a room that is joining, where the room's Hello ends while its answer is on the way.

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// §11.7 step 9: a room joins over a route that moves, and a move ends its Hello. A look whose Hello ended before its
// answer was read says nothing of the room, so the launch looks again and doesn't end the room. An answer that names
// other keys, or a client that another Sidecar holds, still ends it.
func TestEnclaveHealthLooksAgainWhereTheHelloEnded(t *testing.T) {
	pair, _, deviceIdentity, roomIdentity := newTestAdmissionPair(t)
	device, room := pair.add(deviceIdentity, nil), pair.add(roomIdentity, nil)
	bootstrap, _ := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	otherKeys, _ := testEnclaveKeys(t)
	server, err := NewEnclaveEvidenceServer(&EnclaveEvidenceServerArgs{
		// a room answers its keys alone, with no quote
		room: true, Bootstrap: bootstrap,
		OfflineInput: func(Id) protocol.EnclaveOfflineInput {
			return protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_TAKEN
		},
		Egress:    func(Id) *EnclaveEgressReport { return &EnclaveEgressReport{Mode: EnclaveEgressAuto} },
		Authorize: func(peerId Id) bool { return peerId == deviceIdentity.sidecarId },
		Quote: func(context.Context, []byte) (*protocol.EnclaveEvidenceAnswer, error) {
			return &protocol.EnclaveEvidenceAnswer{Keys: keys}, nil
		},
		Readiness: func() EnclaveReadiness { return EnclaveReadiness{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	if err := server.Attach(&SidecarEnv{Ctx: t.Context(), Subprotocol: room.subprotocol}); err != nil {
		t.Fatal(err)
	}
	answered, ends := 0, true
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name != "enclave.provision.health.answered" || key != room.sidecarId.String() {
			return
		}
		answered++
		if ends {
			device.subprotocol.forgetPeer(room.clientId)
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	if err := device.subprotocol.EnsureHello(t.Context(), Id(room.clientId)); err != nil {
		t.Fatal(err)
	}
	identity, ok := device.subprotocol.PeerIdentity(Id(room.clientId))
	if !ok {
		t.Fatal("no Hello stands with the room")
	}
	attempt := &enclaveAttempt{
		host: &EnclaveProvisioner{
			EnclaveProvisionSource: &importRoomsTestPeerSource{dispatcher: device.subprotocol, clientId: Id(room.clientId)},
			verifier:               &EnclaveVerifier{formats: DefaultEnclaveFormatSettings(), supportLog: SupportLogOrNone(nil)},
		},
		review: EnclaveLaunchReview{Role: "agents"}, role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
		state: &EnclaveProvisionState{Bootstrap: bootstrap}, keys: keys, identity: identity.IdentityPublicKey,
		target: EnclaveLifecycleTarget{EnclaveId: testConfigId("joining"), SidecarId: room.sidecarId, Incarnation: 1},
	}
	look := func() error {
		t.Helper()
		if err := device.subprotocol.EnsureHello(t.Context(), Id(room.clientId)); err != nil {
			t.Fatal(err)
		}
		before := answered
		report, err := attempt.health(t.Context())
		if report != nil {
			t.Fatalf("a room that serves nothing yet is ready: %v", report)
		}
		if err == nil && answered != before+1 {
			t.Fatalf("the room was not asked")
		}
		return err
	}
	if err := look(); err != nil {
		t.Errorf("a Hello that ended as the answer came ended the launch: %v", err)
	}
	ends = false
	if err := look(); err != nil {
		t.Errorf("the next look: %v", err)
	}
	attempt.keys = otherKeys
	if err := look(); !errors.Is(err, ErrEnclaveEvidenceInvalid) {
		t.Errorf("a room with other keys: %v", err)
	}
	attempt.keys, attempt.target.SidecarId = keys, testConfigId("another room")
	if err := look(); !errors.Is(err, ErrEnclaveEvidenceInvalid) {
		t.Errorf("a client of another Sidecar: %v", err)
	}
}
