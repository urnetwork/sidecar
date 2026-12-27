//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a start over leaves the owner of a hosted network whose only device it was: the log keeps the lost device's
// genesis, so the new one is let in by the recovery code after its 72 h, and with no code by nothing it can sign,
// however long it waits. The page that offers the start over says so before the person presses.
func TestAnOwnersOnlyDeviceStartedOverIsLetInByItsCodeAlone(t *testing.T) {
	net := newTestConfigNet(t)
	world := newRecoverTestWorldOn(t, net, true, nil)
	newDevice := net.device("started over", world.memberId)
	otherOwner := net.device("another owner", testConfigId("another owner"))
	for range 3 {
		for _, statement := range []struct {
			signedType bridge.SignedType
			body       func() proto.Message
		}{
			{signedType: bridge.SignedType_SIGNED_SIDECAR_ADMIT, body: func() proto.Message { return net.admission(newDevice, nil, false, 0, 0) }},
			{signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE, body: func() proto.Message {
				return net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)
			}},
			{signedType: bridge.SignedType_SIGNED_MEMBER_ADMIT, body: func() proto.Message { return net.memberAdmitStatement("another owner") }},
		} {
			if verdict := net.post(newDevice, statement.signedType, statement.body()); verdict.Accepted() {
				t.Errorf("%s by the new device itself took effect", statement.signedType)
			}
			if verdict, _ := net.propose(newDevice, statement.signedType, statement.body()); verdict.Accepted() {
				t.Errorf("%s proposed by the new device itself was taken", statement.signedType)
			}
		}
		if net.log.State().SidecarRow(newDevice.sidecarId) != nil || net.log.State().SidecarRow(otherOwner.sidecarId) != nil || world.sidecar.Admitted() {
			t.Fatal("a device no one let in is admitted")
		}
		world.wait(365 * 24 * testConfigHourMs)
	}

	result := world.mustRecover(SidecarRecoveryPending)
	if !result.Proposal || world.sidecar.Admitted() {
		t.Fatalf("the code let the new device in at once: %+v", result)
	}
	world.wait(72 * testConfigHourMs)
	if activated := net.activate(result.StatementId); !activated.Accepted() {
		t.Fatalf("the activation: %v", activated.Refusal)
	}
	world.mustRecover(SidecarRecoveryAnchored)
	if !world.sidecar.Admitted() {
		t.Fatal("the code did not let the new device in")
	}
}

// A member outside the AdminSet waits for nothing with a code; without one an admin lets the new device in, as any new
// device of theirs.
func TestAMembersOnlyDeviceStartedOverIsLetInByTheCodeOrAnAdmin(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	world.mustRecover(SidecarRecoveryAnchored)
	if !world.sidecar.Admitted() {
		t.Fatal("the code did not let the new device in")
	}

	world = newRecoverTestWorld(t, false)
	newDevice := world.net.device("started over", world.memberId)
	admission := func() *protocol.SidecarAdmit { return world.net.admission(newDevice, nil, false, 0, 0) }
	if verdict := world.net.post(newDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission()); verdict.Accepted() {
		t.Error("the new device let itself in")
	}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission())
	if world.net.log.State().SidecarRow(newDevice.sidecarId) == nil {
		t.Error("an admin did not let the new device in")
	}
}
