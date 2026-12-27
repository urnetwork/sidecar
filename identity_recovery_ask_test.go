//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The question comes where the device is all the person has: not beside a second one, and not once a code counts.
func TestAsksRecoveryCodeFirstOnTheOnlyDevice(t *testing.T) {
	net := newTestConfigNet(t)
	device := &Sidecar{
		networkId:      &net.networkId,
		identity:       &SidecarIdentity{SidecarId: net.owner.sidecarId, NetworkId: net.networkId},
		lifecycle:      sidecarLifecycle{state: SidecarStateOnline, generation: 1},
		clock:          newTestConfigClock(),
		log:            NewNoopLogger(),
		settings:       DefaultSidecarSettings(),
		eventCallbacks: NewCallbackList[func(sidecarQueuedEvent)](),
	}
	device.settings.RecoveryBindings = true
	check := func(what string, asks bool) {
		t.Helper()
		if device.AsksRecoveryCodeFirst() != asks {
			t.Fatalf("%s: asks %t", what, !asks)
		}
	}
	check("before the log is here", false)
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	device.authorities.authority = &ConfigAuthority{client: client}
	check("alone", true)
	second := net.device("second", net.ownerMemberId)
	net.admitDevice(net.owner, second, 0)
	check("beside a second device", false)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	check("the second one lost", true)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(testConfigRecovery(net.ownerMemberId, "owner")))
	check("with a recovery code", false)
}
