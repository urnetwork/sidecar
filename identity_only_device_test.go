//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The way in is lost with the device while no other device, no code and no admin could let a new one in. A store of its
// own is lost with it whatever else there is. Neither is said before the log and the plan are known.
func TestOnlyDeviceFollowsTheLog(t *testing.T) {
	net := newTestConfigNet(t)
	device := &Sidecar{
		// a plan counts for the network it was answered for
		networkId:      &net.networkId,
		identity:       &SidecarIdentity{SidecarId: net.owner.sidecarId, NetworkId: net.networkId},
		lifecycle:      sidecarLifecycle{state: SidecarStateOnline, generation: 1},
		clock:          newTestConfigClock(),
		log:            NewNoopLogger(),
		eventCallbacks: NewCallbackList[func(sidecarQueuedEvent)](),
	}
	tier := func(limits *QuotaLimits) {
		device.storage.limits.networkId, device.storage.limits.limits = &net.networkId, limits
	}
	told := 0
	device.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventOnlyDevice {
			told += 1
		}
	})
	check := func(what string, only SidecarOnlyDevice, tells int) {
		t.Helper()
		device.tellOnlyDevice()
		if device.OnlyDevice() != only || told != tells {
			t.Fatalf("%s: %q, told %d times", what, device.OnlyDevice(), told)
		}
	}
	tier(&QuotaLimits{Tier: storageTierTeam})
	check("before the log is here", SidecarOnlyDeviceNo, 0)
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	device.authorities.authority = &ConfigAuthority{client: client}
	tier(nil)
	check("before the plan is known", SidecarOnlyDeviceNo, 0)
	tier(&QuotaLimits{Tier: storageTierCommunity})
	check("with the network's store on it", SidecarOnlyDeviceStore, 1)
	tier(&QuotaLimits{Tier: storageTierTeam})
	check("alone", SidecarOnlyDeviceAccess, 2)
	check("still alone", SidecarOnlyDeviceAccess, 2)

	second := net.device("second", net.ownerMemberId)
	net.admitDevice(net.owner, second, 0)
	check("beside a second device", SidecarOnlyDeviceNo, 3)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	check("the second one lost", SidecarOnlyDeviceAccess, 4)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(testConfigRecovery(net.ownerMemberId, "owner")))
	check("with a recovery code", SidecarOnlyDeviceNo, 5)
	tier(&QuotaLimits{Tier: storageTierCommunity})
	check("the store on it again, code or not", SidecarOnlyDeviceStore, 6)
}
