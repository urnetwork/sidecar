//go:build !js && !ios && !android && !sdk_mobile_bind

// storage.status's owner_device (QD-1877; DESIGN-UI.md ST1, ST12, ST17): an Owner's device answers it, as §7.9's store
// designation reads "an Owner's device"; a member's device, an Owner's read_only device and a device with no verified
// config do not; and no other storage method carries it.

package sidecar

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestDaemonStorageStatusSaysWhetherThisIsAnOwnersDevice(t *testing.T) {
	net := newTestConfigNet(t)
	_, memberDevice := net.consentedMember("a member")
	readOnly := net.device("an owner's read only device", net.ownerMemberId)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	state := net.log.State()
	instance, _, _ := enrolledInstance(t)
	methods := daemonStorageMethodsByName(newDispatchTestDaemon(t))

	// storage.status on sidecarId's daemon, with state as its verified config (nil: none stands)
	status := func(sidecarId Id, state *ConfigState) (*Sidecar, *DaemonStorageReply) {
		t.Helper()
		sidecar := newTestStorageSidecar(t, instance, sidecarId)
		sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if state != nil {
			sidecar.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: state})
		}
		reply, err := callDaemonStorage(t, methods[DaemonMethodStorageStatus], sidecar, &DaemonStorageStatusParams{}, false)
		if err != nil || reply.Storage == nil || reply.Refusal != nil {
			t.Fatalf("status: %+v %v", reply, err)
		}
		if reply.OwnerDevice != sidecar.StorageOwnerDevice() {
			t.Fatalf("owner_device %t, StorageOwnerDevice %t", reply.OwnerDevice, sidecar.StorageOwnerDevice())
		}
		return sidecar, reply
	}

	if _, reply := status(net.owner.sidecarId, nil); reply.OwnerDevice {
		t.Error("an Owner's device with no verified config")
	}
	owner, reply := status(net.owner.sidecarId, state)
	if !reply.OwnerDevice {
		t.Fatal("an Owner's device is not")
	}
	encoded, err := json.Marshal(reply)
	if err != nil || !strings.Contains(string(encoded), `"owner_device":true`) {
		t.Fatalf("the reply's JSON: %s %v", encoded, err)
	}
	if _, reply := status(memberDevice.sidecarId, state); reply.OwnerDevice {
		t.Error("a member's device")
	}
	if _, reply := status(readOnly.sidecarId, state); reply.OwnerDevice {
		t.Error("an Owner's read_only device")
	}

	// another method's reply carries the state alone
	cache, err := callDaemonStorage(t, methods[DaemonMethodStorageCache], owner, &DaemonStorageCacheParams{Cache: "none"}, false)
	if err != nil || cache.Storage == nil || cache.OwnerDevice {
		t.Fatalf("cache: %+v %v", cache, err)
	}
	if encoded, err := json.Marshal(cache); err != nil || strings.Contains(string(encoded), "owner_device") {
		t.Fatalf("the cache reply's JSON: %s %v", encoded, err)
	}
}
