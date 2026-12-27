//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Each device of the member has the name the config's current head gives it, and the list is whole without one.
func TestDevicesHaveTheConfigsNames(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	net.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: net.peer.sidecarId.Bytes(), Name: "studio"},
		{SidecarId: net.other.sidecarId.Bytes(), Name: "theirs"},
	}})
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	device := &Sidecar{
		identity:  &SidecarIdentity{SidecarId: net.host.sidecarId},
		lifecycle: sidecarLifecycle{state: SidecarStateOffline, generation: 1},
	}
	device.authorities.authority = &ConfigAuthority{client: client}

	check := func(what string, name string) {
		t.Helper()
		devices, err := device.Devices()
		if err != nil {
			t.Fatal(err)
		}
		if len(devices) != 2 || devices[0].SidecarId != net.host.sidecarId || devices[1].SidecarId != net.peer.sidecarId {
			t.Fatalf("%s: the devices are %+v", what, devices)
		}
		if devices[0].Name != "" || devices[1].Name != name {
			t.Errorf("%s: the names are %q and %q, not %q", what, devices[0].Name, devices[1].Name, name)
		}
	}
	check("with no head held", "")
	base := net.log.State().Base()
	held := configClientLocalHead{version: base.GetConfigVersion(), head: net.view().Head()}
	copy(held.chain[:], base.GetConfigHeadSha256())
	client.localHead.Store(&held)
	check("with the head", "studio")
	// the head of another version names nothing now
	stale := held
	stale.version += 1
	client.localHead.Store(&stale)
	check("with an older head", "")
}

// "Storage full on" names the device whose own store is full: this one, where a Community network keeps its storage.
func TestAFullStoreOfThisDeviceHasItsName(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	net.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: net.host.sidecarId.Bytes(), Name: "studio"},
	}})
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	base := net.log.State().Base()
	held := configClientLocalHead{version: base.GetConfigVersion(), head: net.view().Head()}
	copy(held.chain[:], base.GetConfigHeadSha256())
	client.localHead.Store(&held)
	device := newTestStorageStatusSidecar(t, &testStorageClock{now: time.Unix(1_800_000_000, 0)})
	device.setIdentity(nil, &SidecarIdentity{SidecarId: net.host.sidecarId})
	device.authorities.authority = &ConfigAuthority{client: client}
	full := false
	device.RegisterStorageStatusSource("service", func(state *SidecarStorageState) { state.Full = full })
	if state := device.StorageStatus(); state.Mode != string(StorageModeIsland) || !state.HolderThis || state.Holder != "" {
		t.Fatalf("a store with room is shown as %+v", state)
	}
	full = true
	if state := device.StorageStatus(); state.Holder != "studio" {
		t.Fatalf("a full store is on %q", state.Holder)
	}
}
