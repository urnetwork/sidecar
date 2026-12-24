//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a list says of one device.
type testDeviceListed struct {
	name       string
	canApprove bool
}

// A core on a member's phone, and what a list says of each of the member's devices: one that is suspended, and one
// with no name.
type testNamedDevices struct {
	core      *Sidecar
	net       *testEnclaveNet
	client    *ConfigClient
	workshop  testConfigDevice
	idListeds map[Id]testDeviceListed
}

func newTestNamedDevices(t *testing.T) *testNamedDevices {
	t.Helper()
	core, net := newTestRemoteHarnessRoster(t)
	workshop := net.admitRemoteHarnessDevice("workshop")
	suspended := net.admitRemoteHarnessDevice("suspended")
	unnamed := net.admitRemoteHarnessDevice("unnamed")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: suspended.sidecarId.Bytes(), SuspendId: aclTestSuspendId("named device"),
	})
	client := core.MemberReplica().Config()
	net.holdConfigNames(client, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: net.sponsorDevice.sidecarId.Bytes(), Name: "phone"},
		{SidecarId: workshop.sidecarId.Bytes(), Name: "workshop"},
		{SidecarId: suspended.sidecarId.Bytes(), Name: "old-laptop"},
	}})
	core.stateLock.Lock()
	core.lifecycle.state = SidecarStateOffline
	core.stateLock.Unlock()
	testMemberDeviceCover(client)
	return &testNamedDevices{core: core, net: net, client: client, workshop: workshop, idListeds: map[Id]testDeviceListed{
		net.sponsorDevice.sidecarId: {name: "phone", canApprove: true},
		workshop.sidecarId:          {name: "workshop", canApprove: true},
		suspended.sidecarId:         {name: "old-laptop"},
		unnamed.sidecarId:           {canApprove: true},
	}}
}

// Where this device can't answer an approval, an app names one that can: both lists say of each device whether its
// approvals count (§16.6), beside its name, and what a revocation shows says the name too. Without the config's head
// there is no name, and still a list. The daemon's list says the same (daemon_devices_approve_test.go).
func TestMemberDevicesSayWhichCanApprove(t *testing.T) {
	world := newTestNamedDevices(t)
	core, net, want := world.core, world.net, world.idListeds
	check := func(when string, devices []MemberDevice, want map[Id]testDeviceListed) {
		t.Helper()
		if len(devices) != len(want) {
			t.Fatalf("%s: %+v", when, devices)
		}
		for _, device := range devices {
			if got := (testDeviceListed{name: device.Name, canApprove: device.CanApprove}); got != want[device.SidecarId] {
				t.Errorf("%s: %s is %+v, want %+v", when, device.SidecarId, got, want[device.SidecarId])
			}
		}
	}
	read := func() ([]MemberDevice, []MemberDevice) {
		t.Helper()
		devices, err := core.Devices()
		if err != nil {
			t.Fatal(err)
		}
		scope, err := core.CaptureMemberDeviceScope(t.Context(), net.networkId, net.member, net.sponsorDevice.sidecarId)
		if err != nil {
			t.Fatal(err)
		}
		inventory, err := scope.Devices(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return devices, inventory.Devices()
	}

	devices, inventory := read()
	check("devices", devices, want)
	check("inventory", inventory, want)
	// what the person confirms says the name
	plan, err := core.PreviewDeviceRevoke(t.Context(), world.workshop.sidecarId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Name != "workshop" {
		t.Errorf("the plan revokes %q", plan.Name)
	}

	world.client.localHead.Store(nil)
	for id, row := range want {
		row.name = ""
		want[id] = row
	}
	devices, inventory = read()
	check("devices with no head", devices, want)
	check("inventory with no head", inventory, want)
}

// A plan's rows say which device each is, and only its device rows: a key or a repo keeps its own name.
func TestDeviceRevokeRowsAreNamed(t *testing.T) {
	named, unknown := NewId(), NewId()
	items := []DeviceRevokeItem{
		{Effect: DeviceRevokeEffectPark, Kind: DeviceRevokeKindDevice, Id: named.Bytes(), Position: 5},
		{Effect: DeviceRevokeEffectPark, Kind: DeviceRevokeKindDevice, Id: unknown.Bytes(), Position: 6},
		{Effect: DeviceRevokeEffectKey, Kind: DeviceRevokeKindKey, Id: named.Bytes(), Name: "ssh", Position: 7},
		{Effect: DeviceRevokeEffectVoid, Kind: DeviceRevokeKindRevocation, Id: named.Bytes(), Position: 8},
		{Effect: DeviceRevokeEffectPark, Kind: DeviceRevokeKindDevice, Id: []byte{1}, Position: 9},
	}
	nameDeviceRevokeItems(items, map[Id]string{named: "workshop"})
	got := []string{}
	for _, item := range items {
		got = append(got, item.Name)
	}
	if want := []string{"workshop", "", "ssh", "", ""}; !slices.Equal(got, want) {
		t.Errorf("the rows are named %q, want %q", got, want)
	}
}
