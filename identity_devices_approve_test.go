//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Where this device can't answer an approval, an app names one that can: both lists say of each device whether its
// approvals count (§16.6), beside its name, and what a revocation shows says the name too. Without the config's head
// there is no name, and still a list.
func TestMemberDevicesSayWhichCanApprove(t *testing.T) {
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

	type listed struct {
		name       string
		canApprove bool
	}
	check := func(when string, devices []MemberDevice, want map[Id]listed) {
		t.Helper()
		if len(devices) != len(want) {
			t.Fatalf("%s: %+v", when, devices)
		}
		for _, device := range devices {
			if got := (listed{name: device.Name, canApprove: device.CanApprove}); got != want[device.SidecarId] {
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

	want := map[Id]listed{
		net.sponsorDevice.sidecarId: {name: "phone", canApprove: true},
		workshop.sidecarId:          {name: "workshop", canApprove: true},
		suspended.sidecarId:         {name: "old-laptop"},
		unnamed.sidecarId:           {canApprove: true},
	}
	devices, inventory := read()
	check("devices", devices, want)
	check("inventory", inventory, want)
	for _, reply := range daemonDevicesOf(devices) {
		if got := (listed{name: reply.Name, canApprove: reply.CanApprove}); got != want[reply.SidecarId] {
			t.Errorf("the reply's %s is %+v", reply.SidecarId, got)
		}
	}

	// `ur devices revoke workshop` finds it by that name, and what the person confirms says it
	if target, err := daemonDevicesTarget(core, "workshop"); err != nil || target != workshop.sidecarId {
		t.Errorf("the device named workshop is %s, %v", target, err)
	}
	plan, err := core.PreviewDeviceRevoke(t.Context(), workshop.sidecarId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Name != "workshop" {
		t.Errorf("the plan revokes %q", plan.Name)
	}

	client.localHead.Store(nil)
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
