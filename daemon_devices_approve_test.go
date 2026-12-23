//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

// What the daemon's devices methods say of the member's devices (identity_devices_approve_test.go has the core's).

import "testing"

// The reply says of each device what the core's list does: its name, and whether its approvals count (§16.6). `ur
// devices revoke workshop` finds a device by that name.
func TestDaemonDevicesSayWhichCanApprove(t *testing.T) {
	world := newTestNamedDevices(t)
	devices, err := world.core.Devices()
	if err != nil {
		t.Fatal(err)
	}
	replies := daemonDevicesOf(devices)
	if len(replies) != len(world.idListeds) {
		t.Fatalf("the reply lists %d devices, want %d", len(replies), len(world.idListeds))
	}
	for _, reply := range replies {
		got, want := testDeviceListed{name: reply.Name, canApprove: reply.CanApprove}, world.idListeds[reply.SidecarId]
		if got != want {
			t.Errorf("the reply's %s is %+v, want %+v", reply.SidecarId, got, want)
		}
	}
	if target, err := daemonDevicesTarget(world.core, "workshop"); err != nil || target != world.workshop.sidecarId {
		t.Errorf("the device named workshop is %s, %v", target, err)
	}
}
