//go:build !ios_extension && !sidecar_http

// A Go app and Bridge's list of devices (listeners_view.go), which no page's http build has.

package sidecar

import (
	"testing"
)

// Bridge's list has the devices alone: a running Go app is a line under the one it runs on (Q-WASM-14).
func TestAGoAppsSidecarIsNoDeviceOfTheList(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("m")
	delegation := net.allowGoApp(laptop, "notes", member, 2)
	process := net.startGoApp(delegation, "notes 1")

	devices := func(viewerId Id) map[Id]bool {
		config, err := ListenersViewConfigOf(&ListenersViewSource{State: net.log.State()}, viewerId)
		if err != nil {
			t.Fatal(err)
		}
		devices := map[Id]bool{}
		for _, device := range config.Devices {
			devices[device.SidecarId] = true
		}
		return devices
	}
	if listed := devices(laptop.sidecarId); listed[process.sidecarId] || !listed[laptop.sidecarId] || !listed[net.owner.sidecarId] {
		t.Errorf("the list of the device that runs it: %v", listed)
	}
	if listed := devices(process.sidecarId); !listed[process.sidecarId] {
		t.Errorf("a Go app's own list leaves itself out: %v", listed)
	}
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if deviceId, ok := acl.GoAppDevice(process.sidecarId); !ok || deviceId != laptop.sidecarId {
		t.Errorf("it runs on %s, %t", deviceId, ok)
	}
}
