//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
)

// The network's devices, as an app's overlay reads them.
func testAppServiceOverlay(world *testPageOverlayWorld, names map[string]uint32) *appServiceOverlay {
	world.network.names = names
	return newAppServiceOverlay(world.network, world.overlay, func() *BridgeNameZones {
		return &BridgeNameZones{Zones: []string{testCalendarOwnZone, "team.users.example"}, PublishedNames: []string{"open"}}
	}, func() map[Id]string {
		return map[Id]string{world.peerId: "nas", world.network.identity.SidecarId: "phone", NewId(): "open"}
	})
}

// A private name of the network's device answers here and on any port it is asked for, through a window to that device
// alone; when the rules stop linking the device, nothing is dialed and what is open ends.
func TestAppServiceOverlayReachesADevicesPrivateName(t *testing.T) {
	world := newTestPageOverlayWorld(t, func(settings *PageOverlaySettings) { settings.EveryPort = true })
	octets := world.address.Addr().As4()
	raw := uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
	overlay := testAppServiceOverlay(world, map[string]uint32{"nas": raw, "open": raw})
	for host, private := range map[string]bool{
		"nas." + testCalendarOwnZone: true, "NAS." + testCalendarOwnZone + ".": true, "nas.team.users.example": true, "phone." + testCalendarOwnZone: true,
		"open." + testCalendarOwnZone: false, "app." + testCalendarOwnZone: false, "dav.nas." + testCalendarOwnZone: false, "nas.other.example": false, testCalendarOwnZone: false,
	} {
		if overlay.PrivateName(host) != private {
			t.Errorf("%s: private is %v", host, !private)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), testPageTimeout)
	defer cancel()
	target := netip.AddrPortFrom(world.address.Addr(), 5006)
	if _, err := overlay.Dial(ctx, target); !errors.Is(err, ErrAppServiceOverlayRefused) {
		t.Fatalf("an address no name answered: %v", err)
	}
	if _, _, err := overlay.Resolve(ctx, "phone."+testCalendarOwnZone); err == nil {
		t.Fatal("this device itself has a way")
	}
	address, held, err := overlay.Resolve(ctx, "nas."+testCalendarOwnZone)
	if err != nil || !held || address != world.address.Addr() {
		t.Fatalf("the device's name: %v, %v, %v", address, held, err)
	}
	// a window's first check of its own is over before the rules change
	var conn net.Conn
	world.recheck(func() { conn, err = overlay.Dial(ctx, target) })
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if dialed := <-world.dialed; dialed != target.String() {
		t.Fatalf("it dialed %s", dialed)
	}
	if _, err := conn.Write([]byte("PROPFIND")); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 8)
	if _, err := io.ReadFull(conn, answer); err != nil || string(answer) != "PROPFIND" {
		t.Fatalf("it answered %q, %v", answer, err)
	}
	world.recheck(func() { world.network.set(nil, nil, nil) })
	if _, _, err := overlay.Resolve(ctx, "nas."+testCalendarOwnZone); err == nil {
		t.Error("a device the rules no longer link has an address")
	}
	if _, err := overlay.Dial(ctx, target); err == nil {
		t.Error("a device the rules no longer link was dialed")
	}
	if _, err := conn.Read(answer); err == nil {
		t.Error("the connection outlived the rules")
	}
}

// Without EveryPort a dial names a port of the settings alone, as SSH's does.
func TestPageOverlayRefusesAnotherPort(t *testing.T) {
	world := newTestPageOverlayWorld(t, nil)
	for _, port := range []uint16{0, 443} {
		if _, err := world.overlay.DialContext(t.Context(), "tcp", world.peerId, netip.AddrPortFrom(world.address.Addr(), port)); !errors.Is(err, ErrPageOverlayRefused) {
			t.Errorf("port %d: %v", port, err)
		}
	}
}
