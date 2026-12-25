//go:build windows

package main

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// A default route ranks by its own metric and its interface's, and a tunnel's adapter, whatever its name, has none here.
func TestNetworkChangeWindowsDefaultRoutes(t *testing.T) {
	world := newTestWindowsWorld(t)
	all, all6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	first, second := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("fe80::1")
	world.ipHelper.adapters = []urTunWindowsAdapter{
		{luid: 1, name: "Ethernet", index4: 4, index6: 4, interfaceType: windows.IF_TYPE_ETHERNET_CSMACD, metric4: 25, metric6: 35},
		{luid: 2, name: "Berlin", index4: 9, index6: 9, interfaceType: 53, metric4: 5, metric6: 5},
		{luid: 3, name: "Wi-Fi", index6: 6, interfaceType: windows.IF_TYPE_IEEE80211, metric6: 50},
	}
	world.ipHelper.table = []urTunWindowsRoute{
		{dst: all, luid: 1, nextHop: first},
		{dst: all, luid: 2, nextHop: netip.IPv4Unspecified()},
		{dst: all6, luid: 3, nextHop: second, metric: 256},
		{dst: netip.MustParsePrefix("192.0.2.0/24"), luid: 1},
	}
	routes, err := world.system.DefaultRoutes()
	if err != nil {
		t.Fatal(err)
	}
	want := []urDefaultRoute{{ipv4: true, index: 4, gateway: first, rank: 25}, {index: 6, gateway: second, rank: 306}}
	if !slices.Equal(routes, want) {
		t.Fatalf("%+v", routes)
	}
}
