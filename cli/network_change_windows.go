//go:build windows

// This host's default routes on Windows, for the daemon's watch of its network (network_change.go): the forwarding
// table's, by the sum of the route's and its interface's metrics, as Windows chooses. A VPN's adapter carries any name a
// person gave it, so those of a tunnel's interface type are left out here.

package main

import (
	"slices"

	"golang.org/x/sys/windows"
)

var _ urNetworkSystem = (*urTunWindowsSystem)(nil)

// The interface types (IANA ifType) of a tunnel's adapter: a dialed VPN's, a tunnel's, and the proprietary virtual one
// wintun's and WireGuard's adapters have, which package windows does not name.
var urWindowsTunnelInterfaceTypes = []uint32{windows.IF_TYPE_PPP, windows.IF_TYPE_TUNNEL, 53}

// This host's default routes of both families.
func (self *urTunWindowsSystem) DefaultRoutes() ([]urDefaultRoute, error) {
	adapters, err := self.ipHelper.Adapters()
	if err != nil {
		return nil, err
	}
	table, err := self.ipHelper.Routes()
	if err != nil {
		return nil, err
	}
	routes := []urDefaultRoute{}
	for _, held := range table {
		if !held.dst.IsValid() || held.dst.Bits() != 0 || held.loopback {
			continue
		}
		for _, adapter := range adapters {
			if adapter.luid != held.luid || slices.Contains(urWindowsTunnelInterfaceTypes, adapter.interfaceType) {
				continue
			}
			route := urDefaultRoute{ipv4: held.dst.Addr().Is4(), index: int(adapter.index4), gateway: held.nextHop, rank: uint64(held.metric)}
			if route.ipv4 {
				route.rank += uint64(adapter.metric4)
			} else {
				route.rank += uint64(adapter.metric6)
			}
			if route.index == 0 {
				// an adapter with no IPv4, which package net names by this one too
				route.index = int(adapter.index6)
			}
			routes = append(routes, route)
		}
	}
	return routes, nil
}
