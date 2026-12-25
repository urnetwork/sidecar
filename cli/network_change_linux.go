//go:build linux

// This host's default routes on Linux, for the daemon's watch of its network (network_change.go): the main table's, where
// the host's own stand, by their metrics. A table of another program's, as a VPN's or the exits' of ur tun, is reached by
// that program's rules and holds none of the host's.

package main

import (
	"net/netip"

	"golang.org/x/sys/unix"
)

var _ urNetworkSystem = (*urTunLinuxSystem)(nil)

// This host's default routes of both families, a multipath one's each next hop.
func (self *urTunLinuxSystem) DefaultRoutes() ([]urDefaultRoute, error) {
	table, err := urTunLinuxRoutes(unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	return urLinuxDefaultRoutes(table), nil
}

func urLinuxDefaultRoutes(table []urTunLinuxRoute) []urDefaultRoute {
	routes := []urDefaultRoute{}
	for _, held := range table {
		if held.routeType != unix.RTN_UNICAST || held.table != unix.RT_TABLE_MAIN || !held.dst.IsValid() || held.dst.Bits() != 0 {
			continue
		}
		for i, index := range held.oifs {
			gateway := netip.Addr{}
			// a next hop on link names no gateway, and then which of the others is whose is not kept
			if len(held.gateways) == len(held.oifs) {
				gateway = held.gateways[i]
			}
			routes = append(routes, urDefaultRoute{ipv4: held.dst.Addr().Is4(), index: index, gateway: gateway, rank: uint64(held.priority)})
		}
	}
	return routes
}
