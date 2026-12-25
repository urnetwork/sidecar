//go:build darwin

// This host's default routes on macOS, for the daemon's watch of its network (network_change.go): the routing table's. The
// unscoped one is the primary service's, which every socket takes that is bound to no interface; the scoped ones, each
// other service's own, come after it, and are all that is left of the host's while a VPN's default route is the unscoped
// one.

package main

import (
	"golang.org/x/sys/unix"
)

var _ urNetworkSystem = (*urTunDarwinSystem)(nil)

// This host's default routes of both families.
func (self *urTunDarwinSystem) DefaultRoutes() ([]urDefaultRoute, error) {
	table, err := self.kernel.Routes()
	if err != nil {
		return nil, err
	}
	routes := []urDefaultRoute{}
	for _, held := range table {
		if !held.dst.IsValid() || held.dst.Bits() != 0 || held.flags&unix.RTF_UP == 0 {
			continue
		}
		route := urDefaultRoute{ipv4: held.dst.Addr().Is4(), index: held.index, gateway: held.gateway}
		if held.flags&unix.RTF_IFSCOPE != 0 {
			route.rank = 1
		}
		routes = append(routes, route)
	}
	return routes, nil
}
