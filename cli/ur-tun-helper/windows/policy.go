// The Windows connection filters, in decreasing priority within the
// tunnel's own sublayer. Existing firewall and vpn rules still apply.
// A route added later cannot send a new public connection outside
// Wintun while the helper catches up with the table.

package main

import (
	"net/netip"

	"github.com/urnetwork/sidecar/tunhelper"
)

// Each line requires every condition it names. A line without
// conditions matches the remainder of this address family.
type connectionRule struct {
	permit   bool
	loopback bool
	tunnel   bool
	caller   bool
	address  netip.Prefix
	protocol uint8
	port     uint16
}

// Only the authenticated pipe client's own control connections can
// use public destinations by another interface. A program's manual
// query to a local network name server is refused even on a local route.
func connectionRules(ipv6 bool) []connectionRule {
	split := netip.MustParsePrefix("100.100.100.100/32")
	if ipv6 {
		split = netip.MustParsePrefix("fd7a:115c:a1e0::53/128")
	}
	rules := []connectionRule{
		{permit: true, loopback: true},
		{permit: true, tunnel: true},
		{permit: true, address: split},
		{protocol: 17, port: 53},
		{protocol: 6, port: 53},
		{permit: true, caller: true},
	}
	for _, to := range tunhelper.LocalRoutes() {
		if to.Addr().Is6() == ipv6 {
			rules = append(rules, connectionRule{permit: true, address: to})
		}
	}
	return append(rules, connectionRule{})
}
