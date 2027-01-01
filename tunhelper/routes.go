// The same exclusions as sdk/tunnel_local_routes.go. The privileged
// helper has no sdk dependency. The sdk tests compare the two lists.
// Only the helper derives the default routes. A request cannot add
// public exceptions by naming gateways or dns servers.

package tunhelper

import (
	"net/netip"
	"slices"
)

// The computer's local destinations, including the other overlays.
var localRoutes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("ff00::/8"),
}

// A fresh copy in the sdk's order, with IPv4 first.
func LocalRoutes() []netip.Prefix {
	return slices.Clone(localRoutes)
}

// Whether a whole prefix is local. A network cannot make a public
// prefix local by assigning it, or an address in it, to an interface.
func LocalRoute(to netip.Prefix) bool {
	return slices.ContainsFunc(localRoutes, func(local netip.Prefix) bool {
		return local.Bits() <= to.Bits() && local.Contains(to.Addr())
	})
}

// Both halves of a network. The caller has excluded single addresses.
func halves(to netip.Prefix) (netip.Prefix, netip.Prefix) {
	addr, bits := to.Addr(), to.Bits()
	upper := addr.As16()
	offset := len(upper) - addr.BitLen()/8
	upper[offset+bits/8] |= 0x80 >> (bits % 8)
	high := netip.AddrFrom16(upper)
	if addr.Is4() {
		high = high.Unmap()
	}
	return netip.PrefixFrom(addr, bits+1), netip.PrefixFrom(high, bits+1)
}

// Tile just the public space within a range. Keep the two families
// separate so a system without IPv6 never needs an IPv6 route.
func PublicRoutes(within netip.Prefix) []netip.Prefix {
	if !within.IsValid() || within != within.Masked() || LocalRoute(within) {
		return nil
	}
	for _, local := range localRoutes {
		if within.Overlaps(local) {
			low, high := halves(within)
			return append(PublicRoutes(low), PublicRoutes(high)...)
		}
	}
	return []netip.Prefix{within}
}

// Public routes already in the host table need a more specific pair.
// Keep a host route whole. A platform that cannot win it must report
// that the default is incomplete. Never broaden the allowed local set.
func MoreSpecific(covered, held []netip.Prefix) ([]netip.Prefix, bool) {
	const maxOtherCount = 512
	extra := []netip.Prefix{}
	seen := map[netip.Prefix]bool{}
	for _, to := range held {
		if !to.IsValid() || to != to.Masked() || to.Bits() == 0 || seen[to] || LocalRoute(to) ||
			!slices.ContainsFunc(covered, func(base netip.Prefix) bool { return base.Bits() <= to.Bits() && base.Contains(to.Addr()) }) {
			continue
		}
		if len(seen) >= maxOtherCount {
			return nil, false
		}
		seen[to] = true
		if to.IsSingleIP() {
			extra = append(extra, to)
		} else {
			low, high := halves(to)
			extra = append(extra, low, high)
		}
	}
	return extra, true
}

// A full tunnel can use only the private resolver that its own route
// reaches. A root suffix never comes from the unprivileged program.
func (self *Set) FullResolver() bool {
	return self.TunnelDns && AddressAllowed(self.Resolver) && slices.ContainsFunc(self.Routes, func(to netip.Prefix) bool { return to.Contains(self.Resolver) })
}

// The root is a routing domain only. More specific split domains win.
func (self *Set) NameZones(full bool) []string {
	if full {
		return append(slices.Clone(self.Zones), ".")
	}
	return self.Zones
}
