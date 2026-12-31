// The tunnel's own addresses, for a family in which the network gives this device none (§17.11). A device claims an
// address only when its person asks (owner decision 1616), and no network gives an IPv6 one. xnu takes no route into an
// interface that has no address of the route's family (route.c's ifa_ifwithroute_common_locked: ENETUNREACH), and has
// programs use the address that a route leans on as their own; Windows takes the route, and has every IPv4
// program hear "unreachable host" then. So without these neither the network's routes nor IPv6's halves of the default
// route would serve anybody, or go on at all.
//
//	ipv4   while the device has claimed none
//	ipv6   while default traffic is wanted, so that IPv6 goes into the tunnel, where the bridge refuses it at once, and
//	       never out beside it. A route that refuses IPv6 by itself would do that too, and would outlast the tunnel:
//	       the computer would have no IPv6 after a crash. What goes into the tunnel goes with it
//	which  the same for everybody, since a web page may see an interface's addresses: these tell nobody apart. The first
//	       of a few that no interface has, for a second person's tunnel beside the first's
//	where  IPv4's in 100.64.0.0/16, from which no network draws its block (§17.4); IPv6's in a /48 of fd00::/8 that was
//	       drawn once (RFC 4193), for this alone

package cli

import (
	"net"
	"net/netip"
	"slices"
)

var (
	urTunOwnIpv4 = netip.MustParseAddr("100.64.117.1")
	urTunOwnIpv6 = netip.MustParseAddr("fdb6:481e:ea1d::1")
)

// How many of each there are.
const urTunOwnCount = 8

// The tunnel's own two, beside the addresses that the computer's interfaces have.
func urTunOwnAddresses() (netip.Addr, netip.Addr) {
	held := []netip.Addr{}
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil {
			held = append(held, prefix.Addr())
		}
	}
	return urTunFreeAddress(urTunOwnIpv4, held), urTunFreeAddress(urTunOwnIpv6, held)
}

// The first of the few from first on that held has not, the first itself where it has all.
func urTunFreeAddress(first netip.Addr, held []netip.Addr) netip.Addr {
	address := first
	for range urTunOwnCount {
		if !slices.Contains(held, address) {
			return address
		}
		address = address.Next()
	}
	return first
}
