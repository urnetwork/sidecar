// What the platforms' LocalAddresses have in common (bridge_local_<platform>.go): which of the addresses they read stay
// with the computer's own networks. Everything that an interface has does, and so do routers and DNS servers. In the
// network's own ranges only those of a network that the computer has joined are routers or DNS servers, and of the routers
// only the default route's, as the tunnel's helper has it (tunhelper/own.go). Any other address there is a device's of the
// network, and no device's goes around the tunnel. Where the person loses something by that, ur tun says so (urTunLocalLoss).

package cli

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/tunhelper"
)

// What the computer's own network loses while the tunnel has the addresses of its router or its DNS servers. The zero value
// is nothing.
type urTunLocalLoss struct {
	// the router that the computer's traffic goes by, where the platform looks for it by the routes and finds the tunnel
	router netip.Addr
	// every DNS server that programs here ask by themselves, where no other one is left
	resolvers []netip.Addr
}

// What the person has to know of it, as far as the tunnel carries the addresses.
func (self *urTunLocalLoss) notes(carries func(address netip.Addr) bool) []string {
	const remedy = "Turn it off here with ur tun down, or have an admin of your network move its addresses with ur bridge block cycle."
	if self.router.IsValid() && carries(self.router) {
		// without it no DNS server matters
		return []string{fmt.Sprintf("This local network's router, %s, has an address of your own network, so this computer has no "+
			"internet while ur tun is on. %s", self.router, remedy)}
	}
	texts := []string{}
	for _, resolver := range self.resolvers {
		if !carries(resolver) {
			return nil
		}
		texts = append(texts, resolver.String())
	}
	switch len(texts) {
	case 0:
		return nil
	case 1:
		return []string{fmt.Sprintf("This computer's DNS server, %s, has an address of your own network, so names on the internet "+
			"can't be looked up while ur tun is on. %s", texts[0], remedy)}
	default:
		return []string{fmt.Sprintf("This computer's DNS servers, %s, have addresses of your own network, so names on the internet "+
			"can't be looked up while ur tun is on. %s", strings.Join(texts, " and "), remedy)}
	}
}

// The addresses that stay with the computer's own networks, as a platform reads them.
type urTunLocal struct {
	// the network's own ranges, and the addresses of its resolvers, which always go into the tunnel
	own     []netip.Prefix
	exclude []netip.Addr
	// the ranges that each interface has joined, by the platform's number for it
	joined    map[uint64][]netip.Prefix
	addresses []netip.Addr
}

func newUrTunLocal(own []netip.Prefix, exclude []netip.Addr) *urTunLocal {
	return &urTunLocal{own: own, exclude: exclude, joined: map[uint64][]netip.Prefix{}, addresses: []netip.Addr{}}
}

func (self *urTunLocal) add(address netip.Addr) {
	address = address.Unmap().WithZone("")
	if address.IsValid() && !address.IsUnspecified() && !slices.Contains(self.exclude, address) &&
		!slices.Contains(self.addresses, address) {
		self.addresses = append(self.addresses, address)
	}
}

// Adds an interface's own address, with the length of the range that the interface has joined by it. All of them come
// before the first router.
func (self *urTunLocal) addOwn(index uint64, address netip.Addr, bits int) {
	self.add(address)
	joined, err := address.Unmap().WithZone("").Prefix(bits)
	// a range as wide as a part of the default route is no network
	if err == nil && 0 < bits && !tunhelper.PartOfDefault(joined) {
		self.joined[index] = append(self.joined[index], joined)
	}
}

// Adds the router of a route to to by the interface index.
func (self *urTunLocal) addRouter(index uint64, to netip.Prefix, router netip.Addr) {
	if to.Bits() == 0 {
		self.addNamed(router, self.joined[index])
	} else {
		self.addNamed(router, nil)
	}
}

// Adds a DNS server that the system has for no interface in particular.
func (self *urTunLocal) addResolver(resolver netip.Addr) {
	for _, joined := range self.joined {
		self.addNamed(resolver, joined)
	}
	self.addNamed(resolver, nil)
}

// Adds an address that a network gives as its router or a DNS server. joined are the ranges that the computer has joined
// there.
func (self *urTunLocal) addNamed(address netip.Addr, joined []netip.Prefix) {
	address = address.Unmap().WithZone("")
	holds := func(one netip.Prefix) bool { return one.Contains(address) }
	if !slices.ContainsFunc(self.own, holds) || slices.ContainsFunc(joined, holds) {
		self.add(address)
	}
}

// Whether an address that a network gives as its router or a DNS server goes into the tunnel. Asked once all are added.
func (self *urTunLocal) isTaken(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	return slices.ContainsFunc(self.own, func(one netip.Prefix) bool { return one.Contains(address) }) &&
		!slices.Contains(self.addresses, address)
}

// The DNS servers that programs ask by themselves, where every one goes into the tunnel, and none where one doesn't.
func (self *urTunLocal) takenResolvers(resolvers []netip.Addr) []netip.Addr {
	if slices.ContainsFunc(resolvers, func(resolver netip.Addr) bool { return !self.isTaken(resolver) }) {
		return nil
	}
	return resolvers
}

func (self *urTunLocal) sorted() []netip.Addr {
	slices.SortFunc(self.addresses, netip.Addr.Compare)
	return self.addresses
}
