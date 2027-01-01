// Who has the addresses of the network's own devices, where the local network has routes for them too. One rule for all
// three systems.
//
//	joined      the local network's own range, in which the computer has an address: it stays. ur cuts the addresses that the
//	            computer needs out of what it asks for, the router's, the DNS servers' and its own, and the rest goes into
//	            the tunnel by its narrower routes
//	handed out  any other, by a router or not (RFC 3442 has both): the tunnel has it all the same
//	the router  the default route's alone, and only in the range that its card has joined: anywhere else the address is a
//	            device's of the network. A route that holds it is left until ur has cut it out, a moment after the computer
//	            joined, since a computer that can't reach its router has no network at all. ur takes DNS servers by the same
//	            rule (cli/bridge_local.go), and never cuts out the network's own resolver
//	carriers    the tunnel may itself go by a device of the local network. While ur's sockets aren't bound, which they are
//	            with default traffic alone, a block that an admin chose leaves the local network's range to it. The others
//	            are drawn at random, and ur asks for single addresses of them
//
// What isn't the network's own, as the range of somebody's home, another network may have too: a card keeps what it has.
// Another VPN keeps what it has of both, which each system's own code sees to.

package tunhelper

import (
	"net/netip"
	"slices"
)

// A route of a network card's.
type CardRoute struct {
	// The card, by the system's number for it.
	Card uint64
	To   netip.Prefix
	// The router that it goes by, where there is one.
	Router netip.Addr
	// Whether it is the card's own network.
	Joined bool
}

// A card's route to a range, by router if that is valid. own are the computer's addresses on that card.
func NewCardRoute(card uint64, to netip.Prefix, router netip.Addr, own ...netip.Addr) CardRoute {
	// a modem's default route names no router either
	return CardRoute{Card: card, To: to, Router: router, Joined: !router.IsValid() && 0 < to.Bits() && !PartOfDefault(to) && slices.ContainsFunc(own, to.Contains)}
}

// What the tunnel and the network cards have of Routes.
type Beside struct {
	// Of Routes in Own, those that stay with a card.
	Left []netip.Prefix
	// What the local network handed out inside those that don't, each once. The tunnel has to win over every one.
	HandedOut []netip.Prefix
	// How many of Routes outside Own a card has a narrower range in, which stays with it.
	PartCount int
	// Each route that a card's network has by another router of its own, one whose address lies in Own. ur leaves that address
	// in, so it goes into the tunnel.
	ByOthers []CardRoute
}

// Whether to lies in the network's own ranges.
func (self *Set) IsOwn(to netip.Prefix) bool { return covered(self.Own, to) }

func (self *Set) Beside(cards []CardRoute) *Beside {
	beside, routers := &Beside{}, []netip.Addr{}
	for _, card := range cards {
		near := slices.ContainsFunc(cards, func(other CardRoute) bool {
			return other.Card == card.Card && other.Joined && other.To.Contains(card.Router)
		})
		switch {
		case !near:
		case card.To.Bits() == 0 && card.Router != self.Resolver:
			routers = append(routers, card.Router)
		case slices.ContainsFunc(self.Own, func(own netip.Prefix) bool { return own.Contains(card.Router) }):
			beside.ByOthers = append(beside.ByOthers, card)
		}
	}
	for _, to := range self.Routes {
		inside := func(card CardRoute) bool { return contains(to, card.To) }
		if !self.IsOwn(to) {
			if slices.ContainsFunc(cards, func(card CardRoute) bool { return inside(card) && card.To != to }) {
				beside.PartCount += 1
			}
			continue
		}
		needed := !self.DefaultTraffic && !contains(sharedSpace, to) && to.Addr().Is4()
		if slices.ContainsFunc(routers, to.Contains) || slices.ContainsFunc(cards, func(card CardRoute) bool {
			return card.Joined && (card.To == to || needed && contains(card.To, to))
		}) {
			beside.Left = append(beside.Left, to)
			continue
		}
		for _, card := range cards {
			if !card.Joined && inside(card) && !slices.Contains(beside.HandedOut, card.To) {
				beside.HandedOut = append(beside.HandedOut, card.To)
			}
		}
	}
	return beside
}

// The routes by which the tunnel wins over HandedOut where the longer one does: both halves of each. A single address has
// none, and is in the second answer.
func (self *Beside) Halves() (halves []netip.Prefix, singles []netip.Prefix) {
	for _, to := range self.HandedOut {
		if to.IsSingleIP() {
			singles = append(singles, to)
			continue
		}
		for _, half := range Halves(to) {
			// one that is handed out too has halves of its own, or is a single address
			if !slices.Contains(self.HandedOut, half) {
				halves = append(halves, half)
			}
		}
	}
	return halves, singles
}

// Whether address is reached by one of ranges, which are the tunnel's, and not by a longer one of others.
func Leads(address netip.Addr, ranges []netip.Prefix, others []netip.Prefix) bool {
	longest := func(ranges []netip.Prefix) int {
		bits := -1
		for _, one := range ranges {
			if one.Contains(address) {
				bits = max(bits, one.Bits())
			}
		}
		return bits
	}
	return 0 <= longest(ranges) && longest(others) <= longest(ranges)
}
