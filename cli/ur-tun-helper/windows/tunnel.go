// One tunnel: what is on, and how a Set changes it. Every change is a comparison of what is wanted with what this
// program put on, so nothing of another program's is ever changed or removed.
//
// What outlives the adapter if this program dies is the ways round it, which leave by another interface, and its names.
// Each tunnel has a number, under which both are noted: the next start of the service takes off what any number has.

package main

import (
	"errors"
	"net/netip"
	"slices"
	"syscall"

	"github.com/urnetwork/sidecar/tunhelper"
)

// A default route in two halves, IPv4's and then IPv6's: each wins over the computer's own default route, which stays.
var (
	halves4 = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	halves6 = []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
)

var (
	// The range in which a carrier's or another overlay's wide route may lie around the network's own (§17.4).
	sharedSpace = netip.MustParsePrefix("100.64.0.0/10")
	// IPv6's private range, whole.
	privateSpace6 = netip.MustParsePrefix("fc00::/7")
)

// A route wider than this is some program's default route, whole or in parts, and reserves nothing.
const reservingBitCount = 8

// What goes where: into the tunnel, or, with a gateway, the computer's own way.
type route struct {
	To      netip.Prefix `json:"to"`
	Gateway netip.Addr   `json:"gateway"`
	// The interface, by the number that no other gets after it.
	Luid uint64 `json:"luid"`
}

// A route the computer has.
type heldRoute struct {
	route
	// Its own metric and its interface's: Windows takes the least among equally long ones.
	metric uint32
	// Whether its interface has a network now.
	connected bool
}

// An open tunnel and what is on.
type tunnel struct {
	helper  *helper
	number  int
	adapter adapter
	luid    uint64

	addresses []netip.Addr
	// the last of them comes off first
	routes   []route
	zones    []string
	resolver netip.Addr
	named    bool
}

// Opens a tunnel with nothing on it, under the first number that is free.
func (self *helper) openTunnel() (*tunnel, error) {
	number := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		number := slices.Index(self.open[:], false)
		if 0 <= number {
			self.open[number] = true
		}
		return number
	}()
	if number < 0 {
		return nil, errors.New("too many tunnels")
	}
	adapter, err := self.system.open(number)
	if err != nil {
		self.free(number)
		return nil, err
	}
	return &tunnel{helper: self, number: number, adapter: adapter, luid: adapter.luid()}, nil
}

func (self *helper) free(number int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.open[number] = false
}

// Takes off what a run of this person's that died left. It runs before any tunnel is open.
func (self *helper) clearLeft() {
	for number := range tunnelMaxCount {
		routes := self.system.remembered(number)
		for _, route := range routes {
			self.system.route(route, false)
		}
		if 0 < len(routes) {
			self.system.remember(number, nil)
		}
		self.system.names(number, nil, netip.Addr{})
	}
}

// Makes the tunnel what wanted says, as far as the system and other programs let it.
func (self *tunnel) set(wanted *tunhelper.Set) *tunhelper.Done {
	done := &tunhelper.Done{}
	held, err := self.helper.system.table()
	if err != nil {
		// without the table nothing can be compared: what is on stays, and ur asks again
		done.FailedCount += 1
		done.Refuse(tunhelper.ChangeTable, false, err)
		if self.carries() {
			done.DefaultTraffic = tunhelper.DefaultOn
		} else if wanted.DefaultTraffic {
			done.DefaultTraffic = tunhelper.DefaultRefused
		}
		return done
	}
	self.setAddresses(wanted.Addresses, held, done)
	routes := []route{}
	for _, to := range wanted.Routes {
		if self.takenByOther(held, to) {
			done.LeftCount += 1
			continue
		}
		routes = append(routes, route{To: to, Luid: self.luid})
	}
	if wanted.DefaultTraffic {
		self.setDefault(routes, held, wanted, done)
	} else {
		done.LeftCount += self.setRoutes(routes, held, done)
	}
	done.Names = self.setNames(wanted.Zones, wanted.Resolver)
	return done
}

// Whether the computer's default traffic goes into the tunnel now.
func (self *tunnel) carries() bool {
	return slices.Contains(self.routes, route{To: halves4[0], Luid: self.luid})
}

// Puts routes on, and with them everything else of the computer's traffic, or none of that and why.
func (self *tunnel) setDefault(routes []route, held []heldRoute, wanted *tunhelper.Set, done *tunhelper.Done) {
	default4, default6 := self.ownDefault(held, true), self.ownDefault(held, false)
	halves := []route{}
	for _, half := range slices.Concat(halves4, halves6) {
		halves = append(halves, route{To: half, Luid: self.luid})
	}
	switch {
	// a tunnel that carries goes on without one: a computer between two networks has none for a while, and its traffic
	// would leave beside the tunnel as soon as the next network is there
	case default4.Luid == 0 && !self.carries():
		done.DefaultTraffic = tunhelper.DefaultNoDefaultRoute
	case slices.ContainsFunc(held, self.partOfOthersDefault):
		done.DefaultTraffic = tunhelper.DefaultHalfInUse
	default:
		// the ways round the tunnel go on before the halves, so nothing meets a half that should not
		tried := &tunhelper.Done{}
		tried.LeftCount = self.setRoutes(slices.Concat(routes, self.waysRound(held, wanted, default4, default6), halves), held, tried)
		// IPv4's halves and IPv6's, or nothing: the traffic of a family that stays out would leave beside the tunnel. A
		// computer with no IPv6 of its own may refuse IPv6's, and loses nothing by it
		off := slices.DeleteFunc(halves, func(half route) bool { return slices.Contains(self.routes, half) })
		if !slices.ContainsFunc(off, func(half route) bool { return half.To.Addr().Is4() || default6.Luid != 0 }) {
			done.LeftCount += tried.LeftCount
			done.FailedCount += tried.FailedCount - len(off)
			done.Refused = append(done.Refused, tried.Refused...)
			done.DefaultTraffic = tunhelper.DefaultOn
			return
		}
		done.DefaultTraffic = tunhelper.DefaultRefused
		// the network's own routes are tried once more below
		done.Refused = append(done.Refused, slices.DeleteFunc(tried.Refused, func(refusal tunhelper.Refusal) bool {
			return refusal.What == tunhelper.ChangeRoute
		})...)
	}
	done.LeftCount += self.setRoutes(routes, held, done)
}

// Whether another program carries the computer's default traffic with this route: another VPN's half, or a part of one,
// as our own app has it. Each is as narrow as the tunnel's halves or narrower, so what it takes would go beside the
// tunnel. Every interface has a route for multicast, which carries none.
func (self *tunnel) partOfOthersDefault(other heldRoute) bool {
	return other.Luid != self.luid && 0 < other.To.Bits() && other.To.Bits() < reservingBitCount &&
		!other.To.Addr().IsMulticast() && !privateSpace6.Contains(other.To.Addr())
}

// The routes that keep wanted.Keep on the computer's own way: one for each address that only its default route reaches.
func (self *tunnel) waysRound(held []heldRoute, wanted *tunhelper.Set, default4 route, default6 route) []route {
	ways := []route{}
	for _, address := range wanted.Keep {
		way := default6
		if address.Is4() {
			way = default4
		}
		if way.Luid == 0 || address == way.Gateway || address.IsUnspecified() || address.IsLoopback() ||
			address.IsMulticast() || address.IsLinkLocalUnicast() {
			continue
		}
		reached := slices.ContainsFunc(held, func(other heldRoute) bool {
			return 0 < other.To.Bits() && other.To.Contains(address) && other.Luid != self.luid &&
				!slices.Contains(self.routes, other.route)
		})
		if reached || slices.ContainsFunc(wanted.Routes, func(to netip.Prefix) bool { return to.Contains(address) }) {
			continue
		}
		way.To = netip.PrefixFrom(address, address.BitLen())
		ways = append(ways, way)
	}
	return ways
}

// The computer's own default route of a family, of no interface where it has none: the one Windows chooses, but an
// interface with a network before one without, whose route may stay a while.
func (self *tunnel) ownDefault(held []heldRoute, ipv4 bool) route {
	best := heldRoute{}
	for _, other := range held {
		if other.To.Bits() != 0 || other.To.Addr().Is4() != ipv4 || other.Luid == self.luid {
			continue
		}
		if best.Luid == 0 || other.connected && !best.connected ||
			other.connected == best.connected && other.metric < best.metric {
			best = other
		}
	}
	return best.route
}

// Whether another interface has to, or a range around it, so that it is left to that one.
func (self *tunnel) takenByOther(held []heldRoute, to netip.Prefix) bool {
	if sharedSpace.Bits() <= to.Bits() && sharedSpace.Contains(to.Addr()) {
		// the network's own addresses may lie in a carrier's range: only the very same route is another's
		return slices.ContainsFunc(held, func(other heldRoute) bool { return other.Luid != self.luid && other.To == to })
	}
	return slices.ContainsFunc(held, func(other heldRoute) bool {
		return other.Luid != self.luid && reservingBitCount <= other.To.Bits() && other.To.Bits() <= to.Bits() &&
			other.To.Contains(to.Addr())
	})
}

// Puts exactly wanted on, the last to go on the first to come off. Of what is on already, it puts on again what held no
// longer has: a network that goes away may take the ways round by it along. Answers how many another program has, and
// notes in done what the system refused, which stays as it was.
func (self *tunnel) setRoutes(wanted []route, held []heldRoute, done *tunhelper.Done) int {
	refuse := func(route route, err error) {
		what := tunhelper.ChangeRoute
		if route.Luid != self.luid {
			what = tunhelper.ChangeWayRound
		} else if slices.Contains(halves4, route.To) || slices.Contains(halves6, route.To) {
			what = tunhelper.ChangeDefault
		}
		done.FailedCount += 1
		done.Refuse(what, route.To.Addr().Is6(), err)
	}
	// first the note, so a crash in the middle leaves nothing that isn't in it
	self.remember(slices.Concat(self.routes, wanted))
	leftCount, on := 0, []route{}
	for _, held := range slices.Backward(self.routes) {
		if !slices.Contains(wanted, held) {
			err := self.helper.system.route(held, false)
			if err == nil || errors.Is(err, errGone) {
				continue
			}
			refuse(held, err)
		}
		on = append(on, held)
	}
	for _, route := range wanted {
		ours := slices.Contains(on, route)
		if ours && slices.ContainsFunc(held, func(other heldRoute) bool { return other.route == route }) {
			continue
		}
		err := self.helper.system.route(route, true)
		switch {
		case ours && (err == nil || errors.Is(err, errThere)):
		case err == nil, errors.Is(err, errThere) && route.Luid == self.luid:
			on = append(on, route)
		case errors.Is(err, errThere):
			// another program put the very same way on since the table was read
			leftCount += 1
		default:
			refuse(route, err)
		}
	}
	// in wanted's order, whenever each went on, so that a half always comes off before the ways round it
	self.routes = []route{}
	for _, route := range slices.Concat(wanted, on) {
		if slices.Contains(on, route) && !slices.Contains(self.routes, route) {
			self.routes = append(self.routes, route)
		}
	}
	self.remember(self.routes)
	return leftCount
}

// Notes the routes among routes that leave by another interface.
func (self *tunnel) remember(routes []route) {
	outside := slices.DeleteFunc(slices.Clone(routes), func(route route) bool { return route.Luid == self.luid })
	self.helper.system.remember(self.number, outside)
}

// Puts exactly wanted on the tunnel, but an address that lies where another interface reaches, which would take that
// host's place.
func (self *tunnel) setAddresses(wanted []netip.Addr, held []heldRoute, done *tunhelper.Done) {
	refuse := func(address netip.Addr, err error) {
		done.FailedCount += 1
		done.Refuse(tunhelper.ChangeAddress, address.Is6(), err)
	}
	on := []netip.Addr{}
	for _, held := range self.addresses {
		if !slices.Contains(wanted, held) {
			err := self.helper.system.address(self.luid, held, false)
			if err == nil || errors.Is(err, errGone) {
				continue
			}
			refuse(held, err)
		}
		on = append(on, held)
	}
	for _, address := range wanted {
		if slices.Contains(on, address) {
			continue
		}
		err := error(syscall.EADDRINUSE)
		if !self.takenByOther(held, netip.PrefixFrom(address, address.BitLen())) {
			err = self.helper.system.address(self.luid, address, true)
		}
		if err != nil {
			refuse(address, err)
			continue
		}
		on = append(on, address)
	}
	self.addresses = on
}

// Has the computer ask resolver for the names of zones, and answers whether it does.
func (self *tunnel) setNames(zones []string, resolver netip.Addr) bool {
	if !self.named || !slices.Equal(zones, self.zones) || resolver != self.resolver {
		self.named = self.helper.system.names(self.number, zones, resolver) == nil
		self.zones, self.resolver = slices.Clone(zones), resolver
	}
	return self.named
}

// Takes off all that is on, and closes the adapter, with which goes what would not come off it.
func (self *tunnel) close() {
	self.setRoutes(nil, nil, &tunhelper.Done{})
	self.setNames(nil, netip.Addr{})
	self.setAddresses(nil, nil, &tunhelper.Done{})
	self.adapter.close()
	self.helper.free(self.number)
}
