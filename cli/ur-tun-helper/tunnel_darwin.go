// One tunnel: what is on, and how a Set changes it. Every change is a comparison of what is wanted with what this
// program put on, so nothing of another program's is ever changed or removed.

package main

import (
	"errors"
	"net/netip"
	"os"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

// A default route in parts, IPv4's and then IPv6's: each wins over the computer's own default route, which stays. All but
// 0.0.0.0/8 and ::/10, in which no host of the internet is: xnu finds the default route for a socket that is bound to an
// interface by looking up 0.0.0.0 or :: (route.c's node_lookup_default). A part that holds it, as the half 0.0.0.0/1
// does, hides the default route from ur's own sockets, which are bound so that they go round the tunnel.
var (
	parts4 = prefixes("1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1")
	parts6 = prefixes("40::/10", "80::/9", "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2", "8000::/1")
)

func prefixes(texts ...string) []netip.Prefix {
	prefixes := []netip.Prefix{}
	for _, text := range texts {
		prefixes = append(prefixes, netip.MustParsePrefix(text))
	}
	return prefixes
}

// The range in which a carrier's or another overlay's wide route may lie around the network's own (§17.4).
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// A route wider than this is some program's default route, whole or in parts, and reserves nothing.
const reservingBitCount = 8

// What goes where: into the tunnel, or, with a gateway, the computer's own way.
type route struct {
	To      netip.Prefix `json:"to"`
	Gateway netip.Addr   `json:"gateway"`
	Index   int          `json:"index"`
	// Of an IPv4 way round, the computer's address on that network. macOS goes on having programs use the one there was
	// when a route went on, so with another one the way round goes on anew.
	From netip.Addr `json:"from"`
}

// A route the computer has, with the kernel's flags and the address that programs which take it use.
type heldRoute struct {
	route
	from  netip.Addr
	flags int
}

// Whether route is on as this one, from whichever address.
func (self *heldRoute) is(route route) bool {
	route.From = netip.Addr{}
	return self.route == route && self.usable()
}

// Whether any program's packets may take the route: not one of a single interface's own, nor a cached one.
func (self *heldRoute) usable() bool {
	return self.flags&unix.RTF_UP != 0 && self.flags&(unix.RTF_IFSCOPE|unix.RTF_LLINFO|unix.RTF_WASCLONED) == 0
}

// What this program asks of the system.
type kernel interface {
	// Opens a tunnel, up: its descriptor, its name and its index.
	open() (*os.File, string, int, error)
	// Puts an address on the interface name, or takes it off.
	address(name string, address netip.Addr, on bool) error
	// Puts a route on, or takes it off: EEXIST where one is there, ESRCH where none is, and ENETUNREACH where the
	// interface it leaves by has no address of the route's family.
	route(route route, on bool) error
	// Has programs that take a route which is on use address as their own.
	lean(route route, address netip.Addr) error
	// Every route the computer has.
	table() ([]heldRoute, error)
}

// An open tunnel and what is on.
type tunnel struct {
	helper *helper
	name   string
	index  int
	// the file that names this tunnel's routes outside it, for the next helper if this one dies (left_darwin.go)
	left      *os.File
	confirmed bool
	repairing bool

	addresses []netip.Addr
	// the last of them comes off first
	routes   []route
	zones    []string
	resolver netip.Addr
}

// Opens a tunnel with nothing on it.
func (self *helper) open() (*tunnel, *os.File, error) {
	left, err := self.createLeft()
	if err != nil {
		return nil, nil, errors.New("no file for what a crash would leave")
	}
	device, name, index, err := self.kernel.open()
	if err != nil {
		self.removeLeft(left)
		return nil, nil, err
	}
	return &tunnel{helper: self, name: name, index: index, left: left}, device, nil
}

// Makes the tunnel what wanted says, as far as the system and other programs let it.
func (self *tunnel) set(wanted *tunhelper.Set) *tunhelper.Done {
	done := &tunhelper.Done{}
	held, err := self.helper.kernel.table()
	if err != nil {
		// without the table nothing can be compared: what is on stays, and ur asks again
		done.FailedCount += 1
		done.Refuse(tunhelper.ChangeTable, false, err)
		if self.confirmed {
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
		routes = append(routes, route{To: to, Index: self.index})
	}
	if wanted.DefaultTraffic {
		self.setDefault(routes, held, wanted, done)
	} else {
		done.LeftCount += self.setRoutes(routes, held, done)
	}
	self.repairing = (self.confirmed || self.repairing) && done.DefaultTraffic == tunhelper.DefaultRefused
	self.confirmed = done.DefaultTraffic == tunhelper.DefaultOn
	done.Names = self.setNames(wanted.Zones, wanted.Resolver)
	return done
}

// Puts routes on, and with them everything else of the computer's traffic, or none of that and why.
func (self *tunnel) setDefault(routes []route, held []heldRoute, wanted *tunhelper.Set, done *tunhelper.Done) {
	default4, default6 := self.ownDefaults(held)
	parts := []route{}
	for _, part := range slices.Concat(parts4, parts6) {
		parts = append(parts, route{To: part, Index: self.index})
	}
	// another VPN's half, or a part as narrow as this tunnel's or narrower: what it takes would go beside the tunnel
	if slices.ContainsFunc(held, func(other heldRoute) bool {
		return other.usable() && other.Index != self.index && tunhelper.PartOfDefault(other.To)
	}) {
		done.DefaultTraffic = tunhelper.DefaultHalfInUse
	}
	// a tunnel that carries goes on without one: a computer between two networks has none for a while, and its traffic
	// would leave beside the tunnel as soon as the next network is there
	if default4.Index == 0 && !self.confirmed && !self.repairing {
		done.DefaultTraffic = tunhelper.DefaultNoDefaultRoute
	}
	if done.DefaultTraffic == "" {
		// the ways round the tunnel go on before the parts, so nothing meets a part that should not
		tried := &tunhelper.Done{}
		tried.LeftCount = self.setRoutes(slices.Concat(routes, self.waysRound(held, wanted, default4, default6), parts), held, tried)
		// An absent upstream route does not disable the family.
		missing := slices.ContainsFunc(parts, func(r route) bool { return !slices.Contains(self.routes, r) })
		if !missing || self.confirmed || self.repairing {
			done.LeftCount += tried.LeftCount
			done.FailedCount += tried.FailedCount
			done.Refused = append(done.Refused, tried.Refused...)
			done.DefaultTraffic = tunhelper.DefaultOn
			if missing {
				done.DefaultTraffic = tunhelper.DefaultRefused
			}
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

// The routes that keep wanted.Keep on the computer's own way: one for each address that only its default route reaches.
func (self *tunnel) waysRound(held []heldRoute, wanted *tunhelper.Set, default4 heldRoute, default6 heldRoute) []route {
	ways := []route{}
	for _, address := range wanted.Keep {
		way := default6
		if address.Is4() {
			way = default4
		}
		if way.Index == 0 || address == way.Gateway || address.IsUnspecified() || address.IsLoopback() ||
			address.IsMulticast() || address.IsLinkLocalUnicast() {
			continue
		}
		whole := netip.PrefixFrom(address, address.BitLen())
		reached := slices.ContainsFunc(held, func(other heldRoute) bool {
			return other.usable() && 0 < other.To.Bits() && other.To.Contains(address) && other.Index != self.index &&
				!slices.ContainsFunc(self.routes, other.is)
		})
		if reached || slices.ContainsFunc(wanted.Routes, func(to netip.Prefix) bool { return to.Contains(address) }) {
			continue
		}
		round := route{To: whole, Gateway: way.Gateway, Index: way.Index}
		if address.Is4() {
			round.From = way.from
		}
		ways = append(ways, round)
	}
	return ways
}

// The computer's own default routes, IPv4's and IPv6's, of index 0 where it has none: the one for every program, else
// the first of a single interface.
func (self *tunnel) ownDefaults(held []heldRoute) (heldRoute, heldRoute) {
	pick := func(ipv4 bool) heldRoute {
		ofOne := heldRoute{}
		for _, other := range held {
			if other.To.Bits() != 0 || other.To.Addr().Is4() != ipv4 || other.Index == self.index ||
				other.flags&unix.RTF_UP == 0 {
				continue
			}
			if other.flags&unix.RTF_IFSCOPE == 0 {
				return other
			}
			if ofOne.Index == 0 {
				ofOne = other
			}
		}
		return ofOne
	}
	return pick(true), pick(false)
}

// Whether another interface has to, or a range around it, so that it is left to that one.
func (self *tunnel) takenByOther(held []heldRoute, to netip.Prefix) bool {
	if sharedSpace.Bits() <= to.Bits() && sharedSpace.Contains(to.Addr()) {
		// the network's own addresses may lie in a carrier's range: only the very same route is another's
		return slices.ContainsFunc(held, func(other heldRoute) bool {
			return other.usable() && other.Index != self.index && other.To == to
		})
	}
	return slices.ContainsFunc(held, func(other heldRoute) bool {
		return other.usable() && other.Index != self.index && reservingBitCount <= other.To.Bits() &&
			other.To.Bits() <= to.Bits() && other.To.Contains(to.Addr())
	})
}

// Puts exactly wanted on, the last to go on the first to come off. Of what is on already, it puts on again what held no
// longer has: an interface that goes down takes the ways round by it along. Answers how many another program has, and
// notes in done what the system refused, which stays as it was.
func (self *tunnel) setRoutes(wanted []route, held []heldRoute, done *tunhelper.Done) int {
	// first the file, so a crash in the middle leaves nothing that no file names
	recordErr := self.rememberLeft(slices.Concat(self.routes, wanted))
	leftCount, on := 0, []route{}
	refuse := func(route route, err error) {
		what := tunhelper.ChangeRoute
		if route.Index != self.index {
			what = tunhelper.ChangeWayRound
		} else if slices.Contains(parts4, route.To) || slices.Contains(parts6, route.To) {
			what = tunhelper.ChangeDefault
		}
		done.FailedCount += 1
		done.Refuse(what, route.To.Addr().Is6(), err)
	}
	// A physical route may have been replaced since the last request. The original
	// snapshot can also predate a partial install being rolled back in this call.
	var current []heldRoute
	var readErr error
	checked := false
	for _, r := range slices.Backward(self.routes) {
		if !slices.Contains(wanted, r) {
			if r.Index != self.index {
				if !checked {
					current, readErr = self.helper.kernel.table()
					checked = true
				}
				if readErr == nil && !slices.ContainsFunc(current, func(h heldRoute) bool { return h.is(r) && h.flags&unix.RTF_STATIC != 0 }) {
					continue
				}
			}
			var err error
			if r.Index != self.index && readErr != nil {
				err = readErr
			} else {
				err = self.helper.kernel.route(r, false)
			}
			if err == nil || errors.Is(err, unix.ESRCH) {
				continue
			}
			refuse(r, err)
		}
		on = append(on, r)
	}
	for _, r := range wanted {
		at := slices.Index(on, r)
		matches := func(other heldRoute) bool { return other.is(r) }
		if at >= 0 && slices.ContainsFunc(held, matches) {
			continue
		}
		err := recordErr
		if r.Index == self.index || err == nil {
			err = self.helper.kernel.route(r, true)
		}
		if at >= 0 && errors.Is(err, unix.EEXIST) {
			if current, readErr := self.helper.kernel.table(); readErr == nil && slices.ContainsFunc(current, matches) {
				continue
			}
		}
		if err == nil {
			if at < 0 {
				on = append(on, r)
			}
			continue
		}
		if at >= 0 {
			on = slices.Delete(on, at, at+1)
		}
		if errors.Is(err, unix.EEXIST) && !slices.Contains(parts4, r.To) && !slices.Contains(parts6, r.To) {
			leftCount++
		} else {
			refuse(r, err)
		}
	}
	// in wanted's order, whenever each went on, so that a part always comes off before the ways round it
	self.routes = []route{}
	for _, route := range slices.Concat(wanted, on) {
		if slices.Contains(on, route) && !slices.Contains(self.routes, route) {
			self.routes = append(self.routes, route)
		}
	}
	if err := self.rememberLeft(self.routes); err != nil {
		done.FailedCount++
		done.Refuse(tunhelper.ChangeTable, false, err)
	}
	return leftCount
}

// Puts exactly wanted on the tunnel, but an address that lies where another interface reaches, which would take that
// host's place. The new ones go on first. macOS has programs use the address that their route leans on, and a route goes
// on leaning on one that is gone, so the tunnel's lean on one that stays before the others come off.
func (self *tunnel) setAddresses(wanted []netip.Addr, held []heldRoute, done *tunhelper.Done) {
	refuse := func(address netip.Addr, err error) {
		done.FailedCount += 1
		done.Refuse(tunhelper.ChangeAddress, address.Is6(), err)
	}
	on := slices.Clone(self.addresses)
	for _, address := range wanted {
		if slices.Contains(on, address) {
			continue
		}
		err := error(unix.EADDRINUSE)
		if !self.takenByOther(held, netip.PrefixFrom(address, address.BitLen())) {
			err = self.helper.kernel.address(self.name, address, true)
		}
		if err != nil {
			refuse(address, err)
			continue
		}
		on = append(on, address)
	}
	stays := slices.IndexFunc(on, func(address netip.Addr) bool { return address.Is4() && slices.Contains(wanted, address) })
	goes := slices.ContainsFunc(on, func(address netip.Addr) bool { return address.Is4() && !slices.Contains(wanted, address) })
	for _, route := range self.routes {
		if goes && 0 <= stays && route.Index == self.index && route.To.Addr().Is4() {
			if err := self.helper.kernel.lean(route, on[stays]); err != nil && !errors.Is(err, unix.ESRCH) {
				refuse(on[stays], err)
			}
		}
	}
	self.addresses = []netip.Addr{}
	for _, address := range on {
		if !slices.Contains(wanted, address) {
			err := self.helper.kernel.address(self.name, address, false)
			if err == nil || errors.Is(err, unix.EADDRNOTAVAIL) {
				continue
			}
			refuse(address, err)
		}
		self.addresses = append(self.addresses, address)
	}
}

// Takes off all that is on. What lies in the tunnel alone goes with the daemon's descriptor in any case.
func (self *tunnel) close() {
	self.setRoutes(nil, nil, &tunhelper.Done{})
	self.setNames(nil, netip.Addr{})
	self.setAddresses(nil, nil, &tunhelper.Done{})
	if !slices.ContainsFunc(self.routes, func(r route) bool { return r.Index != self.index }) {
		os.Remove(self.helper.leftPath(self.helper.owner()))
	}
	self.left.Close()
}
