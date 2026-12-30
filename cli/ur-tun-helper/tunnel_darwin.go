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

// A default route in two halves, IPv4's and then IPv6's: each wins over the computer's own default route, which stays.
var (
	halves4 = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	halves6 = []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
)

// The range in which a carrier's or another overlay's wide route may lie around the network's own (§17.4).
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// A route wider than this is some program's default route, whole or in parts, and reserves nothing.
const reservingBitCount = 8

// What goes where: into the tunnel, or, with a gateway, the computer's own way.
type route struct {
	To      netip.Prefix `json:"to"`
	Gateway netip.Addr   `json:"gateway"`
	Index   int          `json:"index"`
}

// A route the computer has, with the kernel's flags.
type heldRoute struct {
	route
	flags int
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
	// Puts a route on, or takes it off: EEXIST where one is there, ESRCH where none is.
	route(route route, on bool) error
	// Every route the computer has.
	table() ([]heldRoute, error)
}

// An open tunnel and what is on.
type tunnel struct {
	helper *helper
	name   string
	index  int
	// the file that names this tunnel's routes outside it, for the next helper if this one dies (left_darwin.go)
	left *os.File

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
		if wanted.DefaultTraffic {
			done.DefaultTraffic = tunhelper.DefaultRefused
		}
		return done
	}
	done.FailedCount += self.setAddresses(wanted.Addresses, held)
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
		left, failed := self.setRoutes(routes, held)
		done.LeftCount += left
		done.FailedCount += len(failed)
	}
	done.Names = self.setNames(wanted.Zones, wanted.Resolver)
	return done
}

// Puts routes on, and with them everything else of the computer's traffic, or none of that and why.
func (self *tunnel) setDefault(routes []route, held []heldRoute, wanted *tunhelper.Set, done *tunhelper.Done) {
	default4, default6 := self.ownDefaults(held)
	halves := []route{}
	for _, half := range slices.Concat(halves4, halves6) {
		if slices.ContainsFunc(held, func(other heldRoute) bool {
			return other.usable() && other.To == half && other.Index != self.index
		}) {
			done.DefaultTraffic = tunhelper.DefaultHalfInUse
		}
		halves = append(halves, route{To: half, Index: self.index})
	}
	if default4.Index == 0 {
		done.DefaultTraffic = tunhelper.DefaultNoDefaultRoute
	}
	if done.DefaultTraffic == "" {
		// the ways round the tunnel go on before the halves, so nothing meets a half that should not
		left, failed := self.setRoutes(slices.Concat(routes, self.waysRound(held, wanted, default4, default6), halves), held)
		// a computer with no IPv6 of its own may refuse IPv6's halves, and loses nothing by it
		failed = slices.DeleteFunc(failed, func(route route) bool {
			return default6.Index == 0 && slices.Contains(halves6, route.To)
		})
		if !slices.ContainsFunc(failed, func(route route) bool { return slices.Contains(halves, route) }) {
			done.LeftCount += left
			done.FailedCount += len(failed)
			done.DefaultTraffic = tunhelper.DefaultOn
			return
		}
		done.DefaultTraffic = tunhelper.DefaultRefused
	}
	left, failed := self.setRoutes(routes, held)
	done.LeftCount += left
	done.FailedCount += len(failed)
}

// The routes that keep wanted.Keep on the computer's own way: one for each address that only its default route reaches.
func (self *tunnel) waysRound(held []heldRoute, wanted *tunhelper.Set, default4 route, default6 route) []route {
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
				!slices.Contains(self.routes, other.route)
		})
		if reached || slices.ContainsFunc(wanted.Routes, func(to netip.Prefix) bool { return to.Contains(address) }) {
			continue
		}
		ways = append(ways, route{To: whole, Gateway: way.Gateway, Index: way.Index})
	}
	return ways
}

// The computer's own default routes, IPv4's and IPv6's, of index 0 where it has none: the one for every program, else
// the first of a single interface.
func (self *tunnel) ownDefaults(held []heldRoute) (route, route) {
	pick := func(ipv4 bool) route {
		ofOne := route{}
		for _, other := range held {
			if other.To.Bits() != 0 || other.To.Addr().Is4() != ipv4 || other.Index == self.index ||
				other.flags&unix.RTF_UP == 0 {
				continue
			}
			if other.flags&unix.RTF_IFSCOPE == 0 {
				return other.route
			}
			if ofOne.Index == 0 {
				ofOne = other.route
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
// longer has: a network that goes away takes the ways round by it along. Answers how many another program has, and those
// the system refused, which stay as they were.
func (self *tunnel) setRoutes(wanted []route, held []heldRoute) (int, []route) {
	// first the file, so a crash in the middle leaves nothing that no file names
	self.rememberLeft(slices.Concat(self.routes, wanted))
	leftCount, failed, on := 0, []route{}, []route{}
	for _, held := range slices.Backward(self.routes) {
		if !slices.Contains(wanted, held) {
			err := self.helper.kernel.route(held, false)
			if err == nil || errors.Is(err, unix.ESRCH) {
				continue
			}
			failed = append(failed, held)
		}
		on = append(on, held)
	}
	for _, route := range wanted {
		ours := slices.Contains(on, route)
		if ours && slices.ContainsFunc(held, func(other heldRoute) bool { return other.route == route && other.usable() }) {
			continue
		}
		err := self.helper.kernel.route(route, true)
		switch {
		case ours && (err == nil || errors.Is(err, unix.EEXIST)):
		case err == nil:
			on = append(on, route)
		case errors.Is(err, unix.EEXIST) && !slices.Contains(halves4, route.To) && !slices.Contains(halves6, route.To):
			leftCount += 1
		default:
			failed = append(failed, route)
		}
	}
	// in wanted's order, whenever each went on, so that a half always comes off before the ways round it
	self.routes = []route{}
	for _, route := range slices.Concat(wanted, on) {
		if slices.Contains(on, route) && !slices.Contains(self.routes, route) {
			self.routes = append(self.routes, route)
		}
	}
	self.rememberLeft(self.routes)
	return leftCount, failed
}

// Puts exactly wanted on the tunnel, but an address that lies where another interface reaches, which would take that
// host's place, and answers how many changes were refused.
func (self *tunnel) setAddresses(wanted []netip.Addr, held []heldRoute) int {
	failedCount, on := 0, []netip.Addr{}
	for _, held := range self.addresses {
		if !slices.Contains(wanted, held) {
			err := self.helper.kernel.address(self.name, held, false)
			if err == nil || errors.Is(err, unix.EADDRNOTAVAIL) {
				continue
			}
			failedCount += 1
		}
		on = append(on, held)
	}
	for _, address := range wanted {
		if slices.Contains(on, address) {
			continue
		}
		if self.takenByOther(held, netip.PrefixFrom(address, address.BitLen())) ||
			self.helper.kernel.address(self.name, address, true) != nil {
			failedCount += 1
			continue
		}
		on = append(on, address)
	}
	self.addresses = on
	return failedCount
}

// Takes off all that is on. What lies in the tunnel alone goes with the daemon's descriptor in any case.
func (self *tunnel) close() {
	self.setRoutes(nil, nil)
	self.setNames(nil, netip.Addr{})
	self.setAddresses(nil, nil)
	self.helper.removeLeft(self.left)
}
