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

// A default route in parts that leave the sdk's fixed local networks alone.
var (
	public4 = tunhelper.PublicRoutes(netip.MustParsePrefix("0.0.0.0/0"))
	public6 = tunhelper.PublicRoutes(netip.MustParsePrefix("::/0"))
)

var (
	// The range in which a carrier's or another overlay's wide route may lie around the network's own (§17.4).
	sharedSpace = netip.MustParsePrefix("100.64.0.0/10")
)

// A route wider than this is some program's default route, whole or in parts, and reserves nothing.
const reservingBitCount = 8

// The kinds of interface that VPNs have, in the numbers of <ipifcons.h>: a modem's or a call, one that a program makes, and
// one inside another network.
const (
	interfacePpp     = 23
	interfaceVirtual = 53
	interfaceTunnel  = 131
)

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
	metric  uint32
	foreign bool
	// Whether its interface has a network now.
	connected bool
	// What its interface is.
	interfaceType uint32
	// Whether it is its interface's own network, in which the computer has an address.
	joined bool
}

func (self *heldRoute) ofVpnKind() bool {
	return slices.Contains([]uint32{interfacePpp, interfaceVirtual, interfaceTunnel}, self.interfaceType)
}

// An open tunnel and what is on.
type tunnel struct {
	caller    connection
	unguard   func() error
	helper    *helper
	number    int
	adapter   adapter
	luid      uint64
	release   func()
	confirmed bool
	repairing bool
	ipv6Ready bool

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
	if err := self.recoverRoutes(number); err != nil {
		self.free(number)
		return nil, err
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
		self.recoverRoutes(number)
		self.system.names(number, nil, netip.Addr{})
	}
}

// Check both the exact route and its creation attributes before removal. Preserve failures across restarts.
func (self *helper) recoverRoutes(number int) error {
	routes, err := self.system.remembered(number)
	if err != nil || len(routes) == 0 {
		return err
	}
	held, err := self.system.table()
	if err != nil {
		return err
	}
	var pending []route
	for _, r := range routes {
		if !r.To.IsSingleIP() || !slices.ContainsFunc(held, func(h heldRoute) bool { return h.route == r && !h.foreign }) {
			continue
		}
		if err := self.system.route(r, false); err != nil && !errors.Is(err, errGone) {
			pending = append(pending, r)
		}
	}
	if err := self.system.remember(number, pending); err != nil {
		return err
	}
	if len(pending) != 0 {
		return errors.New("a previous tunnel still has routes")
	}
	return nil
}

// Keep the host-wide claim until the public routes are gone or the adapter closes.
// A failed removal still owns the claim. Retry it on the next
// request, before any other tunnel can take the computer's traffic.
func (self *tunnel) releaseDefault(done *tunhelper.Done) {
	if self.unguard != nil {
		if err := self.unguard(); err != nil {
			done.FailedCount++
			done.Refuse(tunhelper.ChangeDefault, false, err)
			return
		}
		self.unguard = nil
	}
	if self.release != nil {
		self.release()
		self.release = nil
	}
}

// Makes the tunnel what wanted says, as far as the system and other programs let it.
func (self *tunnel) set(wanted *tunhelper.Set) *tunhelper.Done {
	done := &tunhelper.Done{}
	ready, err := self.adapter.ipv6()
	if err != nil {
		done.FailedCount++
		done.Refuse(tunhelper.ChangeLink, true, err)
		if wanted.DefaultTraffic {
			done.DefaultTraffic = tunhelper.DefaultRefused
		}
		self.repairing = self.confirmed || self.repairing
		self.confirmed = false
		return done
	}
	self.ipv6Ready = ready
	if wanted.DefaultTraffic && self.release == nil {
		self.release, err = self.helper.system.claimDefault()
		if err != nil {
			done.DefaultTraffic = tunhelper.DefaultHalfInUse
		}
	}
	defer func() {
		if !slices.ContainsFunc(self.routes, func(r route) bool {
			return r.Luid == self.luid && (slices.Contains(public4, r.To) || slices.Contains(public6, r.To))
		}) {
			self.releaseDefault(done)
		}
	}()
	held, err := self.helper.system.table()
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
	networks := self.networks(held)
	beats := func(other heldRoute) bool { return slices.Contains(networks, other) }
	self.setAddresses(wanted.Addresses, func(address netip.Addr) bool {
		to := netip.PrefixFrom(address, address.BitLen())
		return self.takenByOther(held, to, func(other heldRoute) bool {
			// what a local network handed out keeps none of the network's own addresses off
			return wanted.IsOwn(to) && !other.joined && beats(other)
		})
	}, done)
	cards := []tunhelper.CardRoute{}
	for _, other := range networks {
		cards = append(cards, tunhelper.CardRoute{Card: other.Luid, To: other.To, Router: other.Gateway, Joined: other.joined})
	}
	beside := wanted.Beside(cards)
	// of two routes for a single address Windows takes the one whose interface costs less, which may be theirs
	halves, singles := beside.Halves()
	routes := []route{}
	for _, to := range wanted.Routes {
		if slices.Contains(beside.Left, to) ||
			self.takenByOther(held, to, func(other heldRoute) bool { return wanted.IsOwn(to) && beats(other) }) {
			done.LeftCount += 1
		} else if !slices.Contains(beside.HandedOut, to) {
			routes = append(routes, route{To: to, Luid: self.luid})
		}
	}
	for _, half := range halves {
		if one := (route{To: half, Luid: self.luid}); !slices.Contains(routes, one) {
			routes = append(routes, one)
		}
	}
	done.LeftCount += beside.PartCount + len(singles)
	if wanted.DefaultTraffic && self.release != nil {
		self.setDefault(routes, held, wanted, done)
	} else {
		done.LeftCount += self.setRoutes(routes, held, done)
	}
	self.repairing = (self.confirmed || self.repairing) && done.DefaultTraffic == tunhelper.DefaultRefused
	self.confirmed = done.DefaultTraffic == tunhelper.DefaultOn
	if !self.confirmed && !self.repairing {
		zones := wanted.Zones
		if !self.leads(held, wanted.Resolver) {
			// whoever has the resolver's address would be asked for the names, and answer them
			zones = nil
		}
		done.Names = self.setNames(zones, wanted.Resolver) && len(zones) == len(wanted.Zones)
	}
	return done
}

// The routes of the computer's networks, without this tunnel's ways round it. A modem's interface is of a VPN's kind and
// yet the computer's one way out: it is a network where no network has a default route.
func (self *tunnel) networks(held []heldRoute) []heldRoute {
	others := slices.DeleteFunc(slices.Clone(held), func(other heldRoute) bool {
		return other.Luid == self.luid || slices.Contains(self.routes, other.route)
	})
	isDefault := func(other heldRoute) bool { return other.To.Addr().Is4() && other.To.Bits() == 0 }
	hasNetworkDefault := slices.ContainsFunc(others, func(other heldRoute) bool { return isDefault(other) && !other.ofVpnKind() })
	return slices.DeleteFunc(slices.Clone(others), func(other heldRoute) bool {
		return other.ofVpnKind() && (hasNetworkDefault || !slices.ContainsFunc(others, func(same heldRoute) bool {
			return same.Luid == other.Luid && isDefault(same)
		}))
	})
}

// Whether what goes to address goes into the tunnel, beside what other interfaces held before.
func (self *tunnel) leads(held []heldRoute, address netip.Addr) bool {
	ours, others := []netip.Prefix{}, []netip.Prefix{}
	for _, one := range self.routes {
		if one.Luid == self.luid {
			ours = append(ours, one.To)
		}
	}
	for _, other := range held {
		if other.Luid != self.luid {
			others = append(others, other.To)
		}
	}
	return tunhelper.Leads(address, ours, others)
}

// Puts routes on, and with them everything else of the computer's traffic, or none of that and why.
func (self *tunnel) setDefault(routes []route, held []heldRoute, wanted *tunhelper.Set, done *tunhelper.Done) {
	default4, default6 := self.ownDefault(held, true), self.ownDefault(held, false)
	cover := slices.Concat(public4, public6)
	if !self.ipv6Ready && default6.Luid == 0 {
		cover = cover[:len(public4)]
	}
	other := []netip.Prefix{}
	for _, r := range held {
		if r.Luid != self.luid && !r.To.Addr().IsLoopback() {
			other = append(other, r.To)
		}
	}
	extra, complete := tunhelper.MoreSpecific(cover, other)
	seen := make(map[route]bool, len(routes)+len(cover)+len(extra))
	for _, r := range routes {
		seen[r] = true
	}
	parts := make([]route, 0, len(cover)+len(extra))
	for _, to := range append(cover, extra...) {
		part := route{To: to, Luid: self.luid}
		if !seen[part] {
			seen[part] = true
			parts = append(parts, part)
		}
	}
	switch {
	// a tunnel that carries goes on without one: a computer between two networks has none for a while, and its traffic
	// would leave beside the tunnel as soon as the next network is there
	case default4.Luid == 0 && !self.confirmed && !self.repairing:
		done.DefaultTraffic = tunhelper.DefaultNoDefaultRoute
	case slices.ContainsFunc(held, self.partOfOthersDefault):
		done.DefaultTraffic = tunhelper.DefaultHalfInUse
	case !complete || !wanted.FullResolver() || !slices.ContainsFunc(routes, func(r route) bool { return r.To.Contains(wanted.Resolver) }):
		done.DefaultTraffic = tunhelper.DefaultRefused
		if self.confirmed || self.repairing {
			return
		}
	default:
		if self.unguard == nil {
			undo, err := self.helper.system.guard(self.caller, self.luid)
			if err != nil {
				done.DefaultTraffic = tunhelper.DefaultRefused
				done.Refuse(tunhelper.ChangeDefault, false, err)
				done.LeftCount += self.setRoutes(routes, held, done)
				return
			}
			self.unguard = undo
		}
		tried := &tunhelper.Done{}
		tried.LeftCount = self.setRoutes(slices.Concat(routes, parts), held, tried)
		for _, r := range self.routes {
			delete(seen, r)
		}
		if len(seen) == 0 && self.leads(held, wanted.Resolver) {
			done.Names = self.setNames(wanted.NameZones(true), wanted.Resolver)
		}
		missing := len(seen) > 0 || !done.Names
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

// Whether another program carries the computer's default traffic with this route: another VPN's half, or a part of one,
// as our own app has it. Each is as narrow as the tunnel's parts or narrower, so what it takes would go beside the tunnel.
func (self *tunnel) partOfOthersDefault(other heldRoute) bool {
	return other.Luid != self.luid && tunhelper.PartOfDefault(other.To)
}

// The connected default route of the least combined metric.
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

// Whether another interface has to, or a range around it, so that it is left to that one. What beats says has no say.
func (self *tunnel) takenByOther(held []heldRoute, to netip.Prefix, beats func(heldRoute) bool) bool {
	return slices.ContainsFunc(held, func(other heldRoute) bool {
		if other.Luid == self.luid || beats(other) {
			return false
		}
		if sharedSpace.Bits() <= to.Bits() && sharedSpace.Contains(to.Addr()) {
			// the network's own addresses may lie in a carrier's range: only the very same route is another's
			return other.To == to
		}
		return reservingBitCount <= other.To.Bits() && other.To.Bits() <= to.Bits() && other.To.Contains(to.Addr())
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
		} else if slices.Contains(public4, route.To) || slices.Contains(public6, route.To) {
			what = tunhelper.ChangeDefault
		}
		done.FailedCount += 1
		done.Refuse(what, route.To.Addr().Is6(), err)
	}
	// first the note, so a crash in the middle leaves nothing that isn't in it
	recordErr := self.remember(slices.Concat(self.routes, wanted))
	leftCount := 0
	want := make(map[route]bool, len(wanted))
	for _, r := range wanted {
		want[r] = true
	}
	existing := make(map[route]bool, len(held))
	for _, r := range held {
		if !r.foreign {
			existing[r.route] = true
		}
	}
	on := make(map[route]bool, len(wanted))
	left := []route{}
	// A physical route may have been replaced since the last request. The original
	// snapshot can also predate a partial install being rolled back in this call.
	var current []heldRoute
	var readErr error
	checked := false
	for _, r := range slices.Backward(self.routes) {
		if !want[r] {
			if r.Luid != self.luid {
				if !checked {
					current, readErr = self.helper.system.table()
					checked = true
				}
				if readErr == nil && !slices.ContainsFunc(current, func(h heldRoute) bool { return h.route == r && !h.foreign }) {
					continue
				}
			}
			var err error
			if r.Luid != self.luid && readErr != nil {
				err = readErr
			} else {
				err = self.helper.system.route(r, false)
			}
			if err == nil || errors.Is(err, errGone) {
				continue
			}
			refuse(r, err)
			left = append(left, r)
		}
		on[r] = true
	}
	for _, r := range wanted {
		already := on[r]
		matches := func(h heldRoute) bool { return h.route == r && !h.foreign }
		if already && existing[r] {
			continue
		}
		err := recordErr
		if r.Luid == self.luid || err == nil {
			err = self.helper.system.route(r, true)
		}
		if errors.Is(err, errThere) && (already || r.Luid == self.luid) {
			if current, readErr := self.helper.system.table(); readErr == nil && slices.ContainsFunc(current, matches) {
				err = nil
			}
		}
		if err == nil {
			on[r] = true
			existing[r] = true
			continue
		}
		delete(on, r)
		if errors.Is(err, errThere) && r.Luid != self.luid {
			leftCount++
		} else {
			refuse(r, err)
		}
	}
	// Keep the requested order and append only failed deletions.
	self.routes = self.routes[:0]
	for _, r := range slices.Concat(wanted, left) {
		if on[r] {
			self.routes = append(self.routes, r)
			delete(on, r)
		}
	}
	if err := self.remember(self.routes); err != nil {
		done.FailedCount++
		done.Refuse(tunhelper.ChangeTable, false, err)
	}
	return leftCount
}

// Notes the routes among routes that leave by another interface.
func (self *tunnel) remember(routes []route) error {
	outside := slices.DeleteFunc(slices.Clone(routes), func(route route) bool { return route.Luid == self.luid })
	return self.helper.system.remember(self.number, outside)
}

// Puts exactly wanted on the tunnel, but an address that is taken: one that lies where another interface reaches would take
// that host's place.
func (self *tunnel) setAddresses(wanted []netip.Addr, taken func(netip.Addr) bool, done *tunhelper.Done) {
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
		if !taken(address) {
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
	self.releaseDefault(&tunhelper.Done{})
	self.helper.free(self.number)
}
