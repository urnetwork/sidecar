// One tunnel: what is on, and how a Set changes it. Every change is a comparison of what is wanted with what this
// program put on, so nothing of another program's is ever changed or removed.
//
//	addresses  on the tunnel
//	routes     of the network, in the main table, into the tunnel
//	default    dns first, then both default routes except for the fixed local
//	           prefixes. A throw continues the lookup in the main table,
//	           which also holds explicit routes to the person's devices.
//	ur's own   sockets are bound to the computer's interface, whose lookup skips the tunnel's route

package main

import (
	"errors"
	"net/netip"
	"os"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

const (
	// ur's table, as an ur that runs as root has it ("ur" in its bytes), and the places of this program's two rules, which
	// come after the two of such an ur (32760 and 32761)
	ownTable      = 0x7572
	dnsTable      = 0x7573
	mainFirst     = 32762
	ownTableAfter = mainFirst + 1
	// Who put a route on, for the kernel to keep beside it: this program, and neither ur nor another
	protocol = 0x76
	// Who put a rule on: the kernel, it says. systemd-networkd takes off, each time it sets an interface up, every rule
	// that isn't its own, "except for rules with protocol kernel" (networkd.conf, ManageForeignRoutingPolicyRules). With
	// another word here the computer's traffic would leave beside the tunnel until ur puts the rule on again
	ruleProtocol = unix.RTPROT_KERNEL
)

var (
	default4 = netip.MustParsePrefix("0.0.0.0/0")
	default6 = netip.MustParsePrefix("::/0")
	// The range in which a carrier's or another overlay's wide route may lie around the network's own (§17.4).
	sharedSpace = netip.MustParsePrefix("100.64.0.0/10")
)

// A route wider than this is some program's default route, whole or in parts, and reserves nothing.
const reservingBitCount = 8

// What goes where: into the interface at Index, or, with none, on to the next table (a throw).
type route struct {
	Table uint32
	To    netip.Prefix
	Index int
}

// Keep the local prefixes with the rules across networkd restarts.
// A build-three host route keeps its old protocol for recovery.
func (self route) owner() uint8 {
	if self.Index == 0 && self.Table == ownTable && slices.Contains(tunhelper.LocalRoutes(), self.To) {
		return unix.RTPROT_KERNEL
	}
	return protocol
}

// A route the computer has.
type heldRoute struct {
	route
	protocol uint8
	kind     uint8
	foreign  bool
	// by which it goes, where there is one
	router netip.Addr
}

// A gateway, multipath or non-unicast replacement cannot prove coverage.
func (self *heldRoute) is(want route) bool {
	return !self.foreign && self.route == want && self.protocol == want.owner() && (want.Index == 0 && self.kind == unix.RTN_THROW || want.Index > 0 && self.kind == unix.RTN_UNICAST)
}

// The dns lookup comes before the public one. Both precede main.
type rule struct {
	Ipv6     bool
	Priority uint32
	Table    uint32
}

type heldRule struct {
	rule
	protocol uint8
	// Whether it sends to its table what any program sends, which has no mark and nothing else that sets it apart.
	all bool
	// The shortest matching route allowed through this rule, zero without suppression.
	minBits uint32
	foreign bool
}

// Whether rule is on as this one.
func (self *heldRule) is(rule rule) bool {
	if self.foreign || self.rule != rule || self.protocol != ruleProtocol || self.all == (rule.Table == dnsTable) {
		return false
	}
	if rule.Priority == mainFirst && rule.Table == unix.RT_TABLE_MAIN {
		return self.minBits == 1
	}
	return self.minBits == 0
}

// Whether this program put the rule on, which its place says.
func (self *heldRule) ours() bool {
	return self.is(self.rule) &&
		(self.Priority == mainFirst && (self.Table == unix.RT_TABLE_MAIN || self.Table == dnsTable) || self.Priority == ownTableAfter && self.Table == ownTable)
}

// What this program asks of the system.
type kernel interface {
	ipv6Disabled() bool
	// Opens a tunnel, not up yet: its descriptor, its name and its index.
	open() (*os.File, string, int, error)
	// Has the interface take no address, route or setting from a packet, whatever the computer's own settings are.
	settle(index int) error
	// Turns the interface on.
	up(index int) error
	// Deletes the interface, should its descriptor's last holder have made it stay.
	remove(index int) error
	// Puts an address on the interface, or takes it off: EADDRNOTAVAIL where it isn't there.
	address(index int, address netip.Addr, on bool) error
	// Puts a route on, or takes it off: EEXIST where one is there, ESRCH where none is.
	route(route route, on bool) error
	// Puts a rule on, or takes it off: EEXIST where one is there, ENOENT where none is.
	rule(rule rule, on bool) error
	// Every route of every table, and every rule.
	routes() ([]heldRoute, error)
	rules() ([]heldRule, error)
	// The interfaces that lead to one other end, as VPNs' and modems' do, this one among them.
	tunnels() ([]int, error)
	// Has the system's resolver ask resolver for the names of zones on the interface, or nothing for no zone.
	names(index int, zones []string, resolver netip.Addr, mdns bool) error
}

// An open tunnel and what is on.
type tunnel struct {
	helper *helper
	name   string
	index  int
	// the lock that says which tunnel carries default traffic, nil while this one doesn't (left_linux.go)
	carrying  *os.File
	confirmed bool

	addresses []netip.Addr
	// the last of them comes off first
	routes []route
	rules  []rule
	named  bool
}

// Opens a tunnel with nothing on it.
func (self *helper) open() (*tunnel, *os.File, error) {
	device, name, index, err := self.kernel.open()
	if err != nil {
		return nil, nil, err
	}
	// the settings first: from the moment it is up, the interface hears what is written into the descriptor
	if err = self.kernel.settle(index); err == nil {
		err = self.kernel.up(index)
	}
	if err != nil {
		device.Close()
		return nil, nil, err
	}
	return &tunnel{helper: self, name: name, index: index}, device, nil
}

// Makes the tunnel what wanted says, as far as the system and other programs let it.
func (self *tunnel) set(wanted *tunhelper.Set) *tunhelper.Done {
	done := &tunhelper.Done{}
	// once more each time, since another program may have changed them
	what, held, heldRules, tunnels := tunhelper.ChangeLink, []heldRoute{}, []heldRule{}, []int{}
	err := self.helper.kernel.settle(self.index)
	if err == nil {
		what = tunhelper.ChangeTable
		held, err = self.helper.kernel.routes()
	}
	if err == nil {
		heldRules, err = self.helper.kernel.rules()
	}
	if err == nil {
		tunnels, err = self.helper.kernel.tunnels()
	}
	if err != nil {
		// without the tables nothing can be compared: what is on stays, and ur asks again
		done.FailedCount += 1
		done.Refuse(what, false, err)
		if self.confirmed {
			done.DefaultTraffic = tunhelper.DefaultOn
		} else if wanted.DefaultTraffic {
			done.DefaultTraffic = tunhelper.DefaultRefused
		}
		return done
	}
	vpns := self.otherVpns(held, tunnels)
	cards, handedOut := self.cardRoutes(held, vpns)
	self.setAddresses(wanted.Addresses, func(address netip.Addr) bool {
		to := netip.PrefixFrom(address, address.BitLen())
		return self.takenByOther(slices.DeleteFunc(slices.Clone(held), func(other heldRoute) bool {
			// what a local network handed out keeps none of the network's own addresses off
			return wanted.IsOwn(to) && slices.Contains(handedOut, other)
		}), to) || slices.ContainsFunc(held, func(other heldRoute) bool {
			return other.Table == unix.RT_TABLE_LOCAL && other.kind == unix.RTN_LOCAL && other.To == to && other.Index != self.index
		})
	}, done)
	beside := wanted.Beside(cards)
	ranges, singles := beside.Halves()
	for _, to := range wanted.Routes {
		of := held
		if wanted.IsOwn(to) {
			// a network card has no say
			of = slices.DeleteFunc(slices.Clone(held), func(other heldRoute) bool { return !slices.Contains(vpns, other.Index) })
		}
		if slices.Contains(beside.Left, to) || self.takenByOther(of, to) {
			done.LeftCount += 1
		} else if !slices.Contains(beside.HandedOut, to) {
			ranges = append(ranges, to)
		}
	}
	// a single address has no halves: IPv4's goes into the tunnel where the other route has a metric, as most have. IPv6's
	// has one too, which may be the higher
	for _, to := range singles {
		if to.Addr().Is4() {
			ranges = append(ranges, to)
		} else {
			done.LeftCount += 1
		}
	}
	done.LeftCount += beside.PartCount
	routes := []route{}
	for _, to := range ranges {
		if one := (route{Table: unix.RT_TABLE_MAIN, To: to, Index: self.index}); !slices.Contains(routes, one) {
			routes = append(routes, one)
		}
	}
	if !wanted.DefaultTraffic || !self.setDefault(routes, held, heldRules, wanted, done) {
		self.setRules(nil, heldRules, done)
		done.LeftCount += self.setRoutes(routes, held, done)
		self.letGo()
		done.Names = self.setNames(wanted, false, self.leads(held, wanted.Resolver))
	}
	if self.carrying != nil {
		self.confirmed = done.DefaultTraffic == tunhelper.DefaultOn
		if err := self.remember(nil, nil); err != nil {
			done.FailedCount++
			done.Refuse(tunhelper.ChangeTable, false, err)
		}
	}
	return done
}

// Of the interfaces that are tunnels, those of other VPNs: a modem's may be one too, and has the computer's default route.
func (self *tunnel) otherVpns(held []heldRoute, tunnels []int) []int {
	return slices.DeleteFunc(slices.Clone(tunnels), func(index int) bool {
		return index == self.index || slices.ContainsFunc(held, func(other heldRoute) bool {
			return other.Table == unix.RT_TABLE_MAIN && other.To.Bits() == 0 && other.Index == index
		})
	})
}

// What the computer's network cards have in the main table, vpns being the interfaces of other VPNs, and those of them
// that a local network handed out.
func (self *tunnel) cardRoutes(held []heldRoute, vpns []int) ([]tunhelper.CardRoute, []heldRoute) {
	own := map[int][]netip.Addr{}
	for _, other := range held {
		if other.Table == unix.RT_TABLE_LOCAL && other.kind == unix.RTN_LOCAL {
			own[other.Index] = append(own[other.Index], other.To.Addr())
		}
	}
	cards, handedOut := []tunhelper.CardRoute{}, []heldRoute{}
	for _, other := range held {
		if other.Table != unix.RT_TABLE_MAIN || other.kind != unix.RTN_UNICAST || other.Index == self.index || slices.Contains(vpns, other.Index) {
			continue
		}
		card := tunhelper.NewCardRoute(uint64(other.Index), other.To, other.router, own[other.Index]...)
		cards = append(cards, card)
		if !card.Joined {
			handedOut = append(handedOut, other)
		}
	}
	return cards, handedOut
}

// Whether what goes to address goes into the tunnel, beside what other interfaces held before.
func (self *tunnel) leads(held []heldRoute, address netip.Addr) bool {
	ours, others := []netip.Prefix{}, []netip.Prefix{}
	for _, one := range self.routes {
		if one.Table == unix.RT_TABLE_MAIN {
			ours = append(ours, one.To)
		}
	}
	for _, other := range held {
		if other.Table != unix.RT_TABLE_LOCAL && other.Table != ownTable && other.kind == unix.RTN_UNICAST && other.Index != self.index {
			others = append(others, other.To)
		}
	}
	return tunhelper.Leads(address, ours, others)
}

// Puts routes on, and with them everything else of the computer's traffic, or answers false and says in done why not.
func (self *tunnel) setDefault(routes []route, held []heldRoute, heldRules []heldRule, wanted *tunhelper.Set, done *tunhelper.Done) bool {
	has := func(to netip.Prefix) bool {
		return slices.ContainsFunc(held, func(other heldRoute) bool {
			return other.Table == unix.RT_TABLE_MAIN && other.kind == unix.RTN_UNICAST && other.To == to && other.Index != self.index
		})
	}
	// A tunnel that carries goes on without one: a computer between two networks has none for a while, and its traffic
	// would leave beside the tunnel as soon as the next network is there
	if !has(default4) && self.carrying == nil {
		done.DefaultTraffic = tunhelper.DefaultNoDefaultRoute
		return false
	}
	repair := self.carrying != nil
	if !wanted.FullResolver() {
		done.DefaultTraffic = tunhelper.DefaultRefused
		return repair
	}
	if self.defaultOfOthers(held, heldRules) || !self.carry() {
		done.DefaultTraffic = tunhelper.DefaultHalfInUse
		return false
	}
	tried := &tunhelper.Done{}
	extras := []route{{Table: ownTable, To: default4, Index: self.index}, {Table: ownTable, To: default6, Index: self.index}}
	extras = append(extras, route{Table: dnsTable, To: default4, Index: self.index}, route{Table: dnsTable, To: default6, Index: self.index})
	for _, local := range tunhelper.LocalRoutes() {
		extras = append(extras, route{Table: ownTable, To: local})
	}
	rules := []rule{}
	for _, ipv6 := range []bool{false, true} {
		rules = append(rules, rule{Ipv6: ipv6, Priority: mainFirst, Table: dnsTable}, rule{Ipv6: ipv6, Priority: ownTableAfter, Table: ownTable})
	}
	if !has(default6) && self.helper.kernel.ipv6Disabled() {
		extras = slices.DeleteFunc(extras, func(r route) bool { return r.To.Addr().Is6() })
		rules = rules[:2]
	}
	if err := self.remember(extras, rules); err != nil {
		done.DefaultTraffic = tunhelper.DefaultRefused
		done.Refuse(tunhelper.ChangeTable, false, err)
		done.FailedCount++
		return repair
	}
	// the rules last, so nothing meets a table that isn't whole
	tried.LeftCount = self.setRoutes(slices.Concat(routes, extras), held, tried)
	done.Names = self.setNames(wanted, true, self.leads(held, wanted.Resolver))
	if done.Names && tried.FailedCount == 0 && tried.LeftCount == 0 || repair {
		self.setRules(rules, heldRules, tried)
	}
	// A failed repair leaves the surviving routes in place for the next attempt.
	missing := !done.Names || slices.ContainsFunc(extras, func(r route) bool { return !slices.Contains(self.routes, r) }) ||
		slices.ContainsFunc(rules, func(r rule) bool { return !slices.Contains(self.rules, r) })
	if missing && !repair {
		done.Refused = append(done.Refused, slices.DeleteFunc(tried.Refused, func(r tunhelper.Refusal) bool { return r.What == tunhelper.ChangeRoute })...)
		done.DefaultTraffic = tunhelper.DefaultRefused
		return false
	}
	done.LeftCount += tried.LeftCount
	done.FailedCount += tried.FailedCount
	done.Refused = append(done.Refused, tried.Refused...)
	done.DefaultTraffic = tunhelper.DefaultOn
	if missing {
		done.DefaultTraffic = tunhelper.DefaultRefused
	}
	return true
}

// Whether another program carries the computer's default traffic, or a part of it, ahead of this one's rules: by a part of a
// default route in the main table, whose narrower routes the first rule keeps ahead, or by a rule of its own that sends
// all to a table with a default route, as VPNs have it.
func (self *tunnel) defaultOfOthers(held []heldRoute, heldRules []heldRule) bool {
	return slices.ContainsFunc(held, func(other heldRoute) bool {
		if other.kind != unix.RTN_UNICAST || other.Index == self.index || other.To.Bits() != 0 && !tunhelper.PartOfDefault(other.To) {
			return false
		}
		return other.Table == unix.RT_TABLE_MAIN && other.To.Bits() != 0 || slices.ContainsFunc(heldRules, func(rule heldRule) bool {
			return rule.all && rule.minBits <= uint32(other.To.Bits()) && !rule.ours() && rule.Ipv6 == other.To.Addr().Is6() && rule.Table == other.Table && rule.Priority <= ownTableAfter
		})
	})
}

// Whether another interface has to, or a range around it, in any table but those of this computer's own addresses and of
// default traffic, so that it is left to that one.
func (self *tunnel) takenByOther(held []heldRoute, to netip.Prefix) bool {
	return slices.ContainsFunc(held, func(other heldRoute) bool {
		if other.Table == unix.RT_TABLE_LOCAL || other.Table == ownTable || other.kind != unix.RTN_UNICAST || other.Index == self.index {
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
// longer has. Answers how many another program has, and notes in done what the system refused, which stays as it was.
func (self *tunnel) setRoutes(wanted []route, held []heldRoute, done *tunhelper.Done) int {
	leftCount, on := 0, []route{}
	refuse := func(route route, err error) {
		what := tunhelper.ChangeRoute
		if route.Index == 0 {
			what = tunhelper.ChangeWayRound
		} else if route.Table == ownTable || route.Table == dnsTable {
			what = tunhelper.ChangeDefault
		}
		done.FailedCount += 1
		done.Refuse(what, route.To.Addr().Is6(), err)
	}
	// A throw names no interface. Check it again before withdrawal, including
	// close and rollback where the initial snapshot predates the last changes.
	var current []heldRoute
	var readErr error
	checked := false
	for _, held := range slices.Backward(self.routes) {
		if (held.Table == ownTable || held.Table == dnsTable) && self.carrying == nil {
			continue
		}
		if !slices.Contains(wanted, held) {
			var err error
			if held.Index == 0 {
				if !checked {
					current, readErr = self.helper.kernel.routes()
					checked = true
				}
				if readErr == nil && !slices.ContainsFunc(current, func(r heldRoute) bool { return r.is(held) }) {
					continue
				}
				err = readErr
			}
			if err == nil {
				err = self.helper.kernel.route(held, false)
			}
			if err == nil || errors.Is(err, unix.ESRCH) {
				continue
			}
			refuse(held, err)
		}
		on = slices.Insert(on, 0, held)
	}
	for _, r := range wanted {
		at := slices.Index(on, r)
		matches := func(other heldRoute) bool { return other.is(r) }
		if at >= 0 && slices.ContainsFunc(held, matches) {
			continue
		}
		err := self.helper.kernel.route(r, true)
		if at >= 0 && errors.Is(err, unix.EEXIST) {
			if current, readErr := self.helper.kernel.routes(); readErr == nil && slices.ContainsFunc(current, matches) {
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
		if errors.Is(err, unix.EEXIST) && r.Table == unix.RT_TABLE_MAIN {
			leftCount++
		} else {
			refuse(r, err)
		}
	}
	self.routes = on
	return leftCount
}

// Puts exactly wanted on, and takes off first what isn't wanted, the last to go on the first. Of what is on already, it
// puts on again what held no longer has: an administrator or another program may have taken it off.
func (self *tunnel) setRules(wanted []rule, held []heldRule, done *tunhelper.Done) {
	if self.carrying == nil {
		return
	}
	on := []rule{}
	for _, held := range slices.Backward(self.rules) {
		if !slices.Contains(wanted, held) {
			err := self.helper.kernel.rule(held, false)
			if err == nil || errors.Is(err, unix.ENOENT) {
				continue
			}
			done.FailedCount += 1
			done.Refuse(tunhelper.ChangeRule, held.Ipv6, err)
		}
		on = slices.Insert(on, 0, held)
	}
	for _, r := range wanted {
		at := slices.Index(on, r)
		matches := func(other heldRule) bool { return other.is(r) }
		if at >= 0 && slices.ContainsFunc(held, matches) {
			continue
		}
		err := self.helper.kernel.rule(r, true)
		if at >= 0 && errors.Is(err, unix.EEXIST) {
			if current, readErr := self.helper.kernel.rules(); readErr == nil && slices.ContainsFunc(current, matches) {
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
		done.FailedCount++
		done.Refuse(tunhelper.ChangeRule, r.Ipv6, err)
	}
	self.rules = on
}

// Puts exactly wanted on the tunnel, but an address that is taken: one that lies where another interface reaches would take
// that host's place, and another may be this computer's own already.
func (self *tunnel) setAddresses(wanted []netip.Addr, taken func(netip.Addr) bool, done *tunhelper.Done) {
	refuse := func(address netip.Addr, err error) {
		done.FailedCount += 1
		done.Refuse(tunhelper.ChangeAddress, address.Is6(), err)
	}
	on := []netip.Addr{}
	for _, held := range self.addresses {
		if !slices.Contains(wanted, held) {
			err := self.helper.kernel.address(self.index, held, false)
			if err == nil || errors.Is(err, unix.EADDRNOTAVAIL) {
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
		err := error(unix.EADDRINUSE)
		if !taken(address) {
			err = self.helper.kernel.address(self.index, address, true)
		}
		if err != nil {
			refuse(address, err)
			continue
		}
		on = append(on, address)
	}
	self.addresses = on
}

// Has the system's resolver ask wanted.Resolver for the names of its zones, where leads says that the tunnel has its
// address, and search the link. Answers whether it does.
func (self *tunnel) setNames(wanted *tunhelper.Set, full bool, leads bool) bool {
	zones := wanted.NameZones(full)
	expected := len(zones)
	if !leads {
		// whoever has the resolver's address would be asked for the names, and answer them
		zones = nil
	}
	some := 0 < len(zones) || wanted.Mdns
	if some || self.named {
		// Even a partial setup may leave names on the link.
		self.named = true
		if self.helper.kernel.names(self.index, zones, wanted.Resolver, wanted.Mdns) != nil {
			return false
		}
		self.named = some
	}
	return len(zones) == expected
}

// Takes off all that is on, the interface too: whoever holds its descriptor may have made it stay.
func (self *tunnel) close() {
	self.setRules(nil, nil, &tunhelper.Done{})
	self.setRoutes(nil, nil, &tunhelper.Done{})
	self.letGo()
	self.helper.kernel.remove(self.index)
}
