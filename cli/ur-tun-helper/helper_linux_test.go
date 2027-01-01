// The Linux helper over a real socket and a kernel that writes down what it is asked and refuses what Linux does. No test
// needs root, and none changes the computer.

package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

const testTunnelIndex = 90

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

// A kernel with tables and rules of its own. asked is each change in order, "+" on and "-" off.
type testKernel struct {
	disabled  bool
	held      []heldRoute
	heldRules []heldRule
	addresses []netip.Addr
	asked     []string
	zones     []string
	nameError error
	nameCalls int
	// what it refuses to put on or take off, nil for nothing
	refuse func(what string) bool
	// why its tables don't read, nil where they do
	unreadable error
	packets    *os.File
	// whether the interface has its settings, and why it takes none, nil where it does
	settled   bool
	unsettled error
	// has one for each time it was given them, where a test wants them
	settles chan struct{}
	isUp    bool
}

// The interface by which a program's packet to an address leaves, or a socket's that is bound to the interface bound
// where that isn't 0, as Linux finds it (fib_rules_lookup, fib_table_lookup): rule by rule in their order, the main
// table's own last. A bound socket passes over the routes of other interfaces. 0 is no way at all.
func (self *testKernel) way(to string, bound int) int {
	return self.wayToPort(to, bound, 443)
}

// A packet for a particular port. A more specific split vpn rule
// ahead of the tunnel continues to select that vpn's own table.
func (self *testKernel) wayToPort(to string, bound int, port uint16) int {
	address := netip.MustParseAddr(to)
	rules := append(slices.Clone(self.heldRules), heldRule{rule: rule{Ipv6: address.Is6(), Priority: 32766, Table: unix.RT_TABLE_MAIN}})
	slices.SortStableFunc(rules, func(a, b heldRule) int { return cmp.Compare(a.Priority, b.Priority) })
	for _, rule := range rules {
		if rule.Ipv6 != address.Is6() || rule.Table == dnsTable && port != 53 {
			continue
		}
		var best *heldRoute
		for i := range self.held {
			held := &self.held[i]
			if held.Table == rule.Table && held.To.Contains(address) && (bound == 0 || held.Index == bound || held.kind == unix.RTN_THROW) &&
				(best == nil || best.To.Bits() < held.To.Bits() || best.To.Bits() == held.To.Bits() && best.foreign && !held.foreign) {
				best = held
			}
		}
		if best != nil && best.kind != unix.RTN_THROW && uint32(best.To.Bits()) >= rule.minBits {
			return best.Index
		}
	}
	return 0
}

// What systemd-networkd does each time it sets an interface up, which it does when it starts, by its own source
// (manager_drop_routing_policy_rules_internal and manager_drop_routes_internal of version 249, link_drop_routing_policy_rules
// and link_drop_routes of 259): every rule and every route without an interface goes that isn't its own, but the kernel's.
func (self *testKernel) networkdStarts() {
	self.heldRules = slices.DeleteFunc(self.heldRules, func(held heldRule) bool { return held.protocol != unix.RTPROT_KERNEL })
	self.held = slices.DeleteFunc(self.held, func(held heldRoute) bool {
		return held.kind == unix.RTN_THROW && held.protocol != unix.RTPROT_KERNEL
	})
}

func (self *testKernel) requireWays(t *testing.T, when string, wants map[string]int) {
	t.Helper()
	for to, want := range wants {
		if way := self.way(to, 0); way != want {
			t.Errorf("%s, a program reaches %s by interface %d, not %d", when, to, way, want)
		}
	}
}

func (self *testKernel) ask(on bool, what string) error {
	sign := map[bool]string{true: "+", false: "-"}[on]
	self.asked = append(self.asked, sign+what)
	if self.refuse != nil && self.refuse(sign+what) {
		return unix.EPERM
	}
	return nil
}

// A host without an upstream route can still use the family.
func (self *testKernel) ipv6Disabled() bool { return self.disabled }

func (self *testKernel) open() (*os.File, string, int, error) {
	device, packets, err := os.Pipe()
	self.packets = packets
	return device, "ur9", testTunnelIndex, err
}

func (self *testKernel) settle(index int) error {
	if self.settles != nil {
		self.settles <- struct{}{}
	}
	self.settled = self.unsettled == nil
	return self.unsettled
}

// The interface comes up, and hears a router advertisement that waited in its descriptor (ndisc_router_discovery): without
// its settings, the computer has a default route by it.
func (self *testKernel) up(index int) error {
	self.isUp = true
	if !self.settled {
		self.held = append(self.held, heldRoute{route: route{Table: unix.RT_TABLE_MAIN, To: default6, Index: index}, protocol: unix.RTPROT_RA, kind: unix.RTN_UNICAST})
	}
	return nil
}

// The interface goes, and all that leads into it: never a throw or a rule, which name no interface.
func (self *testKernel) remove(index int) error {
	self.held = slices.DeleteFunc(self.held, func(held heldRoute) bool { return held.Index == index })
	self.addresses, self.zones = nil, nil
	return nil
}

func (self *testKernel) address(index int, address netip.Addr, on bool) error {
	at := slices.Index(self.addresses, address)
	switch {
	case on && 0 <= at:
		return unix.EEXIST
	case on:
		self.addresses = append(self.addresses, address)
	case at < 0:
		return unix.EADDRNOTAVAIL
	default:
		self.addresses = slices.Delete(self.addresses, at, at+1)
	}
	return nil
}

func (self *testKernel) route(route route, on bool) error {
	where := map[uint32]string{unix.RT_TABLE_MAIN: "main", ownTable: "own", dnsTable: "dns"}[route.Table]
	if route.Index == 0 {
		where += " throw"
	}
	if err := self.ask(on, where+" "+route.To.String()); err != nil {
		return err
	}
	at := slices.IndexFunc(self.held, func(held heldRoute) bool {
		// a foreign one has a metric of its own, higher than none
		return held.Table == route.Table && held.To == route.To && !held.foreign
	})
	if on {
		if 0 <= at {
			return unix.EEXIST
		}
		kind := map[bool]uint8{true: unix.RTN_THROW, false: unix.RTN_UNICAST}[route.Index == 0]
		self.held = append(self.held, heldRoute{route: route, protocol: route.owner(), kind: kind})
		return nil
	}
	if at < 0 || self.held[at].route != route || self.held[at].protocol != route.owner() {
		return unix.ESRCH
	}
	self.held = slices.Delete(self.held, at, at+1)
	return nil
}

func (self *testKernel) rule(rule rule, on bool) error {
	if err := self.ask(on, fmt.Sprintf("rule %d ipv6 %v", rule.Priority, rule.Ipv6)); err != nil {
		return err
	}
	body := ruleBody(rule)
	ours := parseRule(body[:ruleHeaderByteCount], parseAttributes(body[ruleHeaderByteCount:]))
	at := slices.Index(self.heldRules, ours)
	switch {
	case on && 0 <= at:
		return unix.EEXIST
	case on:
		self.heldRules = append(self.heldRules, ours)
	case at < 0:
		return unix.ENOENT
	default:
		self.heldRules = slices.Delete(self.heldRules, at, at+1)
	}
	return nil
}

func (self *testKernel) routes() ([]heldRoute, error) {
	return slices.Clone(self.held), self.unreadable
}
func (self *testKernel) rules() ([]heldRule, error) {
	return slices.Clone(self.heldRules), self.unreadable
}

// Interfaces 4 and 5 are networks', and the others tunnels.
func (self *testKernel) tunnels() ([]int, error) {
	tunnels := []int{testTunnelIndex}
	for _, held := range self.held {
		if held.Index != 0 && held.Index != 4 && held.Index != 5 && !slices.Contains(tunnels, held.Index) {
			tunnels = append(tunnels, held.Index)
		}
	}
	return tunnels, nil
}

func (self *testKernel) names(index int, zones []string, resolver netip.Addr, mdns bool) error {
	self.nameCalls++
	if self.nameError != nil {
		return self.nameError
	}
	self.zones = zones
	return nil
}

func testHeld(table uint32, to string, index int) heldRoute {
	return heldRoute{route: route{Table: table, To: netip.MustParsePrefix(to), Index: index}, protocol: unix.RTPROT_BOOT, kind: unix.RTN_UNICAST}
}

// An address of the computer's on its network.
func testOwnAddress(address string) heldRoute {
	return heldRoute{route: route{Table: unix.RT_TABLE_LOCAL, To: netip.MustParsePrefix(address + "/32"), Index: 4}, kind: unix.RTN_LOCAL}
}

// A computer with one network, by interface 4, and IPv6 where ipv6 is true.
func newTestHelper(t *testing.T, ipv6 bool, more ...heldRoute) (*helper, *testKernel) {
	kernel := &testKernel{held: append([]heldRoute{
		testHeld(unix.RT_TABLE_MAIN, "0.0.0.0/0", 4), testHeld(unix.RT_TABLE_MAIN, "192.0.2.0/24", 4),
		testOwnAddress("192.0.2.2"),
	}, more...)}
	if ipv6 {
		kernel.held = append(kernel.held, testHeld(unix.RT_TABLE_MAIN, "::/0", 4))
	}
	return &helper{uid: uint32(os.Getuid()), kernel: kernel, runDirectory: t.TempDir(), settleAgainAfter: time.Hour}, kernel
}

// ur's end of a helper's connection, and what serve ended with.
type testCaller struct {
	t     *testing.T
	conn  *testSocket
	ended chan error
}

func callTestHelper(t *testing.T, helper *helper) *testCaller {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "ur-th")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(directory, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	client, server := testSockets(conn, accepted)
	caller := &testCaller{t: t, conn: client, ended: make(chan error, 1)}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		defer accepted.Close()
		caller.ended <- helper.serve(server)
	}()
	t.Cleanup(func() { client.Close(); <-stopped })
	return caller
}

func (self *testCaller) send(message any) {
	self.t.Helper()
	wire, err := tunhelper.Encode(message)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := self.conn.Write(wire); err != nil {
		self.t.Fatal(err)
	}
}

// Opens a tunnel, and answers the descriptor that came with it.
func (self *testCaller) open() *os.File {
	self.t.Helper()
	self.send(&tunhelper.Hello{Protocol: tunhelper.Protocol, Open: true})
	header, rights := make([]byte, 4), make([]byte, unix.CmsgSpace(4))
	_, rightsByteCount, _, _, err := self.conn.ReadMsgUnix(header, rights)
	if err != nil {
		self.t.Fatal(err)
	}
	welcome := &tunhelper.Welcome{}
	if err := tunhelper.Read(io.MultiReader(bytes.NewReader(header), self.conn), welcome); err != nil {
		self.t.Fatal(err)
	}
	if welcome.Device != "ur9" || welcome.Protocol != tunhelper.Protocol || welcome.Build != tunhelper.Build {
		self.t.Fatalf("welcome %+v", welcome)
	}
	messages, err := unix.ParseSocketControlMessage(rights[:rightsByteCount])
	if err != nil || len(messages) != 1 {
		self.t.Fatalf("%d messages beside the welcome, %v", len(messages), err)
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 {
		self.t.Fatalf("%d descriptors, %v", len(fds), err)
	}
	return os.NewFile(uintptr(fds[0]), "tunnel")
}

func (self *testCaller) set(wanted *tunhelper.Set) *tunhelper.Done {
	self.t.Helper()
	self.send(wanted)
	done := &tunhelper.Done{}
	if err := tunhelper.Read(self.conn, done); err != nil {
		self.t.Fatal(err)
	}
	return done
}

func (self *testCaller) end() error {
	self.t.Helper()
	self.conn.Close()
	return self.wait()
}

func (self *testCaller) wait() error {
	self.t.Helper()
	select {
	case err := <-self.ended:
		return err
	case <-time.After(30 * time.Second):
		self.t.Fatal("the helper goes on")
		return nil
	}
}

func testSet(defaultTraffic bool) *tunhelper.Set {
	return &tunhelper.Set{
		Addresses:      []netip.Addr{netip.MustParseAddr("100.72.3.7")},
		Routes:         []netip.Prefix{netip.MustParsePrefix("100.72.0.0/16")},
		Zones:          []string{"plum.ur.network"},
		Resolver:       netip.MustParseAddr("100.72.0.53"),
		DefaultTraffic: defaultTraffic, TunnelDns: defaultTraffic,
		Keep: []netip.Addr{netip.MustParseAddr("198.51.100.53"), netip.MustParseAddr("2001:db8::53"), netip.MustParseAddr("fe80::1")},
	}
}

func requireNothingLeft(t *testing.T, kernel *testKernel, before []heldRoute) {
	t.Helper()
	if !slices.Equal(kernel.held, before) || 0 < len(kernel.heldRules) || 0 < len(kernel.addresses) || 0 < len(kernel.zones) {
		t.Fatalf("left on: %v %v %v %v", kernel.held, kernel.heldRules, kernel.addresses, kernel.zones)
	}
}

func TestTunnelFromOpenToEnd(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	before := slices.Clone(kernel.held)
	caller := callTestHelper(t, helper)
	device := caller.open()
	defer device.Close()
	if done := caller.set(testSet(false)); !reflect.DeepEqual(done, &tunhelper.Done{Names: true}) {
		t.Fatalf("done %+v", done)
	}
	if !slices.Equal(kernel.asked, []string{"+main 100.72.0.0/16"}) || !slices.Equal(kernel.addresses, testSet(false).Addresses) ||
		!slices.Equal(kernel.zones, []string{"plum.ur.network"}) {
		t.Fatalf("asked %v, on %v %v", kernel.asked, kernel.addresses, kernel.zones)
	}
	if caller.set(testSet(false)); len(kernel.asked) != 1 {
		t.Fatalf("the same again asked %v", kernel.asked)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, kernel, before)
}

// The table is whole before a rule leads to it, and no rule leads to it while it's taken apart.
func TestDefaultTrafficGoesOnWholeAndComesOffWhole(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	before := slices.Clone(kernel.held)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	if done := caller.set(testSet(true)); !reflect.DeepEqual(done, &tunhelper.Done{Names: true, DefaultTraffic: tunhelper.DefaultOn}) {
		t.Fatalf("done %+v", done)
	}
	routes := []string{"+main 100.72.0.0/16", "+own 0.0.0.0/0", "+own ::/0", "+dns 0.0.0.0/0", "+dns ::/0"}
	for _, local := range tunhelper.LocalRoutes() {
		routes = append(routes, "+own throw "+local.String())
	}
	routes = append(routes, "+rule 32762 ipv6 false", "+rule 32763 ipv6 false", "+rule 32762 ipv6 true", "+rule 32763 ipv6 true")
	if !slices.Equal(kernel.asked, routes) {
		t.Fatalf("asked %q", kernel.asked)
	}
	kernel.asked = nil
	caller.set(testSet(true))
	if 0 < len(kernel.asked) {
		t.Fatalf("the same again asked %q", kernel.asked)
	}
	if done := caller.set(testSet(false)); done.DefaultTraffic != "" {
		t.Fatalf("done %+v", done)
	}
	reverse := []string{}
	for _, operation := range slices.Backward(routes[1:]) {
		reverse = append(reverse, "-"+operation[1:])
	}
	if !slices.Equal(kernel.asked, reverse) {
		t.Fatalf("asked %q", kernel.asked)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, kernel, before)
}

func TestDefaultTrafficIsAllOrNothing(t *testing.T) {
	refuse := func(refused string) func(what string) bool { return func(what string) bool { return what == refused } }
	for name, c := range map[string]struct {
		noIpv6, noDefault bool
		more              []heldRoute
		refuse            func(what string) bool
		defaultTraffic    string
		why               string
	}{
		"no way out":             {noDefault: true, defaultTraffic: tunhelper.DefaultNoDefaultRoute},
		"an ur as root has it":   {more: []heldRoute{testHeld(ownTable, "0.0.0.0/0", 9)}, defaultTraffic: tunhelper.DefaultHalfInUse},
		"IPv4's rule refused":    {refuse: refuse("+rule 32763 ipv6 false"), defaultTraffic: tunhelper.DefaultRefused, why: "IPv4's rule, 1: operation not permitted"},
		"IPv6's rule refused":    {refuse: refuse("+rule 32763 ipv6 true"), defaultTraffic: tunhelper.DefaultRefused, why: "IPv6's rule, 1: operation not permitted"},
		"IPv6's default refused": {refuse: refuse("+own ::/0"), defaultTraffic: tunhelper.DefaultRefused, why: "IPv6's default route, 1: operation not permitted"},
		"IPv6 can arrive":        {noIpv6: true, refuse: refuse("+own ::/0"), defaultTraffic: tunhelper.DefaultRefused, why: "IPv6's default route, 1: operation not permitted"},
	} {
		helper, kernel := newTestHelper(t, !c.noIpv6, c.more...)
		if c.noDefault {
			kernel.held = kernel.held[1:]
		}
		before := slices.Clone(kernel.held)
		kernel.refuse = c.refuse
		caller := callTestHelper(t, helper)
		device := caller.open()
		done := caller.set(testSet(true))
		if done.DefaultTraffic != c.defaultTraffic || done.Why() != c.why {
			t.Errorf("%s: done %+v, %q", name, done, done.Why())
		}
		if on := c.defaultTraffic == tunhelper.DefaultOn; on != (0 < len(kernel.heldRules)) {
			t.Errorf("%s: rules %v", name, kernel.heldRules)
		}
		if !slices.Contains(kernel.asked, "+main 100.72.0.0/16") {
			t.Errorf("%s: the network's own route isn't on", name)
		}
		device.Close()
		if err := caller.end(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		requireNothingLeft(t, kernel, before)
	}
}

// The root cause of routes that a packet in the tunnel set: the interface was up with the computer's own settings, which
// follow a router advertisement. It has its own before it is up, and is never up without them.
func TestLinkHasItsSettingsBeforeItIsUp(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	before := slices.Clone(kernel.held)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	if !kernel.isUp || !slices.Equal(kernel.held, before) {
		t.Fatalf("up %v, with %v", kernel.isUp, kernel.held)
	}
	// another program gave it the computer's own since, as udev does to a new interface
	kernel.settled = false
	if done := caller.set(testSet(true)); !kernel.settled || done.DefaultTraffic != tunhelper.DefaultOn {
		t.Fatalf("settled %v, done %+v", kernel.settled, done)
	}
	kernel.asked, kernel.unsettled = nil, unix.EROFS
	const why = "the tunnel's settings didn't go on: read-only file system"
	if done := caller.set(testSet(false)); 0 < len(kernel.asked) || done.DefaultTraffic != tunhelper.DefaultOn || done.Why() != why {
		t.Fatalf("asked %q, done %+v, %q", kernel.asked, done, done.Why())
	}
}

// The root cause of a link with sysctl.d's settings: udev gives them to a new interface a moment after it is there, and only
// a set put the tunnel's own on again, which its program may never send.
func TestLinkGetsItsSettingsOnceMoreByItself(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	helper.settleAgainAfter, kernel.settles = time.Millisecond, make(chan struct{}, 2)
	defer callTestHelper(t, helper).open().Close()
	for range 2 {
		select {
		case <-kernel.settles:
		case <-time.After(30 * time.Second):
			t.Fatal("nobody gave them again")
		}
	}
}

func TestNoTunnelWithoutTheLinksSettings(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	before := slices.Clone(kernel.held)
	kernel.unsettled = unix.EROFS
	caller := callTestHelper(t, helper)
	caller.send(&tunhelper.Hello{Protocol: tunhelper.Protocol, Open: true})
	if err := caller.wait(); !errors.Is(err, unix.EROFS) || kernel.isUp {
		t.Fatalf("%v, up %v", err, kernel.isUp)
	}
	requireNothingLeft(t, kernel, before)
}

// The root cause of an "on" while another VPN had the computer's traffic: nobody looked for its half in the main table, nor
// for its own table and a rule ahead of this program's.
func TestDefaultTrafficOfAnotherVpnStaysItsOwn(t *testing.T) {
	const main, table = unix.RT_TABLE_MAIN, 51820
	rules := func(all bool, table uint32, priority uint32) []heldRule {
		return []heldRule{{rule: rule{Priority: priority, Table: table}, protocol: unix.RTPROT_BOOT, all: all}}
	}
	for name, c := range map[string]struct {
		more  []heldRoute
		rules []heldRule
		want  string
	}{
		"its half":                    {more: []heldRoute{testHeld(main, "128.0.0.0/1", 9)}, want: tunhelper.DefaultHalfInUse},
		"its narrow part":             {more: []heldRoute{testHeld(main, "12.0.0.0/7", 9)}, want: tunhelper.DefaultHalfInUse},
		"its IPv6 part":               {more: []heldRoute{testHeld(main, "c000::/3", 9)}, want: tunhelper.DefaultHalfInUse},
		"its table":                   {more: []heldRoute{testHeld(table, "0.0.0.0/0", 9)}, rules: rules(true, table, 31000), want: tunhelper.DefaultHalfInUse},
		"halves in its table":         {more: []heldRoute{testHeld(table, "0.0.0.0/1", 9)}, rules: rules(true, table, 220), want: tunhelper.DefaultHalfInUse},
		"a rule after this program's": {more: []heldRoute{testHeld(table, "0.0.0.0/0", 9)}, rules: rules(true, table, 32765), want: tunhelper.DefaultOn},
		"a table for one address":     {more: []heldRoute{testHeld(table, "0.0.0.0/0", 9)}, rules: rules(false, table, 1000), want: tunhelper.DefaultOn},
		"an overlay's own range":      {more: []heldRoute{testHeld(52, "100.100.0.0/16", 9)}, rules: rules(true, 52, 5270), want: tunhelper.DefaultOn},
		"a site's private IPv6":       {more: []heldRoute{testHeld(main, "fc00::/7", 4)}, want: tunhelper.DefaultOn},
	} {
		helper, kernel := newTestHelper(t, true, c.more...)
		kernel.heldRules = slices.Clone(c.rules)
		before := slices.Clone(kernel.held)
		caller := callTestHelper(t, helper)
		device := caller.open()
		if done := caller.set(testSet(true)); done.DefaultTraffic != c.want || (len(kernel.heldRules) == len(c.rules)) == (c.want == tunhelper.DefaultOn) {
			t.Errorf("%s: done %+v, rules %v", name, done, kernel.heldRules)
		}
		device.Close()
		if err := caller.end(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !slices.Equal(kernel.heldRules, c.rules) {
			t.Errorf("%s: rules left %v", name, kernel.heldRules)
		}
		kernel.heldRules = nil
		requireNothingLeft(t, kernel, before)
	}
}

// Two tunnels at once, of two people for one: the first has default traffic until it lets go.
func TestOneTunnelCarriesDefaultTraffic(t *testing.T) {
	first, kernel := newTestHelper(t, true)
	second := &helper{uid: first.uid, kernel: kernel, runDirectory: first.runDirectory, settleAgainAfter: time.Hour}
	firstCaller, secondCaller := callTestHelper(t, first), callTestHelper(t, second)
	defer firstCaller.open().Close()
	if done := firstCaller.set(testSet(true)); done.DefaultTraffic != tunhelper.DefaultOn {
		t.Fatalf("done %+v", done)
	}
	defer secondCaller.open().Close()
	other := testSet(true)
	other.Addresses = []netip.Addr{netip.MustParseAddr("100.74.3.7")}
	other.Routes = []netip.Prefix{netip.MustParsePrefix("100.74.0.0/16")}
	other.Resolver = netip.MustParseAddr("100.74.0.53")
	ruleCount := len(kernel.heldRules)
	if done := secondCaller.set(other); done.DefaultTraffic != tunhelper.DefaultHalfInUse || len(kernel.heldRules) != ruleCount {
		t.Fatalf("done %+v, rules %v", done, kernel.heldRules)
	}
	firstCaller.set(testSet(false))
	if done := secondCaller.set(other); done.DefaultTraffic != tunhelper.DefaultOn {
		t.Fatalf("done %+v", done)
	}
}

// A run that was killed leaves its rules and throws, which name no interface. The next run's hello takes them off, and
// those of an ur that runs as root stay.
func TestNextRunTakesOffWhatACrashLeft(t *testing.T) {
	helper, kernel := newTestHelper(t, true, testHeld(ownTable, "203.0.113.0/24", 9))
	before := slices.Clone(kernel.held)
	rootsRules := []heldRule{
		{rule: rule{Priority: 32760, Table: unix.RT_TABLE_MAIN}, protocol: unix.RTPROT_KERNEL},
		{rule: rule{Priority: 32761, Table: ownTable}, protocol: unix.RTPROT_KERNEL},
	}
	kernel.heldRules = slices.Clone(rootsRules)
	stale := route{Table: ownTable, To: netip.MustParsePrefix("198.51.100.53/32")}
	if err := helper.saveEntries(defaultEntries{Routes: []route{stale}, Rules: []rule{{Priority: mainFirst, Table: unix.RT_TABLE_MAIN}, {Priority: ownTableAfter, Table: ownTable}}}); err != nil {
		t.Fatal(err)
	}
	kernel.route(stale, true)
	kernel.rule(rule{Priority: mainFirst, Table: unix.RT_TABLE_MAIN}, true)
	kernel.rule(rule{Priority: ownTableAfter, Table: ownTable}, true)
	caller := callTestHelper(t, helper)
	caller.send(&tunhelper.Hello{Protocol: tunhelper.Protocol})
	if err := caller.wait(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(kernel.heldRules, rootsRules) {
		t.Fatalf("rules %v", kernel.heldRules)
	}
	kernel.heldRules = nil
	requireNothingLeft(t, kernel, before)
}

// The root cause of traffic beside the tunnel while systemd-networkd starts: it takes off every rule that isn't its own or
// the kernel's. The fixed local prefixes and the dns rule have to stay too.
func TestNothingLeavesBesideTheTunnelWhenNetworkdStarts(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	caller.set(testSet(true))
	const out, in = 4, testTunnelIndex
	kernel.requireWays(t, "with default traffic", map[string]int{
		"203.0.113.9": in, "2001:db8:9::9": in, "198.51.100.53": in, "2001:db8::53": in, "192.0.2.77": in, "10.1.2.3": out, "fd00::a": out,
	})
	kernel.networkdStarts()
	kernel.requireWays(t, "after networkd's start", map[string]int{
		"203.0.113.9": in, "2001:db8:9::9": in, "198.51.100.53": in, "2001:db8::53": in, "192.0.2.77": in, "10.1.2.3": out, "fd00::a": out,
	})
	if way := kernel.way("203.0.113.9", out); way != out {
		t.Errorf("ur's own socket goes by interface %d", way)
	}
	if done := caller.set(testSet(true)); done.DefaultTraffic != tunhelper.DefaultOn || done.FailedCount != 0 {
		t.Fatalf("done %+v", done)
	}
	kernel.requireWays(t, "after ur's next set", map[string]int{"203.0.113.9": in, "198.51.100.53": in, "2001:db8::53": in})
}

// The root cause of traffic beside the tunnel each time a computer changes its network: between the two it has no default
// route, the helper took that for a reason to let default traffic go, and the next network carried it until ur's next set.
func TestNothingLeavesBesideTheTunnelBetweenTwoNetworks(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	caller.set(testSet(true))
	const next, in = 5, testTunnelIndex
	wants := map[string]int{"203.0.113.9": in, "2001:db8:9::9": in}
	kernel.held = slices.DeleteFunc(kernel.held, func(held heldRoute) bool { return held.Index == 4 })
	kernel.requireWays(t, "with no network", wants)
	if done := caller.set(testSet(true)); done.DefaultTraffic != tunhelper.DefaultOn {
		t.Fatalf("done %+v", done)
	}
	kernel.requireWays(t, "after a set with no network", wants)
	before := []heldRoute{testHeld(unix.RT_TABLE_MAIN, "0.0.0.0/0", next), testHeld(unix.RT_TABLE_MAIN, "::/0", next)}
	kernel.held = append(kernel.held, before...)
	kernel.requireWays(t, "with the next network, before ur hears of it", wants)
	if done := caller.set(testSet(true)); done.DefaultTraffic != tunhelper.DefaultOn {
		t.Fatalf("done %+v", done)
	}
	wants["198.51.100.53"], wants["2001:db8::53"] = testTunnelIndex, testTunnelIndex
	kernel.requireWays(t, "after ur's next set", wants)
	if done := caller.set(testSet(false)); done.DefaultTraffic != "" {
		t.Fatalf("done %+v", done)
	}
	kernel.requireWays(t, "with default traffic off", map[string]int{"203.0.113.9": next, "2001:db8:9::9": next})
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, kernel, before)
}

func TestTablesThatDoNotReadLeaveTheTunnelAsItIs(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	kernel.unreadable = unix.ENOBUFS
	if done := caller.set(testSet(true)); done.DefaultTraffic != tunhelper.DefaultRefused || done.FailedCount != 1 {
		t.Fatalf("done %+v", done)
	}
	kernel.unreadable = nil
	caller.set(testSet(true))
	kernel.unreadable = unix.ENOBUFS
	if done := caller.set(testSet(true)); done.DefaultTraffic != tunhelper.DefaultOn || done.FailedCount != 1 {
		t.Fatalf("done %+v", done)
	}
	kernel.requireWays(t, "after it", map[string]int{"203.0.113.9": testTunnelIndex, "2001:db8:9::9": testTunnelIndex})
}

// An administrator or another program may take a rule off. The helper compared what is wanted with its own memory alone;
// what the kernel no longer has goes on again.
func TestRulesThatAreGoneGoOnAgain(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	caller.set(testSet(true))
	kernel.asked, kernel.heldRules = nil, kernel.heldRules[:1]
	kernel.held = slices.DeleteFunc(kernel.held, func(held heldRoute) bool { return held.kind == unix.RTN_THROW })
	if done := caller.set(testSet(true)); done.DefaultTraffic != tunhelper.DefaultOn || done.FailedCount != 0 {
		t.Fatalf("done %+v", done)
	}
	restored := []string{}
	for _, local := range tunhelper.LocalRoutes() {
		restored = append(restored, "+own throw "+local.String())
	}
	restored = append(restored, "+rule 32763 ipv6 false", "+rule 32762 ipv6 true", "+rule 32763 ipv6 true")
	if !slices.Equal(kernel.asked, restored) {
		t.Fatalf("asked %q", kernel.asked)
	}
}

func TestWhatOthersHaveStaysTheirs(t *testing.T) {
	helper, kernel := newTestHelper(t, false, testHeld(unix.RT_TABLE_MAIN, "10.8.0.0/16", 7), testHeld(52, "100.72.3.7/32", 8),
		testHeld(unix.RT_TABLE_MAIN, "192.168.1.0/24", 4),
		testHeld(unix.RT_TABLE_LOCAL, "10.9.0.1/32", 4))
	before := slices.Clone(kernel.held)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	wanted := testSet(false)
	wanted.Addresses = append(wanted.Addresses, netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("192.168.1.9"))
	wanted.Routes = testPrefixes("100.72.0.0/16", "10.8.3.0/24", "10.9.0.0/16", "10.0.0.0/8")
	done := caller.set(wanted)
	// 100.72.3.7 is a host of another overlay's, whose routes have a table of their own
	if done.LeftCount != 1 || done.Why() != "IPv4's address, 3: address already in use" || 0 < len(kernel.addresses) {
		t.Fatalf("done %+v, %q, on %v", done, done.Why(), kernel.addresses)
	}
	if !slices.Equal(kernel.asked, []string{"+main 100.72.0.0/16", "+main 10.9.0.0/16", "+main 10.0.0.0/8"}) {
		t.Fatalf("asked %q", kernel.asked)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, kernel, before)
}

func TestAnotherAccountIsNotHeard(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is heard whoever the tunnel is for")
	}
	helper, kernel := newTestHelper(t, false)
	helper.uid += 1
	caller := callTestHelper(t, helper)
	// The helper rejects the peer before reading a hello. Wait for that rejection.
	if err := caller.wait(); err == nil || err.Error() != "another account called" || kernel.packets != nil {
		t.Fatalf("%v", err)
	}
}

func TestOutOfBoundsEndsTheTunnel(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	before := slices.Clone(kernel.held)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	caller.set(testSet(true))
	caller.send(&tunhelper.Set{Routes: testPrefixes("0.0.0.0/0")})
	if err := caller.wait(); err == nil {
		t.Fatal("a route out of bounds was taken")
	}
	requireNothingLeft(t, kernel, before)
}

func TestLogNamesNothingOfTheNetwork(t *testing.T) {
	written := &bytes.Buffer{}
	log.SetOutput(written)
	defer log.SetOutput(io.Discard)
	helper, kernel := newTestHelper(t, true)
	kernel.refuse = func(what string) bool { return what == "+rule 32763 ipv6 true" }
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	caller.set(testSet(true))
	caller.set(testSet(true))
	caller.end()
	if strings.Count(written.String(), "Linux refused IPv6's rule, 1: operation not permitted\n") != 1 {
		t.Fatalf("the log says %q", written)
	}
	for _, told := range []string{"plum", "100.72", "198.51", "ur9", "2001"} {
		if strings.Contains(written.String(), told) {
			t.Errorf("the log says %q", written)
		}
	}
}

// The root cause of a journal full of one tunnel: only the last reason was known, so that two that took turns had a line
// each time.
func TestLogHasEachReasonOnce(t *testing.T) {
	written := &bytes.Buffer{}
	log.SetOutput(written)
	defer log.SetOutput(io.Discard)
	helper, kernel := newTestHelper(t, true)
	refused := ""
	kernel.refuse = func(what string) bool { return what == refused }
	caller := callTestHelper(t, helper)
	caller.open().Close()
	for range 3 {
		for _, refused = range []string{"+rule 32763 ipv6 true", "+rule 32763 ipv6 false"} {
			caller.set(testSet(false))
			caller.set(testSet(true))
		}
	}
	caller.end()
	if count := strings.Count(written.String(), "Linux refused "); count != 2 {
		t.Fatalf("%d lines for two reasons: %s", count, written)
	}
}

// What the kernel is told, byte by byte, and what it answers: a route with several ways, and IPv6's throw, which the kernel
// keeps at the loopback interface.
func TestMessagesReadBack(t *testing.T) {
	for _, want := range []route{
		{Table: unix.RT_TABLE_MAIN, To: netip.MustParsePrefix("100.72.0.0/16"), Index: 90},
		{Table: ownTable, To: default4, Index: 90}, {Table: ownTable, To: default6, Index: 90},
		{Table: ownTable, To: netip.MustParsePrefix("198.51.100.53/32")}, {Table: ownTable, To: netip.MustParsePrefix("2001:db8::53/128")},
	} {
		body := routeBody(want, true)
		attributes := parseAttributes(body[unix.SizeofRtMsg:])
		if want.Index == 0 && want.To.Addr().Is6() {
			attributes[unix.RTA_OIF] = number(1)
		}
		got := parseRoute(body[:unix.SizeofRtMsg], attributes)
		if len(got) != 1 || got[0].route != want || got[0].protocol != protocol {
			t.Errorf("%v reads back as %v", want, got)
		}
	}
	for _, want := range []rule{{Priority: mainFirst, Table: unix.RT_TABLE_MAIN}, {Ipv6: true, Priority: ownTableAfter, Table: ownTable}} {
		body := ruleBody(want)
		if got := parseRule(body[:ruleHeaderByteCount], parseAttributes(body[ruleHeaderByteCount:])); !got.is(want) || !got.all {
			t.Errorf("%v reads back as %v", want, got)
		}
	}
	way := func(index uint32) []byte { return append([]byte{8, 0, 0, 0}, number(index)...) }
	body := routeBody(route{Table: unix.RT_TABLE_MAIN, To: default4}, true)
	body[7] = unix.RTN_UNICAST
	got := parseRoute(body[:unix.SizeofRtMsg], map[uint16][]byte{unix.RTA_MULTIPATH: append(way(4), way(5)...)})
	if len(got) != 2 || got[0].Index != 4 || got[1].Index != 5 {
		t.Errorf("two ways read as %v", got)
	}
	// cut short anywhere, nothing is read past its end
	for i := range body {
		parseAttributes(body[i:])
	}
}

// Which rules take what any program sends, as fib_rule_match has it: a mark of 0, the loopback interface and "not" what
// something sets apart.
func TestRulesThatTakeAll(t *testing.T) {
	text := func(name string) []byte { return append([]byte(name), 0) }
	for name, c := range map[string]struct {
		change func(body []byte)
		more   []byte
		want   bool
	}{
		"from all":              {want: true},
		"not fwmark, a VPN's":   {change: func(body []byte) { body[8] = unix.FIB_RULE_INVERT }, more: attribute(unix.FRA_FWMARK, number(51820)), want: true},
		"fwmark":                {more: attribute(unix.FRA_FWMARK, number(51820))},
		"from one's own":        {more: attribute(unix.FRA_IIFNAME, text("lo")), want: true},
		"from an interface":     {more: attribute(unix.FRA_IIFNAME, text("eth0"))},
		"to a range":            {change: func(body []byte) { body[1] = 8 }, more: attribute(unix.FRA_DST, []byte{10, 0, 0, 0})},
		"of an account":         {more: attribute(unix.FRA_UID_RANGE, append(number(1000), number(1000)...))},
		"to a port":             {more: attribute(unix.FRA_DPORT_RANGE, []byte{53, 0, 53, 0})},
		"of a later kernel":     {more: attribute(25, []byte{8})},
		"but the default route": {more: attribute(unix.FRA_SUPPRESS_PREFIXLEN, number(0)), want: true},
		"a refusal":             {change: func(body []byte) { body[7] = unix.FR_ACT_UNREACHABLE }},
	} {
		body := append(ruleBody(rule{Priority: 1000, Table: 51820}), c.more...)
		if c.change != nil {
			c.change(body)
		}
		if got := parseRule(body[:ruleHeaderByteCount], parseAttributes(body[ruleHeaderByteCount:])); got.all != c.want {
			t.Errorf("%s: %v", name, got.all)
		}
	}
}

// The settings that go on by netlink, whole. This test sets none on the computer's own interfaces: it names one that isn't
// there.
func TestSettingsOfTheLink(t *testing.T) {
	body := settingsBody(90, true)
	if !bytes.Equal(body[:unix.SizeofIfInfomsg], linkBody(90, 0)) {
		t.Errorf("the message begins %v", body[:unix.SizeofIfInfomsg])
	}
	families := parseAttributes(parseAttributes(body[unix.SizeofIfInfomsg:])[unix.IFLA_AF_SPEC])
	ipv4 := parseAttributes(parseAttributes(families[unix.AF_INET])[unix.IFLA_INET_CONF])
	ipv6 := parseAttributes(families[unix.AF_INET6])
	if len(ipv4) != 2 || !bytes.Equal(ipv4[acceptRedirects], number(0)) || !bytes.Equal(ipv4[reversePathFilter], number(1)) ||
		len(ipv6) != 1 || !bytes.Equal(ipv6[unix.IFLA_INET6_ADDR_GEN_MODE], []byte{1}) {
		t.Errorf("IPv4 %v, IPv6 %v", ipv4, ipv6)
	}
	if families := parseAttributes(parseAttributes(settingsBody(90, false)[unix.SizeofIfInfomsg:])[unix.IFLA_AF_SPEC]); len(families) != 1 {
		t.Errorf("without IPv6 %v", families)
	}
	kernel := &linuxKernel{ipv6ConfPath: t.TempDir()}
	if err := kernel.settle(1 << 30); err == nil {
		t.Error("an interface that isn't there took its settings")
	}
}

// This computer's own routes and rules read, and have what every computer has.
func TestTablesRead(t *testing.T) {
	kernel := &linuxKernel{}
	routes, err := kernel.routes()
	if err != nil || !slices.ContainsFunc(routes, func(held heldRoute) bool {
		return held.Table == unix.RT_TABLE_LOCAL && held.To.Contains(netip.MustParseAddr("127.0.0.1"))
	}) {
		t.Errorf("%d routes, none of this computer itself, %v", len(routes), err)
	}
	rules, err := kernel.rules()
	if err != nil || !slices.ContainsFunc(rules, func(held heldRule) bool {
		return held.is(rule{Priority: 32766, Table: unix.RT_TABLE_MAIN}) && held.all
	}) {
		t.Errorf("rules %v, %v", rules, err)
	}
	// without the right, the kernel's refusal comes back as it is
	if os.Geteuid() != 0 {
		if err := kernel.rule(rule{Priority: mainFirst, Table: unix.RT_TABLE_MAIN}, true); !errors.Is(err, unix.EPERM) {
			t.Errorf("a rule without the right: %v", err)
		}
		if err := kernel.route(route{Table: ownTable, To: netip.MustParsePrefix("198.51.100.53/32")}, true); !errors.Is(err, unix.EPERM) {
			t.Errorf("a route without the right: %v", err)
		}
	}
}

func TestImportsAreTheListed(t *testing.T) {
	allowed := []string{
		"bufio", "bytes", "encoding/binary", "encoding/json", "errors", "fmt", "io", "log", "math", "net", "net/netip", "os", "os/signal",
		"path/filepath", "slices", "strconv", "strings", "syscall", "time",
		"golang.org/x/sys/unix", "github.com/urnetwork/sidecar/tunhelper",
	}
	paths, _ := filepath.Glob("*_linux.go")
	if len(paths) == 0 {
		t.Skip("the source isn't here")
	}
	for _, path := range paths {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imported := range file.Imports {
			if name, _ := strconv.Unquote(imported.Path.Value); !slices.Contains(allowed, name) {
				t.Errorf("%s imports %s", path, name)
			}
		}
		// the one connection it makes is to the system's bus
		source, _ := os.ReadFile(path)
		calls := strings.ReplaceAll(string(source), `net.DialTimeout("unix", `, "")
		for _, call := range []string{"net.Dial", "net.Listen", "os.StartProcess", "syscall.Exec", "syscall.ForkExec", "unsafe"} {
			if strings.Contains(calls, call) {
				t.Errorf("%s has %s", path, call)
			}
		}
	}
}

func TestSocketSaysWhoseItIs(t *testing.T) {
	for name, want := range map[string]string{"501.sock": "501", "0.sock": "0", "sock": "", "501": "", "+501.sock": "", "0501.sock": "", "4294967296.sock": ""} {
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), name), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := listener.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		uid, folder, err := personOf(accepted)
		if (err == nil) != (want != "") || err == nil && (fmt.Sprint(uid) != want || folder != filepath.Dir(listener.Addr().String())+"/") {
			t.Errorf("%s: %d, %v", name, uid, err)
		}
		conn.Close()
		accepted.Close()
		listener.Close()
	}
}

// The resolver might have changed before it reported failure, both on setup and withdrawal.
func TestRetryFailedResolverReset(t *testing.T) {
	for _, partial := range []bool{false, true} {
		h, k := newTestHelper(t, true)
		link := &tunnel{helper: h, index: testTunnelIndex}
		if partial {
			k.nameError = unix.EIO
		}
		if link.set(testSet(false)).Names == partial {
			t.Fatal("wrong setup result")
		}
		k.nameError = unix.EIO
		if link.set(&tunhelper.Set{}).Names {
			t.Fatal("failed reset acknowledged")
		}
		k.nameError = nil
		if !link.set(&tunhelper.Set{}).Names || k.nameCalls != 3 || len(k.zones) != 0 {
			t.Fatalf("partial %v, calls %d, zones %v", partial, k.nameCalls, k.zones)
		}
	}
}

// A prefix threshold applies to the route the lookup found, including the equality boundary.
func TestEarlierRuleSuppressesOnlyShortRoutes(t *testing.T) {
	for _, threshold := range []uint32{0, 1} {
		body := append(ruleBody(rule{Priority: 100, Table: 52}), attribute(unix.FRA_SUPPRESS_PREFIXLEN, number(threshold))...)
		for bits, prefix := range []string{"0.0.0.0/0", "128.0.0.0/1", "192.0.0.0/2"} {
			h, k := newTestHelper(t, true, testHeld(52, prefix, 7))
			k.heldRules = []heldRule{parseRule(body[:ruleHeaderByteCount], parseAttributes(body[ruleHeaderByteCount:]))}
			link := &tunnel{helper: h, index: testTunnelIndex}
			want, via := tunhelper.DefaultOn, testTunnelIndex
			if bits > int(threshold) {
				want, via = tunhelper.DefaultHalfInUse, 7
			}
			if got := link.set(testSet(true)); got.DefaultTraffic != want {
				t.Errorf("%s suppress %d, got %+v", prefix, threshold, got)
			}
			k.requireWays(t, prefix, map[string]int{"198.51.100.7": via})
			link.close()
		}
	}
}

// Neither a data row nor a terminator marked interrupted can contribute rows to a successful retry.
func TestInterruptedDumpDiscardsEveryRow(t *testing.T) {
	for _, flagged := range []int{-1, 0, 1} {
		for _, recoverable := range []bool{false, true} {
			settings := defaultNetlinkSettings()
			attempts := 0
			read := func(uint16, uint16, []byte, time.Time) ([]syscall.NetlinkMessage, error) {
				attempts++
				rows := []syscall.NetlinkMessage{
					{Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE}, Data: []byte{byte(attempts)}},
					{Header: syscall.NlMsghdr{Type: unix.NLMSG_DONE}},
				}
				if flagged >= 0 && (!recoverable || attempts == 1) {
					rows[flagged].Header.Flags = unix.NLM_F_DUMP_INTR
				}
				return rows, nil
			}
			var got []byte
			err := settings.dump(unix.RTM_GETROUTE, unix.RTM_NEWROUTE, 1, read, func(body []byte, _ map[uint16][]byte) { got = append(got, body[0]) })
			if flagged >= 0 && !recoverable {
				if err == nil || len(got) != 0 || attempts != settings.retries+1 {
					t.Fatalf("flag %d, got %v after %d attempts, %v", flagged, got, attempts, err)
				}
			} else if err != nil || !slices.Equal(got, []byte{byte(attempts)}) || (flagged >= 0 && attempts != 2) {
				t.Fatalf("flag %d, got %v, %v", flagged, got, err)
			}
		}
	}
}

// Failed repairs invalidate the acknowledgment without removing capture in the other family.
func TestFailedDefaultRepair(t *testing.T) {
	for _, missing := range []string{"+rule 32763 ipv6 false", "+own 0.0.0.0/0"} {
		h, k := newTestHelper(t, true)
		link := &tunnel{helper: h, index: testTunnelIndex}
		if link.set(testSet(true)).DefaultTraffic != tunhelper.DefaultOn {
			t.Fatal("setup")
		}
		if strings.HasPrefix(missing, "+rule") {
			k.heldRules = slices.Delete(k.heldRules, 1, 2)
		} else {
			k.held = slices.DeleteFunc(k.held, func(r heldRoute) bool { return r.Table == ownTable && r.To == default4 })
		}
		k.refuse = func(what string) bool { return what == missing }
		if got := link.set(testSet(true)); got.DefaultTraffic != tunhelper.DefaultRefused || got.FailedCount == 0 {
			t.Errorf("%s, got %+v", missing, got)
		}
		k.requireWays(t, "failed repair", map[string]int{"198.51.100.7": 4, "2001:db8::7": testTunnelIndex})
		k.unreadable = unix.EIO
		if link.set(testSet(true)).DefaultTraffic == tunhelper.DefaultOn {
			t.Error("unverified repair reported on")
		}
		k.unreadable, k.refuse = nil, nil
		if link.set(testSet(true)).DefaultTraffic != tunhelper.DefaultOn {
			t.Error("retry failed")
		}
		k.requireWays(t, "repaired", map[string]int{"198.51.100.7": testTunnelIndex})
		link.close()
	}
}

// An upstream route may appear before another request arrives.
func TestIpv6RuleRequiredBeforeNetworkArrives(t *testing.T) {
	h, k := newTestHelper(t, false)
	link := &tunnel{helper: h, index: testTunnelIndex}
	k.refuse = func(what string) bool { return what == "+rule 32763 ipv6 true" }
	got := link.set(testSet(true))
	k.held = append(k.held, testHeld(unix.RT_TABLE_MAIN, "::/0", 4))
	if got.DefaultTraffic != tunhelper.DefaultRefused || k.way("2001:db8::7", 0) != 4 {
		t.Fatalf("unprotected connection reported %+v", got)
	}
	link.close()
}

// A close or resync after handoff cannot delete a successor's identical rules or throws.
func TestFormerOwnerCannotWithdrawSuccessorsRules(t *testing.T) {
	h, k := newTestHelper(t, true)
	first := &tunnel{helper: h, index: testTunnelIndex}
	next := &tunnel{helper: h, index: testTunnelIndex + 1}
	want := testSet(true)
	if first.set(want).DefaultTraffic != tunhelper.DefaultOn {
		t.Fatal("setup")
	}
	k.refuse = func(what string) bool {
		return what == "-rule 32763 ipv6 false" || what == "-own throw 10.0.0.0/8"
	}
	if got := first.set(&tunhelper.Set{}); got.FailedCount != 2 {
		t.Fatalf("withdraw %+v", got)
	}
	k.refuse = nil
	if got := next.set(want); got.DefaultTraffic != tunhelper.DefaultOn {
		t.Fatalf("handoff %+v", got)
	}
	first.set(&tunhelper.Set{})
	first.close()
	k.requireWays(t, "after handoff", map[string]int{"198.51.100.7": next.index, "198.51.100.53": next.index, "10.0.0.53": 4})
	next.close()
}

// A matching table and protocol do not prove ownership of a foreign route.
func TestRecoveryRequiresRecordedOwnership(t *testing.T) {
	h, k := newTestHelper(t, true)
	link := &tunnel{helper: h, index: testTunnelIndex}
	if link.set(testSet(true)).DefaultTraffic != tunhelper.DefaultOn {
		t.Fatal("setup")
	}
	link.carrying.Close()
	k.remove(link.index)
	other := testHeld(ownTable, "203.0.113.0/24", 7)
	other.protocol = protocol
	unrecorded := heldRoute{route: route{Table: ownTable, To: netip.MustParsePrefix("192.0.2.7/32")}, kind: unix.RTN_THROW, protocol: protocol}
	k.held = append(k.held, other, unrecorded)
	h.clearLeft()
	if !slices.Contains(k.held, other) || !slices.Contains(k.held, unrecorded) || len(k.heldRules) > 0 || slices.ContainsFunc(k.held, func(r heldRoute) bool { return r.Table == ownTable && r != other && r != unrecorded }) {
		t.Fatalf("after recovery %v %v", k.held, k.heldRules)
	}
	if got := (&tunnel{helper: h, index: testTunnelIndex + 1}).set(testSet(true)); got.DefaultTraffic != tunhelper.DefaultHalfInUse {
		t.Fatalf("took foreign table %+v", got)
	}
}

// A kernel built without the family can carry the supported family alone.
func TestDisabledIpv6RequiresOnlyIpv4(t *testing.T) {
	h, k := newTestHelper(t, false)
	k.disabled = true
	link := &tunnel{helper: h, index: testTunnelIndex}
	defer link.close()
	if got := link.set(testSet(true)); got.DefaultTraffic != tunhelper.DefaultOn || len(k.heldRules) != 2 {
		t.Fatalf("%+v rules %v", got, k.heldRules)
	}
}

// A new route can reuse the recorded prefix and protocol with a different metric.
func TestRecoveryPreservesReplacementMetric(t *testing.T) {
	for _, prefix := range []string{"198.51.100.53/32", "2001:db8::53/128"} {
		h, k := newTestHelper(t, true)
		stale := route{Table: ownTable, To: netip.MustParsePrefix(prefix)}
		body := routeBody(stale, true)
		attributes := parseAttributes(body[unix.SizeofRtMsg:])
		if stale.To.Addr().Is6() {
			attributes[unix.RTA_PRIORITY] = number(1024)
		}
		before := parseRoute(body[:unix.SizeofRtMsg], attributes)
		if !before[0].is(stale) {
			t.Fatalf("unrecognized %v", before)
		}
		attributes[unix.RTA_PRIORITY] = number(42)
		replacement := parseRoute(body[:unix.SizeofRtMsg], attributes)[0]
		k.held = append(k.held, replacement)
		if err := h.saveEntries(defaultEntries{Routes: []route{stale}}); err != nil {
			t.Fatal(err)
		}
		h.clearLeft()
		if !slices.Contains(k.held, replacement) {
			t.Errorf("removed replacement of %s", prefix)
		}
	}
}

// A local administrator can replace a throw while the owner still holds the lock.
func TestWithdrawalPreservesReplacementThrow(t *testing.T) {
	for _, closeTunnel := range []bool{false, true} {
		h, k := newTestHelper(t, true)
		link := &tunnel{helper: h, index: testTunnelIndex}
		want := testSet(true)
		if got := link.set(want); got.DefaultTraffic != tunhelper.DefaultOn {
			t.Fatalf("setup %+v", got)
		}
		at := slices.IndexFunc(k.held, func(r heldRoute) bool { return r.kind == unix.RTN_THROW })
		if at < 0 {
			t.Fatal("missing throw")
		}
		k.held[at].foreign = true
		replacement := k.held[at]
		if !closeTunnel {
			want.Keep = nil
			link.set(want)
		}
		link.close()
		h.clearLeft()
		if !slices.Contains(k.held, replacement) {
			t.Errorf("close %v removed %v", closeTunnel, replacement)
		}
	}
}

// A failed ownership check defers deletion to the next lock holder.
func TestUnreadableThrowStaysRecorded(t *testing.T) {
	h, k := newTestHelper(t, true)
	before := slices.Clone(k.held)
	link := &tunnel{helper: h, index: testTunnelIndex}
	if got := link.set(testSet(true)); got.DefaultTraffic != tunhelper.DefaultOn {
		t.Fatalf("setup %+v", got)
	}
	k.unreadable = unix.ENOBUFS
	link.close()
	if !slices.ContainsFunc(k.held, func(r heldRoute) bool { return r.kind == unix.RTN_THROW }) {
		t.Fatal("removed a throw without confirming ownership")
	}
	k.unreadable = nil
	h.clearLeft()
	requireNothingLeft(t, k, before)
}

// Renewing host resolvers cannot select an exception in the tunnel's table.
// Narrower public routes in main must not win the first lookup.
func TestFullTunnelNameRoute(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	kernel.held = append(kernel.held, testHeld(unix.RT_TABLE_MAIN, "198.51.100.0/24", 4))
	before := slices.Clone(kernel.held)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	wanted := testSet(true)
	for _, address := range []string{"198.51.100.53", "2001:db8::53", "10.0.0.53"} {
		wanted.Keep = []netip.Addr{netip.MustParseAddr(address)}
		if done := caller.set(wanted); done.DefaultTraffic != tunhelper.DefaultOn || !done.Names {
			t.Fatal("full tunnel", done)
		}
		if !slices.Contains(kernel.zones, ".") || !slices.Contains(kernel.zones, wanted.Zones[0]) {
			t.Errorf("zones %v", kernel.zones)
		}
		for _, held := range kernel.held {
			if held.Table == ownTable && held.Index == 0 && held.To.IsSingleIP() && held.To.Contains(wanted.Keep[0]) {
				t.Errorf("host resolver retained %v", held.To)
			}
		}
		for _, held := range kernel.heldRules {
			if held.Table == unix.RT_TABLE_MAIN && held.Priority <= ownTableAfter {
				t.Error("main routes override capture")
			}
		}
	}
	if done := caller.set(testSet(false)); done.DefaultTraffic != "" || !slices.Equal(kernel.zones, wanted.Zones) {
		t.Fatal("split DNS", done, kernel.zones)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, kernel, before)
}

// A port rule must match dns alone, including on a local subnet. Only
// a socket bound to the physical link or a prior split vpn rule wins.
func TestFullTunnelDirectDns(t *testing.T) {
	helper, kernel := newTestHelper(t, true, testHeld(52, "100.100.100.100/32", 7))
	kernel.heldRules = []heldRule{{rule: rule{Table: 52, Priority: 5270}, all: true}}
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	if done := caller.set(testSet(true)); done.DefaultTraffic != tunhelper.DefaultOn || !done.Names {
		t.Fatal(done)
	}
	for _, address := range []string{"192.168.1.1", "100.70.1.11", "fc00::1", "fe80::1"} {
		if kernel.wayToPort(address, 0, 53) != testTunnelIndex || kernel.wayToPort(address, 0, 54) != 4 || kernel.wayToPort(address, 4, 53) != 4 {
			t.Errorf("wrong local, resolver or bound route for %s", address)
		}
	}
	if kernel.wayToPort("100.100.100.100", 0, 53) != 7 {
		t.Error("took another VPN's split resolver")
	}
	for _, ipv6 := range []bool{false, true} {
		wanted := rule{Ipv6: ipv6, Priority: mainFirst, Table: dnsTable}
		body := ruleBody(wanted)
		attributes := parseAttributes(body[ruleHeaderByteCount:])
		got := parseRule(body[:ruleHeaderByteCount], attributes)
		if !got.is(wanted) || got.all || !got.ours() {
			t.Fatalf("port rule changed on read, %+v", got)
		}
		attributes[unix.FRA_DPORT_RANGE] = number(54<<16 | 53)
		got = parseRule(body[:ruleHeaderByteCount], attributes)
		if got.is(wanted) || got.ours() {
			t.Fatal("accepted a different rule")
		}
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	if kernel.wayToPort("192.168.1.1", 0, 53) != 4 || kernel.wayToPort("100.100.100.100", 0, 53) != 7 {
		t.Fatal("previous routing did not return")
	}
}

// Never turn on routes alone, or give up a working route during a
// temporary resolver failure. A second attempt should repair the pair.
func TestFullTunnelResolverRepair(t *testing.T) {
	helper, kernel := newTestHelper(t, true)
	caller := callTestHelper(t, helper)
	defer caller.open().Close()
	wanted := testSet(true)
	wanted.TunnelDns = false
	if got := caller.set(wanted); got.DefaultTraffic != tunhelper.DefaultRefused {
		t.Fatal("accepted an old client", got)
	}
	wanted.TunnelDns = true
	kernel.nameError = unix.EIO
	if got := caller.set(wanted); got.DefaultTraffic != tunhelper.DefaultRefused || got.Names || len(kernel.heldRules) != 0 {
		t.Fatal("incomplete setup", got)
	}
	for range 2 {
		kernel.nameError = nil
		if got := caller.set(wanted); got.DefaultTraffic != tunhelper.DefaultOn || !got.Names {
			t.Fatal("setup", got)
		}
		kernel.nameError = unix.EIO
		if got := caller.set(wanted); got.DefaultTraffic != tunhelper.DefaultRefused || got.Names || kernel.wayToPort("10.0.0.53", 0, 53) != testTunnelIndex {
			t.Fatal("lost the DNS rule", got)
		}
	}
	kernel.nameError = nil
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
}

func testJoined(to string, address string) []heldRoute {
	return []heldRoute{testHeld(unix.RT_TABLE_MAIN, to, 4), testOwnAddress(address)}
}

// With a metric, as a DHCP client gives each.
func testHandedOut(to string, router string) heldRoute {
	held := testHeld(unix.RT_TABLE_MAIN, to, 4)
	held.foreign = true
	if router != "" {
		held.router = netip.MustParseAddr(router)
	}
	return held
}

func testOfVpn(to string, index int) heldRoute { return testHeld(unix.RT_TABLE_MAIN, to, index) }

func testWinsSingle(held heldRoute) bool { return held.foreign }

// Linux keeps the interface of a route's router with the route, wherever the router's own address leads.
const testSecondRouterLeftCount = 0

func newTestOwn(t *testing.T, vpn int, more ...heldRoute) *testOwn {
	t.Helper()
	helper, kernel := newTestHelper(t, true, more...)
	own := &testOwn{t: t, helper: helper, kernel: kernel, before: slices.Clone(kernel.held)}
	own.caller = callTestHelper(t, helper)
	own.caller.open().Close()
	return own
}

func (self *testOwn) way(to string, bound int) int { return self.kernel.way(to, bound) }

func (self *testOwn) named() bool { return 0 < len(self.kernel.zones) }
