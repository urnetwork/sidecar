// The helper over a pipe in memory, and a Windows that only writes down what it is asked. No test needs Windows or an
// administrator's rights, and none changes the computer.

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar/tunhelper"
)

const (
	testTunnelLuid = 0x35000000000000
	testWifiLuid   = 0x47000000000000
	testCableLuid  = 0x06000000000000
	testOtherLuid  = 0x35000099000000

	testTimeout = 30 * time.Second

	// winerror.h's, which another system's syscall has no names for
	testAccessDenied = syscall.Errno(5)
	testNotFound     = syscall.Errno(1168)
)

// A Windows with a table of its own. It answers as Windows 11 did (real_system_windows_test.go, 2026-12-30): it takes a
// route into an adapter that has no address of the route's family, and the same route by two interfaces, which a Mac
// refuses. It refuses the very same route twice, and every route and address of a family that the interface lacks. asked is
// each change in order, "+" on and "-" off.
type testSystem struct {
	guards    int
	guardErr  error
	stateLock sync.Mutex
	held      []heldRoute
	asked     []string
	// the adapters that are open, by their numbers
	adapters map[int]*testAdapter
	// interfaces with no IPv6
	noIpv6s map[uint64]bool
	// what it refuses to put on or take off beside that, nil for nothing
	refuse func(route route, on bool) bool
	// what stands under each number, as a crash would leave it
	zones  map[int][]string
	routes map[int][]route
	// why no name goes on, no adapter opens and the table doesn't read, nil where they do
	namesErr   error
	openErr    error
	unreadable error
	recordErr  error
	claimed    bool
}

type testAdapter struct {
	system    *testSystem
	number    int
	addresses []netip.Addr
	// what the computer sends into the tunnel, and what came out of it
	sent     chan []byte
	received chan []byte
	closed   chan struct{}
}

func testLuid(number int) uint64 {
	return testTunnelLuid + uint64(number)
}

// Both service instances share this system.
func (self *testSystem) claimDefault() (func(), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.claimed {
		return nil, errThere
	}
	self.claimed = true
	return func() { self.stateLock.Lock(); defer self.stateLock.Unlock(); self.claimed = false }, nil
}

// The fake can disable the adapter independently of the network.
func (self *testAdapter) ipv6() (bool, error) {
	self.system.stateLock.Lock()
	defer self.system.stateLock.Unlock()
	return !self.system.noIpv6s[self.luid()], nil
}

func (self *testSystem) open(number int) (adapter, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.openErr != nil {
		return nil, self.openErr
	}
	opened := &testAdapter{
		system: self, number: number,
		sent: make(chan []byte), received: make(chan []byte, 256), closed: make(chan struct{}),
	}
	self.adapters[number] = opened
	// what every interface has from its start
	for _, to := range []string{"224.0.0.0/4", "255.255.255.255/32", "ff00::/8", "fe80::/64"} {
		self.held = append(self.held, testHeld(to, "", testLuid(number)))
	}
	return opened, nil
}

func (self *testAdapter) name() string { return "ur tun" }
func (self *testAdapter) luid() uint64 { return testLuid(self.number) }

func (self *testAdapter) receive(frame []byte) ([]byte, error) {
	select {
	case packet := <-self.sent:
		if packet == nil {
			return nil, io.ErrUnexpectedEOF
		}
		frame, _ = tunhelper.AppendPacket(frame, packet)
		return frame, nil
	case <-self.closed:
		return nil, errors.New("closed")
	}
}

func (self *testAdapter) send(packet []byte) {
	self.received <- bytes.Clone(packet)
}

// The adapter takes everything on it along, as Wintun's does.
func (self *testAdapter) close() {
	self.system.stateLock.Lock()
	defer self.system.stateLock.Unlock()
	close(self.closed)
	delete(self.system.adapters, self.number)
	self.system.held = slices.DeleteFunc(self.system.held, func(held heldRoute) bool { return held.Luid == self.luid() })
}

func (self *testSystem) knows(luid uint64, ipv6 bool) bool {
	return (testTunnelLuid <= luid && self.adapters[int(luid-testTunnelLuid)] != nil ||
		slices.Contains([]uint64{testWifiLuid, testCableLuid, testOtherLuid}, luid)) && !(ipv6 && self.noIpv6s[luid])
}

func (self *testSystem) address(luid uint64, address netip.Addr, on bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	adapter := self.adapters[int(luid-testTunnelLuid)]
	if adapter == nil || address.Is6() && self.noIpv6s[luid] {
		return testNotFound
	}
	at := slices.Index(adapter.addresses, address)
	if on {
		adapter.addresses = append(adapter.addresses, address)
		return nil
	}
	if at < 0 {
		return errGone
	}
	adapter.addresses = slices.Delete(adapter.addresses, at, at+1)
	return nil
}

func (self *testSystem) route(route route, on bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, map[bool]string{true: "+", false: "-"}[on]+route.To.String())
	if self.refuse != nil && self.refuse(route, on) {
		return testAccessDenied
	}
	if !self.knows(route.Luid, route.To.Addr().Is6()) {
		return testNotFound
	}
	at := slices.IndexFunc(self.held, func(held heldRoute) bool { return held.route == route })
	if on {
		if 0 <= at {
			return errThere
		}
		if route.Luid < testTunnelLuid && !self.noted(route) {
			// a crash now would leave it for good
			panic("a way round goes on that isn't noted: " + route.To.String())
		}
		self.held = append(self.held, heldRoute{route: route, connected: true})
		return nil
	}
	if at < 0 {
		return errGone
	}
	self.held = slices.Delete(self.held, at, at+1)
	return nil
}

// Whether a crash now would have the next start take way off.
func (self *testSystem) noted(way route) bool {
	for _, routes := range self.routes {
		if slices.Contains(routes, way) {
			return true
		}
	}
	return false
}

func (self *testSystem) table() ([]heldRoute, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.held), self.unreadable
}

func (self *testSystem) names(number int, zones []string, resolver netip.Addr) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(zones) == 0 {
		delete(self.zones, number)
		return nil
	}
	if self.namesErr != nil {
		return self.namesErr
	}
	self.zones[number] = append([]string{resolver.String()}, zones...)
	return nil
}

func (self *testSystem) remember(number int, routes []route) error {
	if self.recordErr != nil {
		return self.recordErr
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(routes) == 0 {
		delete(self.routes, number)
		return nil
	}
	self.routes[number] = slices.Clone(routes)
	return nil
}

// Read one adapter slot's recovery record under the same lock as writes.
func (self *testSystem) remembered(number int) ([]route, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.routes[number], nil
}

// The changes since the last take, but the ones a start asks for.
func (self *testSystem) take() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	asked := self.asked
	self.asked = nil
	return asked
}

func (self *testSystem) has(to string, luid uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.held, func(held heldRoute) bool {
		return held.To == netip.MustParsePrefix(to) && held.Luid == luid
	})
}

func testHeld(to string, gateway string, luid uint64) heldRoute {
	held := heldRoute{route: route{To: netip.MustParsePrefix(to), Luid: luid}, metric: 25, connected: true}
	if gateway != "" {
		held.Gateway = netip.MustParseAddr(gateway)
	}
	// the computer has an address in every range that a link has
	held.interfaceType, held.joined = uint32(luid>>48), tunhelper.NewCardRoute(luid, held.To, held.Gateway, held.To.Addr()).Joined
	return held
}

// A computer on a network of its own by Wi-Fi: a default route by 192.0.2.1, and that link.
func newTestSystem(more ...heldRoute) *testSystem {
	return &testSystem{
		held: append([]heldRoute{
			testHeld("0.0.0.0/0", "192.0.2.1", testWifiLuid), testHeld("192.0.2.0/24", "", testWifiLuid),
			testHeld("224.0.0.0/4", "", testWifiLuid), testHeld("ff00::/8", "", testWifiLuid),
		}, more...),
		adapters: map[int]*testAdapter{}, noIpv6s: map[uint64]bool{}, zones: map[int][]string{}, routes: map[int][]route{},
	}
}

// ur's end of a call, and what serve ended with.
type testCaller struct {
	t       *testing.T
	system  *testSystem
	conn    net.Conn
	ended   chan error
	packets chan []byte
	dones   chan *tunhelper.Done
}

func callTestHelper(t *testing.T, helper *helper) *testCaller {
	t.Helper()
	ours, theirs := net.Pipe()
	caller := &testCaller{t: t, system: helper.system.(*testSystem), conn: ours, ended: make(chan error, 1)}
	go func() { caller.ended <- helper.serve(theirs) }()
	t.Cleanup(func() { ours.Close() })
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

// Opens a tunnel, and from there on takes apart what comes: answers and packets.
func (self *testCaller) open() {
	self.t.Helper()
	self.send(&tunhelper.Hello{Protocol: tunhelper.Protocol, Open: true})
	welcome := &tunhelper.Welcome{}
	if err := tunhelper.Read(self.conn, welcome); err != nil {
		self.t.Fatal(err)
	}
	if welcome.Device != "ur tun" || welcome.Protocol != tunhelper.Protocol || welcome.Build != tunhelper.Build {
		self.t.Fatalf("welcome %+v", welcome)
	}
	self.packets, self.dones = make(chan []byte, 256), make(chan *tunhelper.Done, 1)
	go func() {
		defer close(self.dones)
		for buffer := make([]byte, tunhelper.FrameMaxByteCount); ; {
			body, isPackets, err := tunhelper.ReadFrame(self.conn, buffer)
			if err != nil {
				return
			}
			if !isPackets {
				done := &tunhelper.Done{}
				if tunhelper.Decode(body, done) != nil {
					return
				}
				self.dones <- done
			}
			for isPackets && 0 < len(body) {
				packet, rest, err := tunhelper.NextPacket(body)
				if err != nil {
					return
				}
				self.packets <- bytes.Clone(packet)
				body = rest
			}
		}
	}()
}

func (self *testCaller) set(wanted *tunhelper.Set) *tunhelper.Done {
	self.t.Helper()
	self.send(wanted)
	select {
	case done, ok := <-self.dones:
		if ok {
			return done
		}
		self.t.Fatal("the helper ended instead of answering")
	case <-time.After(testTimeout):
		self.t.Fatal("no answer")
	}
	return nil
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
	case <-time.After(testTimeout):
		self.t.Fatal("the helper goes on")
		return nil
	}
}

func testSet() *tunhelper.Set {
	return &tunhelper.Set{
		Addresses: []netip.Addr{netip.MustParseAddr("100.72.3.7")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("100.72.0.0/16")},
		Zones:     []string{"plum.ur.network", "72.100.in-addr.arpa"},
		Resolver:  netip.MustParseAddr("100.72.0.53"),
	}
}

func testDefaultSet(keep ...string) *tunhelper.Set {
	wanted := testSet()
	wanted.DefaultTraffic = true
	wanted.TunnelDns = true
	for _, address := range keep {
		wanted.Keep = append(wanted.Keep, netip.MustParseAddr(address))
	}
	return wanted
}

// Nothing of ours is on: the table is as it was, and no note, name or adapter is left.
func requireNothingLeft(t *testing.T, system *testSystem, before []heldRoute) {
	t.Helper()
	system.stateLock.Lock()
	defer system.stateLock.Unlock()
	if !slices.Equal(system.held, before) || 0 < len(system.adapters) || 0 < len(system.zones) || 0 < len(system.routes) {
		t.Fatalf("left on: %v, %d adapters, names %v, notes %v", system.held, len(system.adapters), system.zones, system.routes)
	}
}

func TestTunnelFromOpenToEnd(t *testing.T) {
	system := newTestSystem()
	before := slices.Clone(system.held)
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	done := caller.set(testSet())
	if !done.Names || 0 < done.LeftCount+done.FailedCount+len(done.Refused) {
		t.Fatalf("done %+v", done)
	}
	adapter := system.adapters[0]
	if !system.has("100.72.0.0/16", testLuid(0)) || !slices.Equal(adapter.addresses, testSet().Addresses) ||
		!slices.Equal(system.zones[0], []string{"100.72.0.53", "plum.ur.network", "72.100.in-addr.arpa"}) {
		t.Fatalf("on: %v %v %v", system.held, adapter.addresses, system.zones)
	}

	// packets both ways, also after a set and before the next
	for _, text := range []string{"one", "two", "three"} {
		adapter.sent <- []byte(text)
		if packet := <-caller.packets; string(packet) != text {
			t.Fatalf("%q came, not %q", packet, text)
		}
	}
	frame, _ := tunhelper.AppendPacket(nil, []byte("four"))
	frame, _ = tunhelper.AppendPacket(frame, []byte("five"))
	if _, err := caller.conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"four", "five"} {
		if packet := <-adapter.received; string(packet) != text {
			t.Fatalf("%q came out, not %q", packet, text)
		}
	}
	caller.set(testSet())
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, system, before)
}

func TestHelloAloneOpensNothing(t *testing.T) {
	system := newTestSystem()
	caller := callTestHelper(t, newHelper(system))
	// a later ur says a later protocol, and is told this one's
	caller.send(&tunhelper.Hello{Protocol: tunhelper.Protocol + 6})
	welcome := &tunhelper.Welcome{}
	if err := tunhelper.Read(caller.conn, welcome); err != nil {
		t.Fatal(err)
	}
	if *welcome != (tunhelper.Welcome{Protocol: tunhelper.Protocol, Build: tunhelper.Build}) {
		t.Fatalf("welcome %+v", welcome)
	}
	if err := caller.wait(); err != nil || 0 < len(system.adapters) {
		t.Fatalf("ended with %v, %d adapters", err, len(system.adapters))
	}
}

// Where Windows opens no adapter, ur hears its error, and the number is free for the next try.
func TestNoAdapterSaysWhy(t *testing.T) {
	system := newTestSystem()
	system.openErr = fmt.Errorf("Windows made no adapter: %w", testAccessDenied)
	helper := newHelper(system)
	for range tunnelMaxCount + 1 {
		caller := callTestHelper(t, helper)
		caller.send(&tunhelper.Hello{Protocol: 1, Open: true})
		welcome := &tunhelper.Welcome{}
		if err := tunhelper.Read(caller.conn, welcome); err != nil || welcome.Device != "" || welcome.Errno != int(testAccessDenied) {
			t.Fatalf("welcome %+v, %v", welcome, err)
		}
		if err := caller.wait(); !errors.Is(err, testAccessDenied) {
			t.Fatalf("ended with %v", err)
		}
	}
	system.openErr = nil
	callTestHelper(t, helper).open()
}

// A connection that writes down each deadline it is given.
type testDeadlines struct {
	net.Conn
	given chan bool
}

func (self *testDeadlines) SetReadDeadline(deadline time.Time) error {
	self.given <- !deadline.IsZero()
	return self.Conn.SetReadDeadline(deadline)
}

// Who says nothing is hung up on. Who said hello may be quiet for days.
func TestHelloAloneHasADeadline(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	conn := &testDeadlines{Conn: theirs, given: make(chan bool, 2)}
	go newHelper(newTestSystem()).serve(conn)
	if !<-conn.given {
		t.Fatal("a caller may say nothing for ever")
	}
	wire, err := tunhelper.Encode(&tunhelper.Hello{Protocol: 1, Open: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ours.Write(wire); err != nil {
		t.Fatal(err)
	}
	if <-conn.given {
		t.Fatal("a tunnel that is quiet would end")
	}
}

// An explicit empty object withdraws the configuration. A null frame ends the call without a reply.
func TestNullEndsTheTunnelWithoutAcknowledgment(t *testing.T) {
	system := newTestSystem()
	before := slices.Clone(system.held)
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	caller.set(testSet())
	caller.set(&tunhelper.Set{})
	caller.send(nil)
	if done, ok := <-caller.dones; ok || caller.wait() == nil {
		t.Fatalf("null accepted with reply %+v", done)
	}
	requireNothingLeft(t, system, before)
}

func TestOutOfBoundsEndsTheTunnel(t *testing.T) {
	for name, ask := range map[string]func(caller *testCaller){
		"no hello":       func(caller *testCaller) { caller.send(testSet()) },
		"no protocol":    func(caller *testCaller) { caller.send(&tunhelper.Hello{Open: true}) },
		"packets first":  func(caller *testCaller) { caller.conn.Write([]byte{0x80, 0, 0, 3, 0, 1, 1}) },
		"a second hello": func(caller *testCaller) { caller.open(); caller.send(&tunhelper.Hello{Protocol: 1, Open: true}) },
		"a public address": func(caller *testCaller) {
			caller.open()
			caller.set(testSet())
			caller.send(&tunhelper.Set{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.9")}})
		},
		"a default route as a route": func(caller *testCaller) {
			caller.open()
			caller.set(testSet())
			caller.send(&tunhelper.Set{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")}})
		},
		"a name elsewhere": func(caller *testCaller) {
			caller.open()
			caller.send(&tunhelper.Set{Zones: []string{"plum.example"}, Resolver: netip.MustParseAddr("100.72.0.53")})
		},
		"a packet longer than its frame": func(caller *testCaller) {
			caller.open()
			caller.set(testSet())
			caller.conn.Write([]byte{0x80, 0, 0, 3, 0, 9, 1})
		},
	} {
		system := newTestSystem()
		before := slices.Clone(system.held)
		caller := callTestHelper(t, newHelper(system))
		ask(caller)
		if err := caller.wait(); err == nil {
			t.Errorf("%s: it ended as if asked to", name)
		}
		requireNothingLeft(t, system, before)
	}
}

func TestSetChangesOnlyTheDifference(t *testing.T) {
	system := newTestSystem()
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	caller.set(testSet())
	system.take()
	caller.set(testSet())
	if asked := system.take(); 0 < len(asked) {
		t.Fatalf("the same again asked %v", asked)
	}
	wanted := testSet()
	wanted.Routes = []netip.Prefix{netip.MustParsePrefix("100.73.0.0/16")}
	wanted.Zones = wanted.Zones[:1]
	wanted.Resolver = netip.MustParseAddr("100.73.0.53")
	wanted.Addresses = nil
	caller.set(wanted)
	if asked := system.take(); !slices.Equal(asked, []string{"-100.72.0.0/16", "+100.73.0.0/16"}) ||
		0 < len(system.adapters[0].addresses) || len(system.zones[0]) != 2 {
		t.Fatalf("asked %v, addresses %v, names %v", asked, system.adapters[0].addresses, system.zones)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
}

func TestWhatOthersHaveStaysTheirs(t *testing.T) {
	system := newTestSystem(
		testHeld("10.0.0.0/8", "", testOtherLuid),
		testHeld("100.64.0.0/10", "", testOtherLuid),
		testHeld("100.73.0.0/16", "", testOtherLuid),
		// a VPN whose default route comes in parts
		testHeld("192.0.0.0/2", "", testOtherLuid),
	)
	before := slices.Clone(system.held)
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	wanted := testSet()
	for _, to := range []string{"10.1.0.0/16", "100.73.0.0/16", "192.168.9.0/24", "192.0.2.0/24"} {
		wanted.Routes = append(wanted.Routes, netip.MustParsePrefix(to))
	}
	// inside another's 10.0.0.0/8, another's very range, and the computer's own link
	if done := caller.set(wanted); done.LeftCount != 3 || done.FailedCount != 0 {
		t.Fatalf("done %+v", done)
	}
	for to, on := range map[string]bool{"10.1.0.0/16": false, "100.73.0.0/16": false, "100.72.0.0/16": true, "192.168.9.0/24": true} {
		if system.has(to, testLuid(0)) != on {
			t.Errorf("%s: %v", to, !on)
		}
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, system, before)
}

// An address where the computer's link or another tunnel reaches would answer in that host's place.
func TestAddressTakesNoHostsPlace(t *testing.T) {
	system := newTestSystem(testHeld("192.168.1.0/24", "", testWifiLuid), testHeld("100.72.3.9/32", "", testOtherLuid))
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	wanted := testSet()
	for _, address := range []string{"192.168.1.1", "100.72.3.9", "10.4.4.4"} {
		wanted.Addresses = append(wanted.Addresses, netip.MustParseAddr(address))
	}
	if done := caller.set(wanted); done.FailedCount != 2 || len(done.Refused) != 1 || done.Refused[0].Count != 2 {
		t.Fatalf("done %+v", done)
	}
	if on := system.adapters[0].addresses; !slices.Equal(on, []netip.Addr{netip.MustParseAddr("100.72.3.7"), netip.MustParseAddr("10.4.4.4")}) {
		t.Fatalf("on: %v", on)
	}
}

// Keep the fixed local ranges reachable when carrying default traffic.
func TestDefaultTrafficLeavesLocalAddresses(t *testing.T) {
	system := newTestSystem(testHeld("::/0", "fe80::1", testWifiLuid))
	before := slices.Clone(system.held)
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	wanted := testDefaultSet(
		"198.51.100.53", "2001:db8::53", // the host resolvers stay on public routes
		"192.0.2.1", "192.0.2.9", "127.0.0.1", "fe80::1", "100.72.9.9", // its own gateway, its link, itself, and the tunnel's
	)
	if done := caller.set(wanted); done.DefaultTraffic != tunhelper.DefaultOn || done.LeftCount != 0 || done.FailedCount != 0 {
		t.Fatalf("done %+v", done)
	}
	// Each public slice goes to the tunnel, and the computer's
	// existing public /24 is covered by two narrower routes.
	expected := []string{"+100.72.0.0/16"}
	for _, to := range slices.Concat(public4, public6) {
		expected = append(expected, "+"+to.String())
	}
	expected = append(expected, "+192.0.2.0/25", "+192.0.2.128/25")
	if asked := system.take(); !slices.Equal(asked, expected) {
		t.Fatalf("asked %v", asked)
	}
	// the same again finds its own routes in the table, and changes nothing
	caller.set(wanted)
	if asked := system.take(); 0 < len(asked) {
		t.Fatalf("the same again asked %v", asked)
	}

	// a cable goes in: Windows takes its route by the metric, and the way round follows
	cable := testHeld("0.0.0.0/0", "203.0.113.1", testCableLuid)
	cable.metric = 5
	system.stateLock.Lock()
	system.held = append(system.held, cable)
	system.stateLock.Unlock()
	caller.set(wanted)
	if asked := system.take(); len(asked) != 0 || system.has("198.51.100.53/32", testCableLuid) {
		t.Fatalf("asked %v", asked)
	}
	// it comes out, and its route stays a while, wherever in the table: the way round goes back to the interface that has a
	// network
	system.stateLock.Lock()
	system.held = slices.DeleteFunc(system.held, func(held heldRoute) bool { return held == cable })
	cable.connected = false
	system.held = slices.Insert(system.held, 0, cable)
	system.stateLock.Unlock()
	caller.set(wanted)
	if asked := system.take(); len(asked) != 0 || system.has("198.51.100.53/32", testWifiLuid) {
		t.Fatalf("asked %v", asked)
	}
	system.stateLock.Lock()
	system.held = slices.DeleteFunc(system.held, func(held heldRoute) bool { return held.Luid == testCableLuid })
	system.stateLock.Unlock()

	// off again, with the halves before the ways round
	wanted.DefaultTraffic = false
	if done := caller.set(wanted); done.DefaultTraffic != "" {
		t.Fatalf("done %+v", done)
	}
	removals := []string{}
	for _, op := range slices.Backward(expected[1:]) {
		removals = append(removals, "-"+op[1:])
	}
	if asked := system.take(); !slices.Equal(asked, removals) {
		t.Fatalf("asked %v", asked)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, system, before)
}

// The root cause of a resolver that nobody reached once Wi-Fi was off and on again: Windows deletes the routes by an
// interface that goes, ours among them, and with the same network back what is wanted reads as what is on.
func TestNetworkThatCameBackRestoresPublicRoutes(t *testing.T) {
	system := newTestSystem()
	before := slices.Clone(system.held)
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	wanted := testDefaultSet("198.51.100.53")
	caller.set(wanted)
	system.stateLock.Lock()
	system.held = slices.DeleteFunc(system.held, func(held heldRoute) bool { return held.To == public4[0] })
	system.stateLock.Unlock()
	system.take()
	if done := caller.set(wanted); done.DefaultTraffic != tunhelper.DefaultOn || done.FailedCount != 0 {
		t.Fatalf("done %+v", done)
	}
	if asked := system.take(); !slices.Equal(asked, []string{"+" + public4[0].String()}) {
		t.Fatalf("asked %v", asked)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, system, before)
}

// The root cause of traffic beside the tunnel each time a computer changes its network: between the two it has no default
// route, the helper took that for a reason to let default traffic go, and the next network carried it until ur's next set.
func TestNothingLeavesBesideTheTunnelBetweenTwoNetworks(t *testing.T) {
	system := newTestSystem(testHeld("::/0", "fe80::1", testWifiLuid))
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	wanted := testDefaultSet("198.51.100.53")
	// the interface by which a program reaches an address: the longest route's, and none here is there twice
	way := func(text string) uint64 {
		system.stateLock.Lock()
		defer system.stateLock.Unlock()
		best := heldRoute{}
		for _, held := range system.held {
			if held.To.Contains(netip.MustParseAddr(text)) && (best.Luid == 0 || best.To.Bits() < held.To.Bits()) {
				best = held
			}
		}
		return best.Luid
	}
	requireInside := func(when string) {
		t.Helper()
		for _, text := range []string{"203.0.113.9", "2001:db8::1"} {
			if luid := way(text); luid != testLuid(0) {
				t.Errorf("%s, a program reaches %s by %x", when, text, luid)
			}
		}
	}
	set := func(when string, failedCount int) {
		t.Helper()
		if done := caller.set(wanted); done.DefaultTraffic != tunhelper.DefaultOn || done.FailedCount != failedCount {
			t.Fatalf("%s: done %+v", when, done)
		}
		requireInside(when)
	}
	change := func(change func()) {
		system.stateLock.Lock()
		defer system.stateLock.Unlock()
		change()
	}
	set("on the first network", 0)
	change(func() {
		system.held = slices.DeleteFunc(system.held, func(held heldRoute) bool { return held.Luid == testWifiLuid })
	})
	requireInside("with no network")
	set("after a set with no network", 0)
	before := []heldRoute{testHeld("0.0.0.0/0", "192.0.2.1", testCableLuid), testHeld("::/0", "fe80::1", testCableLuid)}
	change(func() { system.held = append(system.held, before...) })
	requireInside("with the next network, before ur hears of it")
	set("after ur's next set", 0)
	if luid := way("198.51.100.53"); luid != testLuid(0) {
		t.Errorf("the resolver address goes by %x", luid)
	}
	change(func() { system.unreadable = testAccessDenied })
	set("with a table that doesn't read", 1)
	change(func() { system.unreadable = nil })
	wanted.DefaultTraffic = false
	caller.set(wanted)
	if luid := way("203.0.113.9"); luid != testCableLuid {
		t.Errorf("with default traffic off, a program goes by %x", luid)
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, system, before)
}

// All of it or none, and never IPv6 beside a tunnel that is said to carry everything.
func TestDefaultTrafficIsAllOrNothing(t *testing.T) {
	refuse := func(refused ...string) func(route route, on bool) bool {
		return func(route route, on bool) bool { return on && slices.Contains(refused, route.To.String()) }
	}
	other := func(to string) []heldRoute { return []heldRoute{testHeld(to, "", testOtherLuid)} }
	ipv6 := []heldRoute{testHeld("::/0", "fe80::1", testWifiLuid)}
	for name, c := range map[string]struct {
		more      []heldRoute
		refuse    func(route route, on bool) bool
		noIpv6    bool
		noDefault bool
		want      string
		why       string
	}{
		"no way out":              {noDefault: true, want: tunhelper.DefaultNoDefaultRoute},
		"another VPN's half":      {more: other("128.0.0.0/1"), want: tunhelper.DefaultHalfInUse},
		"another VPN's IPv6 half": {more: other("::/1"), want: tunhelper.DefaultHalfInUse},
		// each longer than a half, so Windows would go on sending what they cover to the other
		"our app's VPN, in parts":                       {more: other("8.0.0.0/7"), want: tunhelper.DefaultHalfInUse},
		"our app's VPN, IPv6 in parts":                  {more: other("c000::/3"), want: tunhelper.DefaultHalfInUse},
		"a network with 2000::/3 for ::":                {more: []heldRoute{testHeld("2000::/3", "fe80::1", testWifiLuid)}, want: tunhelper.DefaultHalfInUse},
		"a site's private IPv6":                         {more: []heldRoute{testHeld("fc00::/7", "fe80::1", testWifiLuid)}, want: tunhelper.DefaultOn},
		"a refused half":                                {refuse: refuse(public4[0].String()), want: tunhelper.DefaultRefused, why: "IPv4's default route, 1"},
		"IPv6 refused":                                  {more: ipv6, refuse: refuse(public6[0].String()), want: tunhelper.DefaultRefused, why: "IPv6's default route, 1"},
		"an adapter without IPv6, on a network with it": {more: ipv6, noIpv6: true, want: tunhelper.DefaultRefused, why: fmt.Sprintf("IPv6's default route, %d", len(public6))},
		"no IPv6 on this Windows":                       {noIpv6: true, want: tunhelper.DefaultOn},
		"a network that gives no IPv6":                  {want: tunhelper.DefaultOn},
	} {
		system := newTestSystem(c.more...)
		if c.noDefault {
			system.held = system.held[1:]
		}
		before := slices.Clone(system.held)
		system.refuse, system.noIpv6s[testLuid(0)] = c.refuse, c.noIpv6
		caller := callTestHelper(t, newHelper(system))
		caller.open()
		done := caller.set(testDefaultSet("198.51.100.53"))
		if done.DefaultTraffic != c.want || !strings.Contains(done.Why(), c.why) || done.LeftCount != 0 {
			t.Errorf("%s: done %+v: %s", name, done, done.Why())
		}
		on := c.want == tunhelper.DefaultOn
		if system.has("198.51.100.53/32", testWifiLuid) || !system.has("100.72.0.0/16", testLuid(0)) ||
			system.has(public4[0].String(), testLuid(0)) != on || system.has(public6[0].String(), testLuid(0)) != (on && !c.noIpv6) {
			t.Errorf("%s: the table is %v", name, system.held)
		}
		if err := caller.end(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		requireNothingLeft(t, system, before)
	}
}

// Two instances of the person's ur: the second has a number and a tunnel of its own, and takes nothing of the first's.
func TestTwoTunnelsLeaveEachOtherAlone(t *testing.T) {
	system := newTestSystem()
	before := slices.Clone(system.held)
	helper := newHelper(system)
	first, second := callTestHelper(t, helper), callTestHelper(t, helper)
	first.open()
	first.set(testDefaultSet("198.51.100.53"))
	second.open()
	wanted := testDefaultSet("198.51.100.53")
	wanted.Addresses = []netip.Addr{netip.MustParseAddr("10.4.4.4")}
	wanted.Routes = append(wanted.Routes, netip.MustParsePrefix("100.74.0.0/16"))
	wanted.Zones, wanted.Resolver = []string{"pear.ur.network"}, netip.MustParseAddr("100.74.0.53")
	if done := second.set(wanted); done.LeftCount != 1 || done.DefaultTraffic != tunhelper.DefaultHalfInUse || !done.Names {
		t.Fatalf("done %+v", done)
	}
	if err := second.end(); err != nil {
		t.Fatal(err)
	}
	if !system.has(public4[0].String(), testLuid(0)) || system.has("198.51.100.53/32", testWifiLuid) || len(system.zones[0]) != 4 {
		t.Fatalf("the first lost its things: %v %v", system.held, system.zones)
	}
	if err := first.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, system, before)
}

func TestTunnelsHaveAMost(t *testing.T) {
	helper := newHelper(newTestSystem())
	callers := []*testCaller{}
	for range tunnelMaxCount {
		callers = append(callers, callTestHelper(t, helper))
		callers[len(callers)-1].open()
	}
	more := callTestHelper(t, helper)
	more.send(&tunhelper.Hello{Protocol: 1, Open: true})
	welcome := &tunhelper.Welcome{}
	if err := tunhelper.Read(more.conn, welcome); err != nil || welcome.Device != "" {
		t.Fatalf("welcome %+v, %v", welcome, err)
	}
	if err := more.wait(); err == nil {
		t.Fatal("one more was opened")
	}
	// one that ends makes room
	if err := callers[3].end(); err != nil {
		t.Fatal(err)
	}
	callTestHelper(t, helper).open()
}

// What a run that died left goes at the next start, before anybody is served, and nothing else.
func TestNextStartTakesOffWhatACrashLeft(t *testing.T) {
	others := testHeld("198.51.100.54/32", "192.0.2.1", testWifiLuid)
	system := newTestSystem(others)
	before := slices.Clone(system.held)
	dead := newHelper(system)
	tunnel, err := dead.openTunnel()
	if err != nil {
		t.Fatal(err)
	}
	if done := tunnel.set(testDefaultSet("198.51.100.53")); done.DefaultTraffic != tunhelper.DefaultOn {
		t.Fatalf("done %+v", done)
	}
	// its death: the adapter goes with the process, and the rest stays
	testOldBypass(t, system, tunnel)
	tunnel.adapter.close()
	if !system.has("198.51.100.53/32", testWifiLuid) || len(system.zones) != 1 {
		t.Fatal("a crash left nothing to take off")
	}
	listener := &testListener{t: t, conns: []connection{nil}}
	if err := newHelper(system).run(context.Background(), listener, time.Hour); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, system, before)
}

// A list of who calls, nil for nobody in time, and after them nobody ever where it is quiet. onAccept is told of each
// wait before it ends.
type testListener struct {
	t        *testing.T
	conns    []connection
	quiet    bool
	onAccept func(number int)
	number   int
}

func (self *testListener) accept(ctx context.Context, timeout time.Duration) (connection, error) {
	number := self.number
	self.number += 1
	if self.onAccept != nil {
		self.onAccept(number)
	}
	if number < len(self.conns) {
		return self.conns[number], nil
	}
	if self.quiet {
		// a wait that ended with nobody there
		time.Sleep(time.Millisecond)
		return nil, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// The service ends once a whole wait passed with no tunnel, and not while there is one.
func TestServiceEndsWhenNobodyIsLeft(t *testing.T) {
	system := newTestSystem()
	helper := newHelper(system)
	ours, theirs := net.Pipe()
	caller := &testCaller{t: t, system: system, conn: ours}
	listener := &testListener{t: t, conns: []connection{theirs, nil}, quiet: true}
	listener.onAccept = func(number int) {
		switch number {
		case 1:
			caller.open()
		case 2:
			ours.Close()
		}
	}
	if err := helper.run(context.Background(), listener, time.Hour); err != nil {
		t.Fatal(err)
	}
	if listener.number < 3 {
		t.Fatalf("it ended with a tunnel up, after %d waits", listener.number)
	}
}

// Stopping the service ends every tunnel first, whatever its caller does.
func TestStopTakesEverythingOff(t *testing.T) {
	system := newTestSystem()
	before := slices.Clone(system.held)
	ours, theirs := net.Pipe()
	caller := &testCaller{t: t, system: system, conn: ours}
	ctx, cancel := context.WithCancel(context.Background())
	listener := &testListener{t: t, conns: []connection{theirs}}
	listener.onAccept = func(number int) {
		if number == 1 {
			caller.open()
			caller.set(testDefaultSet("198.51.100.53"))
			cancel()
		}
	}
	if err := newHelper(system).run(ctx, listener, time.Hour); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, system, before)
}

func TestNamesThatDidNotGoOnAreTriedAgain(t *testing.T) {
	system := newTestSystem()
	system.namesErr = errors.New("the group policy has rules")
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	if done := caller.set(testSet()); done.Names || 0 < len(system.zones) {
		t.Fatalf("done %+v", done)
	}
	system.stateLock.Lock()
	system.namesErr = nil
	system.stateLock.Unlock()
	if done := caller.set(testSet()); !done.Names || len(system.zones[0]) != 3 {
		t.Fatalf("done %+v, names %v", done, system.zones)
	}
}

func TestLogNamesNothingOfTheNetwork(t *testing.T) {
	written := &bytes.Buffer{}
	logger.SetOutput(written)
	defer logger.SetOutput(io.Discard)
	system := newTestSystem(testHeld("::/0", "fe80::1", testWifiLuid))
	system.refuse = func(route route, on bool) bool { return on && route.To.Addr().Is6() }
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	caller.set(testDefaultSet("198.51.100.53"))
	caller.send(&tunhelper.Set{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Zones: []string{"plum.example"}})
	logger.Printf("a call ended: %v", caller.wait())
	for _, private := range []string{"100.72", "0.0.0.0", "plum", "ur tun", "192.0.2", "198.51", "::"} {
		if strings.Contains(written.String(), private) {
			t.Errorf("the log has %q: %s", private, written)
		}
	}
	for _, said := range []string{"a tunnel is open", fmt.Sprintf("Windows refused IPv6's default route, %d", len(public6)), "a tunnel is closed"} {
		if !strings.Contains(written.String(), said) {
			t.Errorf("the log lacks %q: %s", said, written)
		}
	}
}

// However often a caller asks for what Windows refuses, and by turns for one thing and another, the log says each once.
func TestCallerCannotFillTheLog(t *testing.T) {
	written := &bytes.Buffer{}
	logger.SetOutput(written)
	defer logger.SetOutput(io.Discard)
	system := newTestSystem(testHeld("::/0", "fe80::1", testWifiLuid))
	system.refuse = func(route route, on bool) bool { return on && route.To.Addr().Is6() }
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	for range 100 {
		caller.set(testDefaultSet("198.51.100.53"))
		caller.set(&tunhelper.Set{Routes: []netip.Prefix{netip.MustParsePrefix("fdb6:481e:ea1d::/48")}})
	}
	caller.end()
	for _, once := range []string{fmt.Sprintf("Windows refused IPv6's default route, %d", len(public6)), "Windows refused IPv6's route, 1"} {
		if count := strings.Count(written.String(), once); count != 1 {
			t.Errorf("%q stands there %d times: %s", once, count, written)
		}
	}
}

// What the program can do at all is what it imports: nothing that dials, listens on a network or starts a program.
func TestImportsAreTheListed(t *testing.T) {
	allowed := []string{
		"bufio", "bytes", "context", "crypto/sha256", "encoding/binary", "encoding/hex", "encoding/json", "errors", "fmt", "io",
		"log", "net/netip", "os", "path/filepath", "runtime", "slices", "strconv", "strings", "sync", "sync/atomic", "syscall",
		"time", "unsafe",
		"golang.org/x/sys/windows", "golang.org/x/sys/windows/registry", "golang.org/x/sys/windows/svc",
		"golang.org/x/sys/windows/svc/mgr", "golang.zx2c4.com/wintun", "github.com/urnetwork/sidecar/tunhelper",
	}
	for _, pattern := range []string{"*.go", "../../../tunhelper/*.go"} {
		paths, _ := filepath.Glob(pattern)
		if len(paths) == 0 {
			t.Fatalf("no file at %s", pattern)
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, imported := range file.Imports {
				if name, _ := strconv.Unquote(imported.Path.Value); !slices.Contains(allowed, name) {
					t.Errorf("%s imports %s", path, name)
				}
			}
			source, _ := os.ReadFile(path)
			for _, call := range []string{"os.StartProcess", "syscall.StartProcess", "CreateProcess", "ShellExecute", "windows.Socket", "windows.Connect("} {
				if strings.Contains(string(source), call) {
					t.Errorf("%s calls %s", path, call)
				}
			}
		}
	}
}

// Refuse only packet frames, leaving the control side open until the service tears it down.
type brokenPacketPipe struct{ net.Conn }

// A packet write can fail while control reads are idle.
func (self brokenPacketPipe) Write(data []byte) (int, error) {
	if len(data) > 0 && data[0]&0x80 != 0 {
		return 0, io.ErrClosedPipe
	}
	return self.Conn.Write(data)
}

// The caller stays connected after forwarding fails. No new control request should be necessary.
func TestForwardingFailureEndsCall(t *testing.T) {
	for _, packet := range [][]byte{nil, {1, 2, 3}} {
		synctest.Test(t, func(t *testing.T) {
			system := newTestSystem()
			before := slices.Clone(system.held)
			helper := newHelper(system)
			local, remote := net.Pipe()
			defer local.Close()
			ended := make(chan error, 1)
			go func() { ended <- helper.serve(brokenPacketPipe{Conn: remote}) }()
			caller := &testCaller{t: t, conn: local}
			caller.send(&tunhelper.Hello{Protocol: tunhelper.Protocol, Open: true})
			if err := tunhelper.Read(local, &tunhelper.Welcome{}); err != nil {
				t.Fatal(err)
			}
			caller.send(testDefaultSet("198.51.100.53"))
			var done tunhelper.Done
			if err := tunhelper.Read(local, &done); err != nil || done.DefaultTraffic != tunhelper.DefaultOn {
				t.Fatalf("%+v %v", done, err)
			}
			system.adapters[0].sent <- packet
			synctest.Wait()
			select {
			case <-ended:
			default:
				t.Fatal("control loop survived forwarding failure")
			}
			if _, err := local.Read(make([]byte, 1)); err == nil {
				t.Fatal("peer still connected")
			}
			requireNothingLeft(t, system, before)
		})
	}
}

// Converting pointers into saved integers before a variadic native call loses stack relocation.
func TestRegistryPointersStayInCall(t *testing.T) {
	source, err := os.ReadFile("system_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, found := strings.Cut(string(source), "func openVolatileKey(")
	body, _, _ = strings.Cut(body, "\n}")
	if !found || strings.Contains(body, "[]uintptr") || strings.Count(body, "uintptr(unsafe.Pointer(&key))") != 2 || strings.Count(body, "uintptr(unsafe.Pointer(name))") != 2 {
		t.Fatal("registry pointer arguments must be passed directly in both calls")
	}
}

// Pause one caller after reading the old table. Its rival must not start a second claim.
type pausedSnapshot struct {
	*testSystem
	copied chan struct{}
	resume chan struct{}
}

// Only the first request pauses, before it can publish any routes.
func (self *pausedSnapshot) table() ([]heldRoute, error) {
	rows, err := self.testSystem.table()
	select {
	case <-self.copied:
	default:
		close(self.copied)
		<-self.resume
	}
	return rows, err
}

// Independent services share a host-wide claim, even with both snapshots initially empty.
func TestConcurrentDefaultClaims(t *testing.T) {
	s := newTestSystem()
	paused := &pausedSnapshot{testSystem: s, copied: make(chan struct{}), resume: make(chan struct{})}
	a, err := newHelper(paused).openTunnel()
	if err != nil {
		t.Fatal(err)
	}
	bHelper := newHelper(s)
	bHelper.open[0] = true
	b, err := bHelper.openTunnel()
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan *tunhelper.Done, 1)
	go func() { result <- a.set(testDefaultSet()) }()
	<-paused.copied
	second := b.set(testDefaultSet())
	close(paused.resume)
	first := <-result
	if first.DefaultTraffic != tunhelper.DefaultOn || second.DefaultTraffic != tunhelper.DefaultHalfInUse {
		t.Errorf("first %+v second %+v", first, second)
	}
	b.close()
	if !s.has(public4[0].String(), a.luid) {
		t.Error("loser removed winner")
	}
	a.close()
}

// Refusal on a capable host matters before its first upstream route and during repairs.
func TestRequiredHalvesBeforeAndAfterActivation(t *testing.T) {
	for _, repair := range []bool{false, true} {
		s := newTestSystem()
		link, err := newHelper(s).openTunnel()
		if err != nil {
			t.Fatal(err)
		}
		lost := public6[0]
		if repair {
			if link.set(testDefaultSet()).DefaultTraffic != tunhelper.DefaultOn {
				t.Fatal("setup")
			}
			lost = public4[1]
			s.held = slices.DeleteFunc(s.held, func(r heldRoute) bool { return r.To == lost })
		}
		s.refuse = func(r route, on bool) bool { return on && r.To == lost }
		got := link.set(testDefaultSet())
		s.held = append(s.held, testHeld("::/0", "2001:db8::1", testWifiLuid))
		if got.DefaultTraffic != tunhelper.DefaultRefused || s.has(lost.String(), link.luid) || s.has(public4[0].String(), link.luid) != repair {
			t.Errorf("repair %v, got %+v", repair, got)
		}
		s.refuse = nil
		if link.set(testDefaultSet()).DefaultTraffic != tunhelper.DefaultOn || !s.has(lost.String(), link.luid) {
			t.Error("retry failed")
		}
		link.close()
	}
}

// Deletion fails on close and the first recovery. A later start must still find the route.
func TestRecoveryRetainsFailedBypass(t *testing.T) {
	s := newTestSystem()
	h := newHelper(s)
	link, err := h.openTunnel()
	if err != nil {
		t.Fatal(err)
	}
	link.set(testDefaultSet("198.51.100.53"))
	testOldBypass(t, s, link)
	s.refuse = func(r route, on bool) bool { return !on && r.Luid == testWifiLuid }
	link.close()
	h.clearLeft()
	if !s.has("198.51.100.53/32", testWifiLuid) {
		t.Fatal("fixture")
	}
	s.refuse = nil
	h.clearLeft()
	if s.has("198.51.100.53/32", testWifiLuid) || len(s.routes) != 0 {
		t.Fatal("recovery forgot the route")
	}
}

// Inspecting the host and configuring its newly arriving row fail independently.
func TestIpv6SetupRequiresPositiveEvidence(t *testing.T) {
	attempts := 0
	setup := func() error {
		attempts++
		if attempts == 1 {
			return testNotFound
		}
		return nil
	}
	for _, step := range []struct {
		disabled   bool
		inspectErr error
		wantErr    error
		ready      bool
		calls      int
	}{
		{inspectErr: testAccessDenied, wantErr: testAccessDenied},
		{disabled: true},
		{wantErr: testNotFound, calls: 1},
		{ready: true, calls: 2},
	} {
		ready, err := prepareIpv6(func() (bool, error) { return step.disabled, step.inspectErr }, setup)
		if ready != step.ready || !errors.Is(err, step.wantErr) || attempts != step.calls {
			t.Fatalf("%+v returned %v %v after %d calls", step, ready, err, attempts)
		}
	}
}

// A registry error cannot leave an unrecorded physical bypass.
func TestNoBypassWithoutRecoveryWrite(t *testing.T) {
	s := newTestSystem()
	link, err := newHelper(s).openTunnel()
	if err != nil {
		t.Fatal(err)
	}
	defer link.close()
	s.recordErr = testAccessDenied
	got := link.set(testDefaultSet("198.51.100.53"))
	if got.FailedCount == 0 || s.has("198.51.100.53/32", testWifiLuid) {
		t.Fatalf("%+v", got)
	}
}

// The same destination and next hop under a different protocol no longer belong to the tunnel.
func TestClosePreservesReplacementBypass(t *testing.T) {
	s := newTestSystem()
	h := newHelper(s)
	link, err := h.openTunnel()
	if err != nil {
		t.Fatal(err)
	}
	link.set(testDefaultSet("198.51.100.53"))
	testOldBypass(t, s, link)
	for i := range s.held {
		if s.held[i].To.IsSingleIP() && s.held[i].Luid == testWifiLuid {
			s.held[i].foreign = true
		}
	}
	link.close()
	h.clearLeft()
	if !s.has("198.51.100.53/32", testWifiLuid) {
		t.Fatal("deleted replacement")
	}
}

// Follow the longest prefix for public and local addresses, including
// a more specific public route and an off-link dns address on each family.
func TestFullTunnelNameRoute(t *testing.T) {
	system := newTestSystem(testHeld("::/0", "fe80::1", testWifiLuid), testHeld("198.51.100.0/24", "", testWifiLuid), testHeld("2001:db8::/64", "", testWifiLuid))
	before := slices.Clone(system.held)
	caller := callTestHelper(t, newHelper(system))
	caller.open()
	wanted := testDefaultSet("198.51.100.53", "2001:db8::53")
	if done := caller.set(wanted); done.DefaultTraffic != tunhelper.DefaultOn || !done.Names {
		t.Fatal("full tunnel", done)
	}
	defaultNames := false
	for _, zones := range system.zones {
		defaultNames = defaultNames || slices.Contains(zones, ".")
	}
	if !defaultNames {
		t.Error("ordinary names go elsewhere")
	}
	for text, local := range map[string]bool{"198.51.100.53": false, "2001:db8::53": false, "10.0.0.18": true, "fd00::89": true, "100.100.100.100": true, "100.72.3.9": false} {
		ip := netip.MustParseAddr(text)
		bits := -1
		viaWifi := false
		for _, held := range system.held {
			if held.To.Contains(ip) && held.To.Bits() > bits {
				bits = held.To.Bits()
				viaWifi = held.Luid == testWifiLuid
			}
		}
		if viaWifi != local {
			t.Errorf("address %s followed the wrong route", text)
		}
	}
	wanted.DefaultTraffic = false
	if done := caller.set(wanted); done.DefaultTraffic != "" || !done.Names {
		t.Fatal("split DNS", done)
	}
	for _, zones := range system.zones {
		if slices.Contains(zones, ".") {
			t.Error("default names remained")
		}
	}
	if err := caller.end(); err != nil {
		t.Fatal(err)
	}
	requireNothingLeft(t, system, before)
}

// Emulate a registry record and host route left by a build-three
// helper. New tunnels must recover them, but never create one.
func testOldBypass(t *testing.T, system *testSystem, link *tunnel) {
	t.Helper()
	legacy := route{To: netip.MustParsePrefix("198.51.100.53/32"), Gateway: netip.MustParseAddr("192.0.2.1"), Luid: testWifiLuid}
	if err := system.route(legacy, true); err != nil {
		t.Fatal(err)
	}
	link.routes = append(link.routes, legacy)
	if err := system.remember(link.number, []route{legacy}); err != nil {
		t.Fatal(err)
	}
}

// A filter belongs to one tunnel. It goes away with its owner.
func (self *testSystem) guard(caller connection, luid uint64) (func() error, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.guardErr != nil {
		return nil, self.guardErr
	}
	self.guards++
	return func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.guards--
		return nil
	}, nil
}

// No public route or root dns without the filter. Hold the filter
// during repair. Off and close both release it, including on retry.
func TestFullTunnelFilter(t *testing.T) {
	s := newTestSystem()
	tunnel, err := newHelper(s).openTunnel()
	if err != nil {
		t.Fatal(err)
	}
	s.guardErr = syscall.EACCES
	if got := tunnel.set(testDefaultSet()); got.DefaultTraffic != tunhelper.DefaultRefused || s.guards != 0 || slices.Contains(s.zones[tunnel.number], ".") {
		t.Fatal(got)
	}
	s.guardErr = nil
	for range 2 {
		if got := tunnel.set(testDefaultSet()); got.DefaultTraffic != tunhelper.DefaultOn || s.guards != 1 {
			t.Fatal(got)
		}
		stale := testDefaultSet()
		stale.TunnelDns = false
		if got := tunnel.set(stale); got.DefaultTraffic != tunhelper.DefaultRefused || s.guards != 1 {
			t.Fatal(got)
		}
		if got := tunnel.set(testSet()); got.DefaultTraffic != "" || s.guards != 0 {
			t.Fatal(got)
		}
	}
	tunnel.set(testDefaultSet())
	tunnel.close()
	if s.guards != 0 {
		t.Fatal("filter outlived its tunnel")
	}
}

// An off-tunnel connection can be local, a public control connection
// of the daemon or another vpn's split dns. Test both port protocols.
func TestFullTunnelConnectionRules(t *testing.T) {
	for _, test := range []struct{ public, local, split string }{
		{public: "198.51.100.60", local: "192.168.1.53", split: "100.100.100.100"},
		{public: "2001:db8::99", local: "fd12::53", split: "fd7a:115c:a1e0::53"},
	} {
		for _, protocol := range []uint8{17, 6} {
			permits := func(host string, port uint16, tunnel, caller bool) bool {
				address := netip.MustParseAddr(host)
				for _, line := range connectionRules(address.Is6()) {
					if line.loopback || line.tunnel && !tunnel || line.caller && !caller || line.address.IsValid() && !line.address.Contains(address) || line.protocol != 0 && line.protocol != protocol || line.port != 0 && line.port != port {
						continue
					}
					return line.permit
				}
				t.Fatal("no default rule")
				return false
			}
			if permits(test.public, 443, false, false) || !permits(test.public, 443, true, false) || !permits(test.public, 443, false, true) || !permits(test.local, 443, false, false) ||
				permits(test.local, 53, false, false) || permits(test.public, 53, false, true) || !permits(test.split, 53, false, false) || !permits(test.local, 53, true, false) {
				t.Fatalf("unexpected connection rules for %+v protocol %d", test, protocol)
			}
		}
	}
}
