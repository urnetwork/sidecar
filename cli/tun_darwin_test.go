//go:build darwin

// ur tun on macOS (tun_darwin.go, bridge_local_darwin.go, bridge_dns_darwin.go). Most run the device's calls behind a
// recording kernel and a fake utun, the carved addresses' host routes under exits among them (QD-869): an off-link
// resolver takes one by the default route's gateway and an on-link one none, a carve that changes adds and removes
// them, a default route that moves takes them with it, and leaving exits and closing remove them all; an off-link IPv6
// resolver takes one by the IPv6 default route's link-local gateway the same way, beside IPv4's, which stand by IPv4's
// parts as IPv6's stand by IPv6's (QD-971). IPv6's parts go on after IPv4's and come off after them (QD-881), a
// refusal of them holding the exits where the host has an IPv6 default route and leaving IPv4's standing where it has
// none. The rest run on
// this machine's own kernel where no root is needed: a daemon that runs as the person is refused a utun with words
// that send no one to sudo and leaves no device behind, and a host route too, an interface's flags read through the
// same ioctl path the device's set takes, and the routing socket's watch starts and ends. A real device and a real
// host route, which take root, run only where UR_TUN_TEST_DEVICE=darwin and the test runs as root:
//
//	sudo env UR_TUN_TEST_DEVICE=darwin go test -run TestTunDarwinDevice -v .
//
// Every wait is bounded by urTestTimeout.

package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The utuns this host has now.
func testDarwinUtuns(t *testing.T) []string {
	t.Helper()
	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, link := range links {
		if strings.HasPrefix(link.Name, "utun") {
			names = append(names, link.Name)
		}
	}
	return names
}

// On this machine, run as the person: the open is refused with errUrTunPrivilege, in macOS's words, naming root and
// no sudo, through the daemon as directly, and no utun is left behind.
func TestTunDarwinRefusesWithoutRoot(t *testing.T) {
	if unix.Geteuid() == 0 {
		t.Skip("runs as root: the refusal is a person's")
	}
	before := testDarwinUtuns(t)
	system := newUrTunDarwinSystem(testUrTunSettings(), nil)
	_, err := system.Open("ur-test", connect.DefaultTunnelMtu)
	if !errors.Is(err, errUrTunPrivilege) {
		t.Fatalf("open: %v", err)
	}
	text := err.Error()
	t.Logf("the refusal: %s", text)
	if !strings.Contains(text, "root") || strings.Contains(strings.ToLower(text), "sudo") ||
		strings.Contains(text, "CAP_NET_ADMIN") {
		t.Fatalf("the refusal reads: %s", text)
	}
	networkId := sidecar.NewId()
	bridges, _ := newTestUrBridgeDaemon(t, system, networkId, false)
	if _, err := bridges.tunUp(networkId, nil, nil); !errors.Is(err, errUrTunPrivilege) || bridges.tunStatus() != nil {
		t.Fatalf("through the daemon: %v", err)
	}
	if after := testDarwinUtuns(t); !slices.Equal(before, after) {
		t.Fatalf("utuns before %v, after %v", before, after)
	}
}

// The ioctl path the device's flags, addresses and up go through, on lo0, which needs no root to read.
func TestTunDarwinReadsAnInterfacesFlags(t *testing.T) {
	flags, err := urTunDarwinFlags("lo0")
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.IFF_UP == 0 || flags&unix.IFF_LOOPBACK == 0 {
		t.Fatalf("lo0's flags %#x", flags)
	}
	if _, err := urTunDarwinIfname("a-name-past-ifnamsiz"); err == nil {
		t.Fatal("a name past IFNAMSIZ")
	}
}

// A route's message, of either family: a whole address a host route with no mask, a wider prefix with its mask, IPv6's
// parts among them, each through the link address of the interface, and the dump's parse reads them back.
func TestTunDarwinRouteMessagesReadBack(t *testing.T) {
	for _, prefix := range []netip.Prefix{netip.MustParsePrefix("100.70.1.2/32"), netip.MustParsePrefix("10.20.0.0/16"),
		netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"),
		netip.MustParsePrefix("2001:db8::/64"), netip.MustParsePrefix("2001:db8::7/128")} {
		message := urTunDarwinRouteMessage(unix.RTM_ADD, 42, prefix, 7, 9)
		wire, err := message.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		messages, err := route.ParseRIB(route.RIBTypeRoute, wire)
		if err != nil || len(messages) != 1 {
			t.Fatalf("%s: %d messages, %v", prefix, len(messages), err)
		}
		parsed, ok := messages[0].(*route.RouteMessage)
		if !ok || parsed.Type != unix.RTM_ADD || parsed.Index != 42 || parsed.Seq != 9 {
			t.Fatalf("%s: %+v", prefix, messages[0])
		}
		if prefix.IsSingleIP() != (parsed.Flags&unix.RTF_HOST != 0) || parsed.Flags&unix.RTF_STATIC == 0 {
			t.Fatalf("%s: flags %#x", prefix, parsed.Flags)
		}
		held, ok := urTunDarwinParseRoute(parsed)
		if !ok || held.dst != prefix || held.index != 42 || held.gateway.IsValid() {
			t.Fatalf("%s read back as %+v", prefix, held)
		}
		link, ok := parsed.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
		if !ok || link.Index != 42 {
			t.Fatalf("%s: gateway %+v", prefix, parsed.Addrs[unix.RTAX_GATEWAY])
		}
	}
}

// The kernel's calls as the device makes them, and a table to answer from. It refuses what xnu does (route.c's
// ifa_ifwithroute_common_locked): a route through the utun while that has no address of the route's family. The utun's
// own addresses (tun_own_address.go) count and are not among the calls.
type testDarwinKernel struct {
	stateLock sync.Mutex
	calls     []string
	table     []urTunDarwinRoute
	addresses []netip.Addr
	// the address that programs use for each route through the utun: the first there was, whether or not it still is
	leans map[netip.Prefix]netip.Addr
	// what AddRoute and DeleteRoute answer for a prefix, nil for success
	addErrs    map[netip.Prefix]error
	deleteErrs map[netip.Prefix]error
	// what AddHostRoute and DeleteHostRoute answer for an address, nil for success
	hostAddErrs    map[netip.Addr]error
	hostDeleteErrs map[netip.Addr]error
	// what Routes answers beside the routes, nil where they read
	unreadable error
}

var _ urTunDarwinKernel = (*testDarwinKernel)(nil)

func (self *testDarwinKernel) record(call string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, call)
}

func (self *testDarwinKernel) SetUp(name string) error {
	self.record("up " + name)
	return nil
}

func (self *testDarwinKernel) AddAddress(name string, address netip.Addr) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.addresses = append(self.addresses, address)
	if address != urTunOwnIpv4 && address != urTunOwnIpv6 {
		self.calls = append(self.calls, "add address "+address.String())
	}
	return nil
}

var _ urTunDarwinIpv6Kernel = (*testDarwinKernel)(nil)

func (self *testDarwinKernel) AddIpv6Address(name string, address netip.Addr) error {
	return self.AddAddress(name, address)
}

func (self *testDarwinKernel) DeleteAddress(name string, address netip.Addr) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.addresses = slices.DeleteFunc(self.addresses, func(held netip.Addr) bool { return held == address })
	if address != urTunOwnIpv4 {
		self.calls = append(self.calls, "delete address "+address.String())
	}
	return nil
}

func (self *testDarwinKernel) AddRoute(index int, prefix netip.Prefix) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.addErrs[prefix]; err != nil {
		return err
	}
	lean := slices.IndexFunc(self.addresses, func(held netip.Addr) bool { return held.Is4() == prefix.Addr().Is4() })
	if lean < 0 {
		return unix.ENETUNREACH
	}
	if self.leans == nil {
		self.leans = map[netip.Prefix]netip.Addr{}
	}
	self.leans[prefix] = self.addresses[lean]
	self.calls = append(self.calls, "add route "+prefix.String())
	return nil
}

// The interface by which a program reaches address, or a socket that is bound to the interface bound where that isn't 0,
// or the error that it hears, for which IPv6 has another than IPv4 (in6_src.c's selectroute). As xnu's own (route.c's rt_lookup_common): a bound socket takes the best route of
// all if that leaves by its interface, else the default route by its interface, for which xnu looks up 0.0.0.0 or ::, and
// takes the best route it meets.
func (self *testDarwinKernel) way(address netip.Addr, bound int) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	best := func(address netip.Addr) int {
		index, bits := 0, -1
		for _, held := range self.table {
			if held.flags&unix.RTF_IFSCOPE == 0 && held.dst.Contains(address) && bits < held.dst.Bits() {
				index, bits = held.index, held.dst.Bits()
			}
		}
		for prefix := range self.leans {
			if prefix.Contains(address) && bits < prefix.Bits() {
				index, bits = 99, prefix.Bits()
			}
		}
		return index
	}
	way := best(address)
	if 0 < way && (bound == 0 || way == bound) {
		return way, nil
	}
	unspecified, none := netip.IPv6Unspecified(), unix.EHOSTUNREACH
	if address.Is4() {
		unspecified, none = netip.IPv4Unspecified(), unix.ENETUNREACH
	}
	if 0 < bound && best(unspecified) == bound {
		return bound, nil
	}
	return 0, none
}

func (self *testDarwinKernel) LeanRoute(index int, prefix netip.Prefix, address netip.Addr) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.leans[prefix]; !ok {
		return unix.ESRCH
	}
	self.leans[prefix] = address
	return nil
}

// The routes through the utun for which programs would use an address that it no longer has.
func (self *testDarwinKernel) stale() []netip.Prefix {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stale := []netip.Prefix{}
	for prefix, address := range self.leans {
		if !slices.Contains(self.addresses, address) {
			stale = append(stale, prefix)
		}
	}
	return stale
}

func (self *testDarwinKernel) DeleteRoute(index int, prefix netip.Prefix) error {
	self.stateLock.Lock()
	err := self.deleteErrs[prefix]
	if err == nil {
		delete(self.leans, prefix)
	}
	self.stateLock.Unlock()
	if err == nil {
		self.record("delete route " + prefix.String())
	}
	return err
}

// The flags the kernel shows a static host route by a gateway with.
const testDarwinHostRouteFlags = unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_HOST | unix.RTF_STATIC

// A host route that goes on joins the table, as the kernel's does, and leaves it as it comes off.
func (self *testDarwinKernel) AddHostRoute(index int, address netip.Addr, gateway netip.Addr) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.hostAddErrs[address]; err != nil {
		return err
	}
	self.calls = append(self.calls, testDarwinHostRouteCall("add", index, address, gateway))
	self.table = append(self.table, urTunDarwinRoute{dst: netip.PrefixFrom(address, address.BitLen()), index: index,
		gateway: gateway, flags: testDarwinHostRouteFlags})
	return nil
}

func (self *testDarwinKernel) DeleteHostRoute(index int, address netip.Addr, gateway netip.Addr) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.hostDeleteErrs[address]; err != nil {
		return err
	}
	self.calls = append(self.calls, testDarwinHostRouteCall("delete", index, address, gateway))
	self.table = slices.DeleteFunc(self.table, func(held urTunDarwinRoute) bool {
		return held.dst == netip.PrefixFrom(address, address.BitLen()) && held.index == index && held.gateway == gateway &&
			held.flags == testDarwinHostRouteFlags
	})
	return nil
}

// A host route's call as the recorder keeps it.
func testDarwinHostRouteCall(verb string, index int, address netip.Addr, gateway netip.Addr) string {
	by := "the link"
	if gateway.IsValid() {
		by = gateway.String()
	}
	return fmt.Sprintf("%s host route %s by %s on %d", verb, address, by, index)
}

// Replaces the table's routes that match with routes.
func (self *testDarwinKernel) replaceRoutes(match func(held urTunDarwinRoute) bool, routes ...urTunDarwinRoute) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.table = append(slices.DeleteFunc(self.table, match), routes...)
}

func (self *testDarwinKernel) Routes() ([]urTunDarwinRoute, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	table := slices.Clone(self.table)
	for prefix := range self.leans {
		table = append(table, urTunDarwinRoute{dst: prefix, index: 99, flags: unix.RTF_UP | unix.RTF_STATIC})
	}
	return table, self.unreadable
}

// Takes the calls so far.
func (self *testDarwinKernel) take() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := self.calls
	self.calls = nil
	return calls
}

// A utun that holds no file: its events end when it closes.
type testDarwinDevice struct {
	events    chan tun.Event
	closeOnce sync.Once
	closed    chan struct{}
}

var _ tun.Device = (*testDarwinDevice)(nil)

func newTestDarwinDevice() *testDarwinDevice {
	return &testDarwinDevice{events: make(chan tun.Event, 1), closed: make(chan struct{})}
}

func (self *testDarwinDevice) File() *os.File {
	return nil
}

func (self *testDarwinDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-self.closed
	return 0, os.ErrClosed
}

func (self *testDarwinDevice) Write(bufs [][]byte, offset int) (int, error) {
	return len(bufs), nil
}

func (self *testDarwinDevice) MTU() (int, error) {
	return connect.DefaultTunnelMtu, nil
}

func (self *testDarwinDevice) Name() (string, error) {
	return "utun99", nil
}

func (self *testDarwinDevice) Events() <-chan tun.Event {
	return self.events
}

func (self *testDarwinDevice) Close() error {
	self.closeOnce.Do(func() {
		close(self.closed)
		close(self.events)
	})
	return nil
}

func (self *testDarwinDevice) BatchSize() int {
	return 1
}

// A macOS system over a recording kernel, a fake utun numbered 99 and a resolver directory of the test's, whose
// binding and kick it records.
type testDarwinWorld struct {
	system   *urTunDarwinSystem
	kernel   *testDarwinKernel
	device   *testDarwinDevice
	bindings chan [2]uint32
	kicks    chan struct{}
}

func newTestDarwinWorld(t *testing.T) *testDarwinWorld {
	t.Helper()
	world := &testDarwinWorld{
		kernel: &testDarwinKernel{addErrs: map[netip.Prefix]error{}, hostAddErrs: map[netip.Addr]error{},
			hostDeleteErrs: map[netip.Addr]error{}},
		device:   newTestDarwinDevice(),
		bindings: make(chan [2]uint32, 16),
		kicks:    make(chan struct{}, 16),
	}
	world.kernel.table = []urTunDarwinRoute{
		{dst: netip.MustParsePrefix("0.0.0.0/0"), index: 4, gateway: netip.MustParseAddr("192.0.2.1"), flags: unix.RTF_UP | unix.RTF_GATEWAY},
		{dst: netip.MustParsePrefix("0.0.0.0/0"), index: 5, gateway: netip.MustParseAddr("198.51.100.1"), flags: unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_IFSCOPE},
	}
	directory := t.TempDir()
	world.system = &urTunDarwinSystem{
		settings: testUrTunSettings(),
		log:      sidecar.NewNoopLogger(),
		kernel:   world.kernel,
		create: func(mtu int) (tun.Device, error) {
			return world.device, nil
		},
		interfaceIndex: func(name string) (int, error) {
			if name == "utun99" {
				return 99, nil
			}
			return 0, errors.New("no such interface")
		},
		ownAddresses:      func() (netip.Addr, netip.Addr) { return urTunOwnIpv4, urTunOwnIpv6 },
		resolverDirectory: filepath.Join(directory, "resolver"),
		resolvConfPath:    filepath.Join(directory, "resolv.conf"),
		setEgressInterface: func(index4 uint32, index6 uint32) {
			world.bindings <- [2]uint32{index4, index6}
		},
		networkChanged: func() {
			world.kicks <- struct{}{}
		},
	}
	return world
}

// Opens the fake utun, closed at the test's end.
func (self *testDarwinWorld) open(t *testing.T) *urTunDarwinInterface {
	t.Helper()
	opened, err := self.system.Open("ur-test", connect.DefaultTunnelMtu)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { opened.Close() })
	return opened.(*urTunDarwinInterface)
}

var testDarwinIpv4PartCount = len(urTunDarwinExitsParts())

// The calls that put each of the parts on, or take each off, in their order: IPv4's, then IPv6's (QD-881).
func testDarwinPartsCalls(verb string) []string {
	calls := []string{}
	for _, part := range append(urTunDarwinExitsParts(), urTunDarwinExitsIpv6Parts()...) {
		calls = append(calls, verb+" route "+part.String())
	}
	return calls
}

// The device takes the kernel's name and comes up; addresses and routes go on and come off as the sets ask, a route
// another interface holds is counted and left to it, and the read wants the family header's room.
func TestTunDarwinSetsWhatTheBridgeHolds(t *testing.T) {
	world := newTestDarwinWorld(t)
	iface := world.open(t)
	if iface.Name() != "utun99" || !slices.Equal(world.kernel.take(), []string{"up utun99"}) {
		t.Fatalf("opened %s", iface.Name())
	}
	first := netip.MustParseAddr("100.70.9.9")
	second := netip.MustParseAddr("100.70.9.10")
	if err := iface.SetAddresses([]netip.Addr{first, second}); err != nil {
		t.Fatal(err)
	}
	if err := iface.SetAddresses([]netip.Addr{second}); err != nil {
		t.Fatal(err)
	}
	want := []string{"add address 100.70.9.9", "add address 100.70.9.10", "delete address 100.70.9.9"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("addresses: %v", calls)
	}
	held := netip.MustParsePrefix("192.168.7.0/24")
	world.kernel.addErrs[held] = unix.EEXIST
	peer := netip.MustParsePrefix("100.70.1.2/32")
	conflicts, err := iface.SetRoutes([]netip.Prefix{peer, held})
	if err != nil || !slices.Equal(conflicts, []netip.Prefix{held}) {
		t.Fatalf("routes: %v %v", conflicts, err)
	}
	if conflicts, err := iface.SetRoutes(nil); err != nil || len(conflicts) != 0 {
		t.Fatalf("no routes: %v %v", conflicts, err)
	}
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"add route 100.70.1.2/32", "delete route 100.70.1.2/32"}) {
		t.Fatalf("routes: %v", calls)
	}
	if _, err := iface.Read([][]byte{make([]byte, 64)}, []int{0}, 0); err == nil {
		t.Fatal("a read with no room for the family header")
	}
}

// Under exits the binding goes on first, to the unscoped default route's interface, then IPv4's parts and IPv6's, then
// the kick; a sync with nothing moved changes nothing, a default route that moved binds again, and off exits the parts
// come off, IPv4's first, before the binding.
func TestTunDarwinExitsBindTheTransportFirst(t *testing.T) {
	world := newTestDarwinWorld(t)
	iface := world.open(t)
	world.kernel.take()
	defaultRoute, err := iface.SetExits(true)
	if err != nil || !defaultRoute {
		t.Fatalf("exits: %v %v", defaultRoute, err)
	}
	if binding := <-world.bindings; binding != [2]uint32{4, 4} {
		t.Fatalf("bound to %v", binding)
	}
	<-world.kicks
	if calls := world.kernel.take(); !slices.Equal(calls, testDarwinPartsCalls("add")) {
		t.Fatalf("parts: %v", calls)
	}
	if defaultRoute, err := iface.SetExits(true); err != nil || !defaultRoute || 0 < len(world.kernel.take()) ||
		0 < len(world.bindings) || 0 < len(world.kicks) {
		t.Fatalf("again: %v %v", defaultRoute, err)
	}
	// the host's default route moved to another interface: the transport follows it
	world.kernel.stateLock.Lock()
	world.kernel.table = world.kernel.table[1:]
	world.kernel.stateLock.Unlock()
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	if binding := <-world.bindings; binding != [2]uint32{5, 5} {
		t.Fatalf("bound again to %v", binding)
	}
	<-world.kicks
	defaultRoute, err = iface.SetExits(false)
	if err != nil || defaultRoute {
		t.Fatalf("off: %v %v", defaultRoute, err)
	}
	if calls := world.kernel.take(); !slices.Equal(calls, testDarwinPartsCalls("delete")) {
		t.Fatalf("off: %v", calls)
	}
	if binding := <-world.bindings; binding != [2]uint32{0, 0} {
		t.Fatalf("unbound to %v", binding)
	}
}

// The root cause of the owner's third try, 2026-12-29, where the daemon has the right itself: connect's sockets are bound
// to the host's interface, to go round the tun, and with the default route in halves they reached nothing. xnu looks for
// a bound socket's default route at 0.0.0.0, and the half 0.0.0.0/1 is there (testDarwinKernel's way).
func TestTunDarwinBoundSocketsKeepTheHostsRoute(t *testing.T) {
	world := newTestDarwinDualWorld(t)
	iface := world.open(t)
	if on, err := iface.SetExits(true); !on || err != nil {
		t.Fatalf("%v, %v", on, err)
	}
	for _, text := range []string{"1.0.0.0", "8.8.8.8", "126.255.255.255", "128.0.0.0", "255.255.255.254", "40::", "64:ff9b::1",
		"2001:4860:4860::8888", "ffff::"} {
		address := netip.MustParseAddr(text)
		if way, err := world.kernel.way(address, 0); way != 99 {
			t.Errorf("a program reaches %s by %d, %v", text, way, err)
		}
		if way, err := world.kernel.way(address, 4); way != 4 {
			t.Errorf("a socket bound to 4 reaches %s by %d, %v", text, way, err)
		}
	}
}

// The root cause of traffic beside the tun each time a Mac changes its network: between the two it has no default route,
// the parts came off for that, and the next network carried the host's traffic until a sync. They stay on, the sockets
// stay bound as they are, and follow to the next network's interface. A table that doesn't read takes nothing off either.
func TestTunDarwinExitsHoldBetweenTwoNetworks(t *testing.T) {
	world := newTestDarwinDualWorld(t)
	iface := world.open(t)
	requireInside := func(when string) {
		t.Helper()
		for _, text := range []string{"203.0.113.9", "2001:db8:9::9"} {
			if way, err := world.kernel.way(netip.MustParseAddr(text), 0); way != 99 {
				t.Errorf("%s, a program reaches %s by %d, %v", when, text, way, err)
			}
		}
	}
	if on, err := iface.SetExits(true); !on || err != nil {
		t.Fatalf("%v, %v", on, err)
	}
	<-world.bindings
	<-world.kicks
	world.kernel.take()
	// an interface that goes down takes every route by it along
	world.kernel.replaceRoutes(func(held urTunDarwinRoute) bool { return true })
	requireInside("with no network")
	if on, err := iface.SetExits(true); !on || err != nil {
		t.Fatalf("with no network: %v, %v", on, err)
	}
	if calls := world.kernel.take(); 0 < len(calls)+len(world.bindings)+len(world.kicks) {
		t.Fatalf("with no network: %v, %d bindings", calls, len(world.bindings))
	}
	world.kernel.replaceRoutes(func(urTunDarwinRoute) bool { return false },
		urTunDarwinRoute{dst: netip.MustParsePrefix("0.0.0.0/0"), index: 5, gateway: netip.MustParseAddr("192.0.2.1"), flags: unix.RTF_UP | unix.RTF_GATEWAY},
		urTunDarwinRoute{dst: netip.MustParsePrefix("::/0"), index: 5, gateway: netip.MustParseAddr("fe80::1"), flags: unix.RTF_UP | unix.RTF_GATEWAY})
	requireInside("with the next network, before a sync")
	if on, err := iface.SetExits(true); !on || err != nil {
		t.Fatalf("on the next network: %v, %v", on, err)
	}
	if binding := <-world.bindings; binding != [2]uint32{5, 5} {
		t.Fatalf("bound to %v", binding)
	}
	<-world.kicks
	world.kernel.unreadable = unix.ENOBUFS
	if on, err := iface.SetExits(true); !on || err == nil {
		t.Fatalf("with a table that doesn't read: %v, %v", on, err)
	}
	world.kernel.unreadable = nil
	if calls := world.kernel.take(); 0 < len(calls) {
		t.Fatalf("nothing of ours was gone: %v", calls)
	}
	requireInside("after it")
}

// A part that another program took off goes on again, and nothing else.
func TestTunDarwinExitsPutBackWhatIsTakenOff(t *testing.T) {
	world := newTestDarwinWorld(t)
	iface := world.open(t)
	if on, err := iface.SetExits(true); !on || err != nil {
		t.Fatalf("%v, %v", on, err)
	}
	<-world.bindings
	<-world.kicks
	world.kernel.take()
	lost := urTunDarwinExitsParts()[3]
	func() {
		world.kernel.stateLock.Lock()
		defer world.kernel.stateLock.Unlock()
		delete(world.kernel.leans, lost)
	}()
	if on, err := iface.SetExits(true); !on || err != nil {
		t.Fatalf("%v, %v", on, err)
	}
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"add route " + lost.String()}) || 0 < len(world.bindings)+len(world.kicks) {
		t.Fatalf("%v, %d bindings, %d kicks", calls, len(world.bindings), len(world.kicks))
	}
}

// Another VPN's half holds the exits before anything goes on, also the first one, which none of the parts equals.
func TestTunDarwinExitsHoldBesideAnotherVpnsHalf(t *testing.T) {
	for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "2000::/3", "192.0.0.0/2", "12.0.0.0/7", "c000::/3"} {
		world := newTestDarwinDualWorld(t)
		world.kernel.table = append(world.kernel.table, urTunDarwinRoute{dst: netip.MustParsePrefix(half), index: 8, flags: unix.RTF_UP})
		iface := world.open(t)
		world.kernel.take()
		if on, err := iface.SetExits(true); on || !errors.Is(err, errUrTunExitsHalfInUse) || 0 < len(world.kernel.take()) {
			t.Errorf("%s: %v, %v", half, on, err)
		}
	}
}

// No default route outside the tun, or a part another program holds, holds the exits and leaves nothing on: no part,
// no binding.
func TestTunDarwinExitsHoldWhatTheHostRefuses(t *testing.T) {
	world := newTestDarwinWorld(t)
	iface := world.open(t)
	world.kernel.take()
	table := world.kernel.table
	world.kernel.table = nil
	if defaultRoute, err := iface.SetExits(true); defaultRoute || !errors.Is(err, errUrTunExitsNoDefault) {
		t.Fatalf("no default: %v %v", defaultRoute, err)
	}
	if 0 < len(world.bindings) || 0 < len(world.kernel.take()) {
		t.Fatal("something went on")
	}
	world.kernel.table = table
	parts := urTunDarwinExitsParts()
	world.kernel.addErrs[parts[1]] = unix.EEXIST
	if defaultRoute, err := iface.SetExits(true); defaultRoute || !errors.Is(err, errUrTunExitsHalfInUse) {
		t.Fatalf("a held part: %v %v", defaultRoute, err)
	}
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"add route " + parts[0].String(), "delete route " + parts[0].String()}) {
		t.Fatalf("a held part: %v", calls)
	}
	if bound, unbound := <-world.bindings, <-world.bindings; bound != [2]uint32{4, 4} || unbound != [2]uint32{0, 0} {
		t.Fatalf("bindings %v %v", bound, unbound)
	}
}

// IPv6's parts under exits (QD-881). Where the host has an IPv6 default route, the binding takes its interface for IPv6
// and a refusal of an IPv6 part holds the exits, nothing left on, the error saying IPv6 would leave outside them; where
// it has none, the refusal holds nothing: IPv4's parts stand, kicked once, what of IPv6's went on comes off, and the
// next SetExits tries IPv6's again with no kick, putting them on once the kernel takes them. A part of IPv6's another
// program holds holds the exits on either host.
func TestTunDarwinExitsTakeIpv6sParts(t *testing.T) {
	ipv6Parts := urTunDarwinExitsIpv6Parts()
	ipv6DefaultRoute := urTunDarwinRoute{dst: netip.MustParsePrefix("::/0"), index: 6,
		gateway: netip.MustParseAddr("fe80::1"), flags: unix.RTF_UP | unix.RTF_GATEWAY}

	// a host with IPv6 of its own: the refusal of the second IPv6 part holds the exits
	world := newTestDarwinWorld(t)
	world.kernel.table = append(world.kernel.table, ipv6DefaultRoute)
	iface := world.open(t)
	world.kernel.take()
	world.kernel.addErrs[ipv6Parts[1]] = unix.ENETUNREACH
	defaultRoute, err := iface.SetExits(true)
	if defaultRoute || err == nil || !strings.Contains(err.Error(), "IPv6 would leave outside the exits") ||
		errors.Is(err, errUrTunExitsHalfInUse) {
		t.Fatalf("a host with IPv6: %v %v", defaultRoute, err)
	}
	want := append(testDarwinPartsCalls("add")[:testDarwinIpv4PartCount+1], testDarwinPartsCalls("delete")[:testDarwinIpv4PartCount+1]...)
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("a host with IPv6: %v", calls)
	}
	if bound, unbound := <-world.bindings, <-world.bindings; bound != [2]uint32{4, 6} || unbound != [2]uint32{0, 0} {
		t.Fatalf("a host with IPv6: bindings %v %v", bound, unbound)
	}
	if 0 < len(world.kicks) || 0 < len(iface.exitsParts) {
		t.Fatalf("a host with IPv6: kicked, or parts %v left", iface.exitsParts)
	}

	// a host with none: IPv4's parts stand, and IPv6's that went on comes back off
	world = newTestDarwinWorld(t)
	iface = world.open(t)
	world.kernel.take()
	world.kernel.addErrs[ipv6Parts[1]] = unix.ENETUNREACH
	if defaultRoute, err := iface.SetExits(true); err != nil || !defaultRoute {
		t.Fatalf("a host with no IPv6: %v %v", defaultRoute, err)
	}
	want = append(testDarwinPartsCalls("add")[:testDarwinIpv4PartCount+1], "delete route "+ipv6Parts[0].String())
	if calls := world.kernel.take(); !slices.Equal(calls, want) || !slices.Equal(iface.exitsParts, urTunDarwinExitsParts()) {
		t.Fatalf("a host with no IPv6: %v, parts %v", calls, iface.exitsParts)
	}
	if binding := <-world.bindings; binding != [2]uint32{4, 4} {
		t.Fatalf("a host with no IPv6: bound to %v", binding)
	}
	<-world.kicks
	// the next sync's SetExits tries IPv6's again and kicks nothing
	if defaultRoute, err := iface.SetExits(true); err != nil || !defaultRoute || 0 < len(world.kicks) {
		t.Fatalf("again: %v %v", defaultRoute, err)
	}
	want = []string{"add route " + ipv6Parts[0].String(), "delete route " + ipv6Parts[0].String()}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("again: %v", calls)
	}
	// once the kernel takes them they go on
	delete(world.kernel.addErrs, ipv6Parts[1])
	if defaultRoute, err := iface.SetExits(true); err != nil || !defaultRoute {
		t.Fatalf("taken: %v %v", defaultRoute, err)
	}
	if calls := world.kernel.take(); !slices.Equal(calls, testDarwinPartsCalls("add")[testDarwinIpv4PartCount:]) {
		t.Fatalf("taken: %v", calls)
	}
	<-world.kicks
	if defaultRoute, err := iface.SetExits(false); err != nil || defaultRoute {
		t.Fatalf("off: %v %v", defaultRoute, err)
	}
	if calls := world.kernel.take(); !slices.Equal(calls, testDarwinPartsCalls("delete")) {
		t.Fatalf("off: %v", calls)
	}

	// another program holds an IPv6 part: held on a host with no IPv6 too
	world = newTestDarwinWorld(t)
	iface = world.open(t)
	world.kernel.take()
	world.kernel.addErrs[ipv6Parts[0]] = unix.EEXIST
	if defaultRoute, err := iface.SetExits(true); defaultRoute || !errors.Is(err, errUrTunExitsHalfInUse) {
		t.Fatalf("a held IPv6 part: %v %v", defaultRoute, err)
	}
	want = append(testDarwinPartsCalls("add")[:testDarwinIpv4PartCount], testDarwinPartsCalls("delete")[:testDarwinIpv4PartCount]...)
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("a held IPv6 part: %v", calls)
	}
}

// Close takes the exits, IPv6's parts among them, the resolver files, the routes and the addresses off, and closes the
// device.
func TestTunDarwinCloseRemovesEverything(t *testing.T) {
	world := newTestDarwinWorld(t)
	iface := world.open(t)
	world.kernel.take()
	iface.SetAddresses([]netip.Addr{netip.MustParseAddr("100.70.9.9")})
	iface.SetRoutes([]netip.Prefix{netip.MustParsePrefix("100.70.1.2/32")})
	iface.SetExits(true)
	if step, err := iface.SetResolver(netip.MustParseAddr("100.70.0.53"), []string{"net.example"}); step != "" || err != nil {
		t.Fatalf("resolver: %q %v", step, err)
	}
	world.kernel.take()
	if err := iface.Close(); err != nil {
		t.Fatal(err)
	}
	want := append(testDarwinPartsCalls("delete"), "delete route 100.70.1.2/32", "delete address 100.70.9.9")
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("close: %v", calls)
	}
	if _, err := os.Stat(filepath.Join(world.system.resolverDirectory, "net.example")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the resolver file stayed: %v", err)
	}
	select {
	case <-world.device.closed:
	default:
		t.Fatal("the device stayed open")
	}
	if err := iface.SetAddresses(nil); !errors.Is(err, errUrTunClosed) {
		t.Fatalf("after close: %v", err)
	}
}

// The host's own routes beside its default routes, as a host on 192.0.2.0/24 holds them: its subnet on link, its own
// address local, a neighbor's cached link address, and loopback's.
func testDarwinHostTable() []urTunDarwinRoute {
	return []urTunDarwinRoute{
		{dst: netip.MustParsePrefix("192.0.2.0/24"), index: 4, flags: unix.RTF_UP | unix.RTF_CLONING},
		{dst: netip.MustParsePrefix("192.0.2.10/32"), index: 1, flags: unix.RTF_UP | unix.RTF_HOST | unix.RTF_LOCAL},
		{dst: netip.MustParsePrefix("192.0.2.1/32"), index: 4, flags: unix.RTF_UP | unix.RTF_HOST | unix.RTF_LLINFO | unix.RTF_WASCLONED},
		{dst: netip.MustParsePrefix("127.0.0.0/8"), index: 1, flags: unix.RTF_UP},
	}
}

// The carve of that host: its own address, its gateway, a resolver on its link, loopback, an IPv6 address, and
// resolvers beyond its networks.
func testDarwinCarve(offLink ...string) []netip.Addr {
	carve := []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("2001:db8::53")}
	for _, address := range offLink {
		carve = append(carve, netip.MustParseAddr(address))
	}
	return carve
}

// Under exits a carved address the host reaches only by its default route, an off-link resolver, takes a host route
// by that route's gateway and interface, before the parts go on; the host's own address, its gateway, an on-link
// resolver, loopback and an IPv6 address, on a host with no IPv6 default route, take none. Off exits the carve waits. A
// sync that changed nothing writes nothing, though the host route now reads in the table; a carve that changes adds
// and removes them; and leaving exits takes them off after the parts and before the binding.
func TestTunDarwinCarvedHostRoutesFollowTheCarve(t *testing.T) {
	world := newTestDarwinWorld(t)
	world.kernel.table = append(world.kernel.table, testDarwinHostTable()...)
	iface := world.open(t)
	world.kernel.take()
	if err := iface.SetCarved(testDarwinCarve("203.0.113.53")); err != nil {
		t.Fatal(err)
	}
	if calls := world.kernel.take(); 0 < len(calls) {
		t.Fatalf("off exits: %v", calls)
	}
	if defaultRoute, err := iface.SetExits(true); err != nil || !defaultRoute {
		t.Fatalf("exits: %v %v", defaultRoute, err)
	}
	want := append([]string{"add host route 203.0.113.53 by 192.0.2.1 on 4"}, testDarwinPartsCalls("add")...)
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("exits: %v", calls)
	}
	// the parts read in the table from here, through the tun
	parts := []urTunDarwinRoute{}
	for _, part := range urTunDarwinExitsParts() {
		parts = append(parts, urTunDarwinRoute{dst: part, index: 99, flags: unix.RTF_UP | unix.RTF_STATIC})
	}
	world.kernel.replaceRoutes(func(held urTunDarwinRoute) bool { return false }, parts...)
	// a sync with nothing changed
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	if err := iface.SetCarved(testDarwinCarve("203.0.113.53")); err != nil {
		t.Fatal(err)
	}
	if calls := world.kernel.take(); 0 < len(calls) {
		t.Fatalf("nothing changed: %v", calls)
	}
	// the carve changes: one resolver leaves it and another joins
	if err := iface.SetCarved(testDarwinCarve("203.0.113.54")); err != nil {
		t.Fatal(err)
	}
	want = []string{"delete host route 203.0.113.53 by 192.0.2.1 on 4", "add host route 203.0.113.54 by 192.0.2.1 on 4"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("a changed carve: %v", calls)
	}
	// a route of the host's own comes to hold the address: its host route would move it off that link
	world.kernel.replaceRoutes(func(held urTunDarwinRoute) bool { return false },
		urTunDarwinRoute{dst: netip.MustParsePrefix("203.0.113.0/24"), index: 6, flags: unix.RTF_UP | unix.RTF_CLONING})
	if err := iface.SetCarved(testDarwinCarve("203.0.113.54", "198.51.100.53")); err != nil {
		t.Fatal(err)
	}
	want = []string{"delete host route 203.0.113.54 by 192.0.2.1 on 4", "add host route 198.51.100.53 by 192.0.2.1 on 4"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("an address a route came to hold: %v", calls)
	}
	<-world.bindings
	defaultRoute, err := iface.SetExits(false)
	if err != nil || defaultRoute {
		t.Fatalf("off: %v %v", defaultRoute, err)
	}
	want = append(testDarwinPartsCalls("delete"), "delete host route 198.51.100.53 by 192.0.2.1 on 4")
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("off: %v", calls)
	}
	if binding := <-world.bindings; binding != [2]uint32{0, 0} {
		t.Fatalf("unbound to %v", binding)
	}
	// off exits the carve waits again
	if err := iface.SetCarved(testDarwinCarve("203.0.113.53", "198.51.100.53")); err != nil {
		t.Fatal(err)
	}
	if calls := world.kernel.take(); 0 < len(calls) {
		t.Fatalf("off exits again: %v", calls)
	}
}

// A default route that moves takes the host routes with it: to a new gateway on the same interface with no new
// binding, and to another interface's route with one, the old route off and the new one on at the sync's SetExits.
func TestTunDarwinCarvedHostRoutesFollowTheDefaultRoute(t *testing.T) {
	world := newTestDarwinWorld(t)
	world.kernel.table = append(world.kernel.table, testDarwinHostTable()...)
	iface := world.open(t)
	if err := iface.SetCarved(testDarwinCarve("203.0.113.53")); err != nil {
		t.Fatal(err)
	}
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	<-world.bindings
	<-world.kicks
	world.kernel.take()
	isDefault := func(held urTunDarwinRoute) bool {
		return held.dst.Bits() == 0 && held.flags&unix.RTF_IFSCOPE == 0
	}
	// another gateway on the same link
	world.kernel.replaceRoutes(isDefault, urTunDarwinRoute{dst: netip.MustParsePrefix("0.0.0.0/0"), index: 4,
		gateway: netip.MustParseAddr("192.0.2.254"), flags: unix.RTF_UP | unix.RTF_GATEWAY})
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	want := []string{"delete host route 203.0.113.53 by 192.0.2.1 on 4", "add host route 203.0.113.53 by 192.0.2.254 on 4"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("a new gateway: %v", calls)
	}
	if 0 < len(world.bindings) || 0 < len(world.kicks) {
		t.Fatal("bound again on the same interface")
	}
	if err := iface.SetCarved(testDarwinCarve("203.0.113.53")); err != nil || 0 < len(world.kernel.take()) {
		t.Fatalf("the carve after the move: %v", err)
	}
	// the unscoped default route goes: the scoped one, on another interface, is the host's
	world.kernel.replaceRoutes(isDefault)
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	if binding := <-world.bindings; binding != [2]uint32{5, 5} {
		t.Fatalf("bound again to %v", binding)
	}
	<-world.kicks
	want = []string{"delete host route 203.0.113.53 by 192.0.2.254 on 4", "add host route 203.0.113.53 by 198.51.100.1 on 5"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("another interface: %v", calls)
	}
	// a default route that names no gateway: the host route goes by its interface alone
	world.kernel.replaceRoutes(func(held urTunDarwinRoute) bool { return held.dst.Bits() == 0 },
		urTunDarwinRoute{dst: netip.MustParsePrefix("0.0.0.0/0"), index: 7, flags: unix.RTF_UP})
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	want = []string{"delete host route 203.0.113.53 by 198.51.100.1 on 5", "add host route 203.0.113.53 by the link on 7"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("a default route with no gateway: %v", calls)
	}
}

// An interface down and up again: the kernel deletes the routes by its address then (xnu's rip_ctlinput, PRC_IFDOWN), the
// carved resolver's among them, and with the same default route back a sync puts it on again (tun_host_routes_test.go's
// root cause, through the interface). A
// cached route to the same address, by the same gateway, is no host route.
func TestTunDarwinNetworkThatCameBackGetsItsHostRouteAgain(t *testing.T) {
	world := newTestDarwinWorld(t)
	world.kernel.table = append(world.kernel.table, testDarwinHostTable()...)
	iface := world.open(t)
	if err := iface.SetCarved(testDarwinCarve("203.0.113.53")); err != nil {
		t.Fatal(err)
	}
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	isHostRoute := func(held urTunDarwinRoute) bool { return held.flags == testDarwinHostRouteFlags }
	cached := urTunDarwinRoute{dst: netip.MustParsePrefix("203.0.113.53/32"), index: 4, gateway: netip.MustParseAddr("192.0.2.1"),
		flags: unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_HOST | unix.RTF_WASCLONED}
	want := []string{"add host route 203.0.113.53 by 192.0.2.1 on 4"}
	for name, sync := range map[string]func() error{
		"SetExits":  func() error { _, err := iface.SetExits(true); return err },
		"SetCarved": func() error { return iface.SetCarved(testDarwinCarve("203.0.113.53")) },
	} {
		world.kernel.replaceRoutes(isHostRoute, cached)
		world.kernel.take()
		if err := sync(); err != nil {
			t.Fatal(err)
		}
		if calls := world.kernel.take(); !slices.Equal(calls, want) {
			t.Errorf("%s: %v", name, calls)
		}
		if err := sync(); err != nil || 0 < len(world.kernel.take()) {
			t.Errorf("%s again wrote what is there: %v", name, err)
		}
	}
	if err := iface.Close(); err != nil {
		t.Fatal(err)
	}
	if table, _ := world.kernel.Routes(); slices.ContainsFunc(table, isHostRoute) {
		t.Fatalf("left on: %v", table)
	}
}

// What the host refuses of a host route: one whose address another route holds by the time it is written is left to
// that route and never removed; one the kernel refuses is counted, with no address in the words, and tried again at
// the next SetCarved; one that will not come off is kept and tried again; and exits another program's part holds
// leave no host route on.
func TestTunDarwinCarvedHostRoutesHoldWhatTheHostRefuses(t *testing.T) {
	world := newTestDarwinWorld(t)
	world.kernel.table = append(world.kernel.table, testDarwinHostTable()...)
	iface := world.open(t)
	world.kernel.take()
	first := netip.MustParseAddr("203.0.113.53")
	second := netip.MustParseAddr("203.0.113.54")
	world.kernel.hostAddErrs[first] = unix.EEXIST
	world.kernel.hostAddErrs[second] = unix.ENETUNREACH
	if err := iface.SetCarved(testDarwinCarve(first.String(), second.String())); err != nil {
		t.Fatal(err)
	}
	// SetExits refuses nothing for a host route
	if defaultRoute, err := iface.SetExits(true); err != nil || !defaultRoute {
		t.Fatalf("exits: %v %v", defaultRoute, err)
	}
	world.kernel.take()
	err := iface.SetCarved(testDarwinCarve(first.String(), second.String()))
	if err == nil || strings.Contains(err.Error(), "203.0.113") ||
		!strings.Contains(err.Error(), "1 host routes of carved addresses did not go on") {
		t.Fatalf("a refused host route: %v", err)
	}
	if calls := world.kernel.take(); 0 < len(calls) {
		t.Fatalf("refused: %v", calls)
	}
	// the kernel takes it at the next call
	delete(world.kernel.hostAddErrs, second)
	if err := iface.SetCarved(testDarwinCarve(first.String(), second.String())); err != nil {
		t.Fatal(err)
	}
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"add host route 203.0.113.54 by 192.0.2.1 on 4"}) {
		t.Fatalf("tried again: %v", calls)
	}
	// one that will not come off stays this interface's, and goes at the next call
	world.kernel.hostDeleteErrs[second] = unix.ENOBUFS
	err = iface.SetCarved(testDarwinCarve())
	if err == nil || strings.Contains(err.Error(), "203.0.113") ||
		!strings.Contains(err.Error(), "1 host routes of addresses no longer carved did not come off") {
		t.Fatalf("a host route that would not come off: %v", err)
	}
	delete(world.kernel.hostDeleteErrs, second)
	if err := iface.SetCarved(testDarwinCarve()); err != nil {
		t.Fatal(err)
	}
	// the one another's route held was never this interface's to remove
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"delete host route 203.0.113.54 by 192.0.2.1 on 4"}) {
		t.Fatalf("removed: %v", calls)
	}
	if _, err := iface.SetExits(false); err != nil {
		t.Fatal(err)
	}
	world.kernel.take()
	// a part another program holds: the host routes that went on before the parts come off with the partial set
	delete(world.kernel.hostAddErrs, first)
	parts := urTunDarwinExitsParts()
	world.kernel.addErrs[parts[1]] = unix.EEXIST
	if err := iface.SetCarved(testDarwinCarve(first.String())); err != nil {
		t.Fatal(err)
	}
	if defaultRoute, err := iface.SetExits(true); defaultRoute || !errors.Is(err, errUrTunExitsHalfInUse) {
		t.Fatalf("a held part: %v %v", defaultRoute, err)
	}
	want := []string{"add host route 203.0.113.53 by 192.0.2.1 on 4", "add route " + parts[0].String(),
		"delete route " + parts[0].String(), "delete host route 203.0.113.53 by 192.0.2.1 on 4"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("a held part: %v", calls)
	}
}

// Close takes the carved addresses' host routes off with the exits, after the parts, and a closed interface takes
// no carve.
func TestTunDarwinCloseRemovesTheCarvedHostRoutes(t *testing.T) {
	world := newTestDarwinWorld(t)
	world.kernel.table = append(world.kernel.table, testDarwinHostTable()...)
	iface := world.open(t)
	iface.SetRoutes([]netip.Prefix{netip.MustParsePrefix("100.70.1.2/32")})
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	if err := iface.SetCarved(testDarwinCarve("203.0.113.53", "198.51.100.53")); err != nil {
		t.Fatal(err)
	}
	world.kernel.take()
	if err := iface.Close(); err != nil {
		t.Fatal(err)
	}
	want := append(testDarwinPartsCalls("delete"), "delete host route 198.51.100.53 by 192.0.2.1 on 4",
		"delete host route 203.0.113.53 by 192.0.2.1 on 4", "delete route 100.70.1.2/32")
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("close: %v", calls)
	}
	if err := iface.SetCarved(testDarwinCarve("203.0.113.53")); !errors.Is(err, errUrTunClosed) {
		t.Fatalf("after close: %v", err)
	}
	for _, held := range world.kernel.table {
		if held.flags == testDarwinHostRouteFlags {
			t.Fatalf("a host route stayed: %+v", held)
		}
	}
}

// A part that will not come off at close goes with the device, so the host routes that waited on it come off once the
// device is closed: none outlives the tun.
func TestTunDarwinCloseRemovesTheCarvedHostRoutesOfAHeldPart(t *testing.T) {
	world := newTestDarwinWorld(t)
	world.kernel.table = append(world.kernel.table, testDarwinHostTable()...)
	iface := world.open(t)
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	if err := iface.SetCarved(testDarwinCarve("203.0.113.53")); err != nil {
		t.Fatal(err)
	}
	parts := urTunDarwinExitsParts()
	world.kernel.deleteErrs = map[netip.Prefix]error{parts[1]: unix.ENOBUFS}
	// leaving exits keeps the host route while an IPv4 part is still on
	world.kernel.take()
	if defaultRoute, err := iface.SetExits(false); err == nil || !defaultRoute {
		t.Fatalf("a part that stays: %v %v", defaultRoute, err)
	}
	want := slices.Delete(testDarwinPartsCalls("delete"), 1, 2)
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("a part that stays: %v", calls)
	}
	if err := iface.Close(); err == nil {
		t.Fatal("close answered nothing of the part that would not come off")
	}
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"delete host route 203.0.113.53 by 192.0.2.1 on 4"}) {
		t.Fatalf("close: %v", calls)
	}
	for _, held := range world.kernel.table {
		if held.flags == testDarwinHostRouteFlags {
			t.Fatalf("a host route stayed: %+v", held)
		}
	}
}

// Which routes of the table reach a carved address: a scoped route, a cached entry and a route through the tun do
// not, so the address takes a host route; a route of the tun's own inside which it lies leaves it to the bridge; and
// with no default route but the tun's, nothing goes on.
func TestTunDarwinCarvedHostRoutesReadTheTable(t *testing.T) {
	address := netip.MustParseAddr("203.0.113.53")
	gateway := netip.MustParseAddr("192.0.2.1")
	defaultRoute := urTunDarwinRoute{dst: netip.MustParsePrefix("0.0.0.0/0"), index: 4, gateway: gateway,
		flags: unix.RTF_UP | unix.RTF_GATEWAY}
	want := []urTunHostRoute{{address: address, gateway: gateway, link: 4}}
	inside := netip.MustParsePrefix("203.0.113.0/24")
	for name, held := range map[string]urTunDarwinRoute{
		"a scoped route":          {dst: inside, index: 6, flags: unix.RTF_UP | unix.RTF_IFSCOPE},
		"a cached entry":          {dst: netip.PrefixFrom(address, 32), index: 6, flags: unix.RTF_UP | unix.RTF_HOST | unix.RTF_LLINFO},
		"a route through the tun": {dst: inside, index: 99, flags: unix.RTF_UP},
		"a route that is down":    {dst: inside, index: 6},
		"IPv6's default route":    {dst: netip.MustParsePrefix("::/0"), index: 6, flags: unix.RTF_UP},
	} {
		table := []urTunDarwinRoute{defaultRoute, held}
		if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 99, nil, nil); !slices.Equal(hostRoutes, want) {
			t.Errorf("%s: %v", name, hostRoutes)
		}
	}
	table := []urTunDarwinRoute{defaultRoute, {dst: inside, index: 6, flags: unix.RTF_UP}}
	if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 99, nil, nil); 0 < len(hostRoutes) {
		t.Errorf("a route of the host's own: %v", hostRoutes)
	}
	// another program's host route at the address is the host's way to it, and this interface's own is not
	table = []urTunDarwinRoute{defaultRoute, {dst: netip.PrefixFrom(address, 32), index: 4, gateway: gateway, flags: testDarwinHostRouteFlags}}
	if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 99, nil, nil); 0 < len(hostRoutes) {
		t.Errorf("another's host route: %v", hostRoutes)
	}
	if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 99, nil, want); !slices.Equal(hostRoutes, want) {
		t.Errorf("its own host route: %v", hostRoutes)
	}
	table = []urTunDarwinRoute{defaultRoute}
	if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 99, []netip.Prefix{inside}, nil); 0 < len(hostRoutes) {
		t.Errorf("inside a route of the tun's own: %v", hostRoutes)
	}
	if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 4, nil, nil); 0 < len(hostRoutes) {
		t.Errorf("no default route but the tun's: %v", hostRoutes)
	}
}

// A host route's message: a host route by the gateway, static, with the interface named, which the dump's parse reads
// back with its gateway; and with no gateway, the interface's link address in the gateway's place.
func TestTunDarwinHostRouteMessagesReadBack(t *testing.T) {
	address := netip.MustParseAddr("203.0.113.53")
	gateway := netip.MustParseAddr("192.0.2.1")
	for _, messageType := range []int{unix.RTM_ADD, unix.RTM_DELETE} {
		wire, err := urTunDarwinHostRouteMessage(messageType, 4, address, gateway, 7, 9).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		messages, err := route.ParseRIB(route.RIBTypeRoute, wire)
		if err != nil || len(messages) != 1 {
			t.Fatalf("%d messages, %v", len(messages), err)
		}
		parsed, ok := messages[0].(*route.RouteMessage)
		if !ok || parsed.Type != messageType || parsed.Index != 4 || parsed.Seq != 9 ||
			parsed.Flags != unix.RTF_UP|unix.RTF_STATIC|unix.RTF_HOST|unix.RTF_GATEWAY {
			t.Fatalf("%+v", messages[0])
		}
		held, ok := urTunDarwinParseRoute(parsed)
		if !ok || held.dst != netip.PrefixFrom(address, 32) || held.index != 4 || held.gateway != gateway {
			t.Fatalf("read back as %+v", held)
		}
		if link, ok := parsed.Addrs[unix.RTAX_IFP].(*route.LinkAddr); !ok || link.Index != 4 {
			t.Fatalf("the interface: %+v", parsed.Addrs[unix.RTAX_IFP])
		}
		if parsed.Addrs[unix.RTAX_NETMASK] != nil {
			t.Fatalf("a host route with a mask: %+v", parsed.Addrs[unix.RTAX_NETMASK])
		}
	}
	wire, err := urTunDarwinHostRouteMessage(unix.RTM_ADD, 7, address, netip.Addr{}, 7, 9).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, wire)
	if err != nil || len(messages) != 1 {
		t.Fatalf("%d messages, %v", len(messages), err)
	}
	parsed := messages[0].(*route.RouteMessage)
	if link, ok := parsed.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr); !ok || link.Index != 7 ||
		parsed.Flags&unix.RTF_GATEWAY != 0 || parsed.Flags&unix.RTF_HOST == 0 {
		t.Fatalf("no gateway: %+v", parsed)
	}
}

// The IPv6 routes of the host testDarwinHostTable holds, whose IPv6 default route leaves by IPv4's interface, index 4,
// by a link-local router as a router advertisement leaves it: its prefix on link, its own address, the link-local
// prefix scoped to the interface, and loopback's.
func testDarwinIpv6HostTable() []urTunDarwinRoute {
	return []urTunDarwinRoute{
		{dst: netip.MustParsePrefix("::/0"), index: 4, gateway: netip.MustParseAddr("fe80::1"), flags: unix.RTF_UP | unix.RTF_GATEWAY},
		{dst: netip.MustParsePrefix("2001:db8::/64"), index: 4, flags: unix.RTF_UP | unix.RTF_CLONING},
		{dst: netip.MustParsePrefix("2001:db8::10/128"), index: 1, flags: unix.RTF_UP | unix.RTF_HOST | unix.RTF_LOCAL},
		{dst: netip.MustParsePrefix("fe80::/64"), index: 4, flags: unix.RTF_UP | unix.RTF_CLONING | unix.RTF_IFSCOPE},
		{dst: netip.MustParsePrefix("::1/128"), index: 1, flags: unix.RTF_UP | unix.RTF_HOST},
	}
}

// A dual-stack world: testDarwinHostTable's host with testDarwinIpv6HostTable's IPv6 routes.
func newTestDarwinDualWorld(t *testing.T) *testDarwinWorld {
	t.Helper()
	world := newTestDarwinWorld(t)
	world.kernel.table = append(world.kernel.table, testDarwinHostTable()...)
	world.kernel.table = append(world.kernel.table, testDarwinIpv6HostTable()...)
	return world
}

// The carve of that host: testDarwinCarve's with ipv4OffLink, a resolver on its IPv6 prefix among them, then its own
// IPv6 address, its link-local router and IPv6's loopback, and the IPv6 resolvers beyond its links ipv6OffLink names.
func testDarwinDualCarve(ipv4OffLink string, ipv6OffLink ...string) []netip.Addr {
	carve := append(testDarwinCarve(ipv4OffLink), netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("::1"))
	for _, address := range ipv6OffLink {
		carve = append(carve, netip.MustParseAddr(address))
	}
	return carve
}

// Under exits an IPv6 address of the carve the host reaches only by its IPv6 default route, an off-link resolver,
// takes a host route by that route's link-local gateway and interface beside IPv4's, before the parts go on (QD-971);
// the host's own IPv6 address, its router, a resolver on its prefix and loopback take none. Off exits the carve waits.
// A sync that changed nothing writes nothing; a carve that changes adds and removes them, IPv4's left as they are; a
// route of the host's own that comes to hold one takes its host route off; and leaving exits takes both families' off
// after the parts and before the binding.
func TestTunDarwinCarvedIpv6HostRoutesFollowTheCarve(t *testing.T) {
	world := newTestDarwinDualWorld(t)
	iface := world.open(t)
	world.kernel.take()
	if err := iface.SetCarved(testDarwinDualCarve("203.0.113.53", "2001:db8:ffff::53")); err != nil {
		t.Fatal(err)
	}
	if calls := world.kernel.take(); 0 < len(calls) {
		t.Fatalf("off exits: %v", calls)
	}
	if defaultRoute, err := iface.SetExits(true); err != nil || !defaultRoute {
		t.Fatalf("exits: %v %v", defaultRoute, err)
	}
	want := append([]string{"add host route 203.0.113.53 by 192.0.2.1 on 4", "add host route 2001:db8:ffff::53 by fe80::1 on 4"},
		testDarwinPartsCalls("add")...)
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("exits: %v", calls)
	}
	if binding := <-world.bindings; binding != [2]uint32{4, 4} {
		t.Fatalf("bound to %v", binding)
	}
	<-world.kicks
	// the parts of both families read in the table from here, through the tun
	parts := []urTunDarwinRoute{}
	for _, part := range append(urTunDarwinExitsParts(), urTunDarwinExitsIpv6Parts()...) {
		parts = append(parts, urTunDarwinRoute{dst: part, index: 99, flags: unix.RTF_UP | unix.RTF_STATIC})
	}
	world.kernel.replaceRoutes(func(held urTunDarwinRoute) bool { return false }, parts...)
	// a sync with nothing changed
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	if err := iface.SetCarved(testDarwinDualCarve("203.0.113.53", "2001:db8:ffff::53")); err != nil {
		t.Fatal(err)
	}
	if calls := world.kernel.take(); 0 < len(calls) || 0 < len(world.bindings) || 0 < len(world.kicks) {
		t.Fatalf("nothing changed: %v", calls)
	}
	// the carve changes: one IPv6 resolver leaves it and another joins
	if err := iface.SetCarved(testDarwinDualCarve("203.0.113.53", "2001:db8:ffff::54")); err != nil {
		t.Fatal(err)
	}
	want = []string{"delete host route 2001:db8:ffff::53 by fe80::1 on 4", "add host route 2001:db8:ffff::54 by fe80::1 on 4"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("a changed carve: %v", calls)
	}
	// a route of the host's own comes to hold the address: its host route would move it off that link
	world.kernel.replaceRoutes(func(held urTunDarwinRoute) bool { return false },
		urTunDarwinRoute{dst: netip.MustParsePrefix("2001:db8:ffff::/64"), index: 6, flags: unix.RTF_UP | unix.RTF_CLONING})
	if err := iface.SetCarved(testDarwinDualCarve("203.0.113.53", "2001:db8:ffff::54", "2001:db8:fffe::53")); err != nil {
		t.Fatal(err)
	}
	want = []string{"delete host route 2001:db8:ffff::54 by fe80::1 on 4", "add host route 2001:db8:fffe::53 by fe80::1 on 4"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("an address a route came to hold: %v", calls)
	}
	defaultRoute, err := iface.SetExits(false)
	if err != nil || defaultRoute {
		t.Fatalf("off: %v %v", defaultRoute, err)
	}
	want = append(testDarwinPartsCalls("delete"), "delete host route 203.0.113.53 by 192.0.2.1 on 4",
		"delete host route 2001:db8:fffe::53 by fe80::1 on 4")
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("off: %v", calls)
	}
	if binding := <-world.bindings; binding != [2]uint32{0, 0} {
		t.Fatalf("unbound to %v", binding)
	}
	// off exits the carve waits again
	if err := iface.SetCarved(testDarwinDualCarve("203.0.113.53", "2001:db8:ffff::53")); err != nil {
		t.Fatal(err)
	}
	if calls := world.kernel.take(); 0 < len(calls) {
		t.Fatalf("off exits again: %v", calls)
	}
}

// IPv6's default route that moves takes IPv6's host routes with it (QD-971): to another router on the same link with no
// new binding, and to another interface's route, bound again. Where the host's IPv6 default route goes, IPv6's host
// routes come off while IPv4's stay; one that comes back puts them on again; and one that names no gateway takes them
// by its interface alone.
func TestTunDarwinCarvedIpv6HostRoutesFollowTheIpv6DefaultRoute(t *testing.T) {
	world := newTestDarwinDualWorld(t)
	iface := world.open(t)
	if err := iface.SetCarved(testDarwinDualCarve("203.0.113.53", "2001:db8:ffff::53")); err != nil {
		t.Fatal(err)
	}
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	<-world.bindings
	<-world.kicks
	world.kernel.take()
	isIpv6Default := func(held urTunDarwinRoute) bool {
		return held.dst == netip.MustParsePrefix("::/0")
	}
	ipv6Default := func(index int, gateway string) urTunDarwinRoute {
		held := urTunDarwinRoute{dst: netip.MustParsePrefix("::/0"), index: index, flags: unix.RTF_UP}
		if gateway != "" {
			held.gateway = netip.MustParseAddr(gateway)
			held.flags |= unix.RTF_GATEWAY
		}
		return held
	}
	// another router on the same link
	world.kernel.replaceRoutes(isIpv6Default, ipv6Default(4, "fe80::2"))
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	want := []string{"delete host route 2001:db8:ffff::53 by fe80::1 on 4", "add host route 2001:db8:ffff::53 by fe80::2 on 4"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("another router: %v", calls)
	}
	if 0 < len(world.bindings) || 0 < len(world.kicks) {
		t.Fatal("bound again on the same interface")
	}
	// IPv6's default route moves to another interface: the transport's IPv6 binding follows it
	world.kernel.replaceRoutes(isIpv6Default, ipv6Default(6, "fe80::6"))
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	if binding := <-world.bindings; binding != [2]uint32{4, 6} {
		t.Fatalf("bound again to %v", binding)
	}
	<-world.kicks
	want = []string{"delete host route 2001:db8:ffff::53 by fe80::2 on 4", "add host route 2001:db8:ffff::53 by fe80::6 on 6"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("another interface: %v", calls)
	}
	// IPv6's default route goes: IPv6's host route comes off and IPv4's stays
	world.kernel.replaceRoutes(isIpv6Default)
	if defaultRoute, err := iface.SetExits(true); err != nil || !defaultRoute {
		t.Fatalf("no IPv6 default route: %v %v", defaultRoute, err)
	}
	if binding := <-world.bindings; binding != [2]uint32{4, 4} {
		t.Fatalf("bound with no IPv6 default route to %v", binding)
	}
	<-world.kicks
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"delete host route 2001:db8:ffff::53 by fe80::6 on 6"}) {
		t.Fatalf("no IPv6 default route: %v", calls)
	}
	if !slices.Equal(iface.hostRoutes, []urTunHostRoute{{address: netip.MustParseAddr("203.0.113.53"),
		gateway: netip.MustParseAddr("192.0.2.1"), link: 4}}) {
		t.Fatalf("no IPv6 default route: host routes %v", iface.hostRoutes)
	}
	// it comes back
	world.kernel.replaceRoutes(isIpv6Default, ipv6Default(4, "fe80::1"))
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"add host route 2001:db8:ffff::53 by fe80::1 on 4"}) {
		t.Fatalf("IPv6's default route back: %v", calls)
	}
	// one that names no gateway, as a point-to-point link's does: by its interface alone
	world.kernel.replaceRoutes(isIpv6Default, ipv6Default(4, ""))
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	want = []string{"delete host route 2001:db8:ffff::53 by fe80::1 on 4", "add host route 2001:db8:ffff::53 by the link on 4"}
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("an IPv6 default route with no gateway: %v", calls)
	}
}

// Each family's host routes stand by that family's parts (QD-971): an IPv6 part that will not come off keeps IPv6's
// host routes on, still following the carve, while IPv4's come off with IPv4's parts; an IPv6 one the kernel refuses
// is counted with no address in the words and tried again; and once the device is closed, which takes the stuck part
// with it, they come off: none outlives the tun.
func TestTunDarwinCarvedIpv6HostRoutesStandByIpv6sParts(t *testing.T) {
	world := newTestDarwinDualWorld(t)
	iface := world.open(t)
	if err := iface.SetCarved(testDarwinDualCarve("203.0.113.53", "2001:db8:ffff::53")); err != nil {
		t.Fatal(err)
	}
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	world.kernel.deleteErrs = map[netip.Prefix]error{urTunDarwinExitsIpv6Parts()[1]: unix.ENOBUFS}
	world.kernel.take()
	if defaultRoute, err := iface.SetExits(false); err == nil || !defaultRoute {
		t.Fatalf("an IPv6 part that stays: %v %v", defaultRoute, err)
	}
	want := append(slices.Delete(testDarwinPartsCalls("delete"), testDarwinIpv4PartCount+1, testDarwinIpv4PartCount+2),
		"delete host route 203.0.113.53 by 192.0.2.1 on 4")
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("an IPv6 part that stays: %v", calls)
	}
	// IPv6's follow the carve while its part stands, IPv4's waiting; one the kernel refuses is counted and tried again
	moved := netip.MustParseAddr("2001:db8:ffff::54")
	world.kernel.hostAddErrs[moved] = unix.ENETUNREACH
	err := iface.SetCarved(testDarwinDualCarve("203.0.113.53", moved.String()))
	if err == nil || strings.Contains(err.Error(), "2001:db8") ||
		!strings.Contains(err.Error(), "1 host routes of carved addresses did not go on") {
		t.Fatalf("a refused IPv6 host route: %v", err)
	}
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"delete host route 2001:db8:ffff::53 by fe80::1 on 4"}) {
		t.Fatalf("the carve with IPv6's part alone: %v", calls)
	}
	delete(world.kernel.hostAddErrs, moved)
	if err := iface.SetCarved(testDarwinDualCarve("203.0.113.53", moved.String())); err != nil {
		t.Fatal(err)
	}
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"add host route 2001:db8:ffff::54 by fe80::1 on 4"}) {
		t.Fatalf("tried again: %v", calls)
	}
	// the close takes the device and the stuck part with it, then IPv6's host route
	if err := iface.Close(); err == nil {
		t.Fatal("close answered nothing of the part that would not come off")
	}
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"delete host route 2001:db8:ffff::54 by fe80::1 on 4"}) {
		t.Fatalf("close: %v", calls)
	}
	for _, held := range world.kernel.table {
		if held.flags == testDarwinHostRouteFlags {
			t.Fatalf("a host route stayed: %+v", held)
		}
	}
}

// Close takes both families' host routes off with the exits, after the parts.
func TestTunDarwinCloseRemovesTheCarvedIpv6HostRoutes(t *testing.T) {
	world := newTestDarwinDualWorld(t)
	iface := world.open(t)
	if _, err := iface.SetExits(true); err != nil {
		t.Fatal(err)
	}
	if err := iface.SetCarved(testDarwinDualCarve("203.0.113.53", "2001:db8:ffff::53", "2001:db8:fffe::53")); err != nil {
		t.Fatal(err)
	}
	world.kernel.take()
	if err := iface.Close(); err != nil {
		t.Fatal(err)
	}
	want := append(testDarwinPartsCalls("delete"), "delete host route 203.0.113.53 by 192.0.2.1 on 4",
		"delete host route 2001:db8:fffe::53 by fe80::1 on 4", "delete host route 2001:db8:ffff::53 by fe80::1 on 4")
	if calls := world.kernel.take(); !slices.Equal(calls, want) {
		t.Fatalf("close: %v", calls)
	}
	for _, held := range world.kernel.table {
		if held.flags == testDarwinHostRouteFlags {
			t.Fatalf("a host route stayed: %+v", held)
		}
	}
}

// Which routes of the table reach a carved IPv6 address (QD-971): a scoped route, a cached entry, a route through the
// tun, a route that is down and IPv4's default route do not, so the address takes a host route by the IPv6 default
// route; a route of the host's own does; with IPv4's default route alone it takes none; a host whose one IPv6 default
// route is scoped, a secondary interface's, takes that one's; and one whose gateway is another family's takes it by
// its interface alone.
func TestTunDarwinCarvedIpv6HostRoutesReadTheTable(t *testing.T) {
	address := netip.MustParseAddr("2001:db8:ffff::53")
	gateway := netip.MustParseAddr("fe80::1")
	ipv6Default := urTunDarwinRoute{dst: netip.MustParsePrefix("::/0"), index: 4, gateway: gateway,
		flags: unix.RTF_UP | unix.RTF_GATEWAY}
	want := []urTunHostRoute{{address: address, gateway: gateway, link: 4}}
	inside := netip.MustParsePrefix("2001:db8:ffff::/64")
	for name, held := range map[string]urTunDarwinRoute{
		"a scoped route": {dst: inside, index: 6, flags: unix.RTF_UP | unix.RTF_IFSCOPE},
		"a cached entry": {dst: netip.PrefixFrom(address, 128), index: 6,
			flags: unix.RTF_UP | unix.RTF_HOST | unix.RTF_LLINFO | unix.RTF_WASCLONED},
		"a route through the tun": {dst: inside, index: 99, flags: unix.RTF_UP},
		"a route that is down":    {dst: inside, index: 6},
		"IPv4's default route": {dst: netip.MustParsePrefix("0.0.0.0/0"), index: 6, gateway: netip.MustParseAddr("192.0.2.1"),
			flags: unix.RTF_UP | unix.RTF_GATEWAY},
	} {
		table := []urTunDarwinRoute{ipv6Default, held}
		if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 99, nil, nil); !slices.Equal(hostRoutes, want) {
			t.Errorf("%s: %v", name, hostRoutes)
		}
	}
	table := []urTunDarwinRoute{ipv6Default, {dst: inside, index: 6, flags: unix.RTF_UP | unix.RTF_CLONING}}
	if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 99, nil, nil); 0 < len(hostRoutes) {
		t.Errorf("a route of the host's own: %v", hostRoutes)
	}
	table = []urTunDarwinRoute{{dst: netip.MustParsePrefix("0.0.0.0/0"), index: 4, gateway: netip.MustParseAddr("192.0.2.1"),
		flags: unix.RTF_UP | unix.RTF_GATEWAY}}
	if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 99, nil, nil); 0 < len(hostRoutes) {
		t.Errorf("no IPv6 default route: %v", hostRoutes)
	}
	scoped := urTunDarwinRoute{dst: netip.MustParsePrefix("::/0"), index: 5, gateway: netip.MustParseAddr("fe80::5"),
		flags: unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_IFSCOPE}
	if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, []urTunDarwinRoute{scoped}, 99, nil, nil); !slices.Equal(hostRoutes,
		[]urTunHostRoute{{address: address, gateway: netip.MustParseAddr("fe80::5"), link: 5}}) {
		t.Errorf("a scoped IPv6 default route alone: %v", hostRoutes)
	}
	odd := urTunDarwinRoute{dst: netip.MustParsePrefix("::/0"), index: 4, gateway: netip.MustParseAddr("192.0.2.1"),
		flags: unix.RTF_UP | unix.RTF_GATEWAY}
	if hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, []urTunDarwinRoute{odd}, 99, nil, nil); !slices.Equal(hostRoutes,
		[]urTunHostRoute{{address: address, link: 4}}) {
		t.Errorf("a gateway of another family: %v", hostRoutes)
	}
}

// An IPv6 host route's message: by a link-local gateway, which carries the interface as its scope embedded in the
// address as the kernel keeps it and no sin6_scope_id, static, with the interface named, which the dump's parse reads
// back as the gateway, the scope as its zone; a global gateway carries no scope; and with no gateway, or one of
// IPv4's, the interface's link address is the gateway, a /128 with no mask.
func TestTunDarwinIpv6HostRouteMessagesReadBack(t *testing.T) {
	address := netip.MustParseAddr("2001:db8:ffff::53")
	gateway := netip.MustParseAddr("fe80::1")
	for _, messageType := range []int{unix.RTM_ADD, unix.RTM_DELETE} {
		message := urTunDarwinHostRouteMessage(messageType, 4, address, gateway, 7, 9)
		written, ok := message.Addrs[unix.RTAX_GATEWAY].(*route.Inet6Addr)
		if !ok || written.ZoneID != 0 || written.IP[2] != 0 || written.IP[3] != 4 {
			t.Fatalf("the gateway as written: %+v", message.Addrs[unix.RTAX_GATEWAY])
		}
		wire, err := message.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		messages, err := route.ParseRIB(route.RIBTypeRoute, wire)
		if err != nil || len(messages) != 1 {
			t.Fatalf("%d messages, %v", len(messages), err)
		}
		parsed, ok := messages[0].(*route.RouteMessage)
		if !ok || parsed.Type != messageType || parsed.Index != 4 || parsed.Seq != 9 ||
			parsed.Flags != unix.RTF_UP|unix.RTF_STATIC|unix.RTF_HOST|unix.RTF_GATEWAY {
			t.Fatalf("%+v", messages[0])
		}
		held, ok := urTunDarwinParseRoute(parsed)
		if !ok || held.dst != netip.PrefixFrom(address, 128) || held.index != 4 || held.gateway != gateway {
			t.Fatalf("read back as %+v", held)
		}
		if hop, ok := parsed.Addrs[unix.RTAX_GATEWAY].(*route.Inet6Addr); !ok || hop.ZoneID != 4 {
			t.Fatalf("the gateway's scope read back: %+v", parsed.Addrs[unix.RTAX_GATEWAY])
		}
		if link, ok := parsed.Addrs[unix.RTAX_IFP].(*route.LinkAddr); !ok || link.Index != 4 {
			t.Fatalf("the interface: %+v", parsed.Addrs[unix.RTAX_IFP])
		}
		if parsed.Addrs[unix.RTAX_NETMASK] != nil {
			t.Fatalf("a host route with a mask: %+v", parsed.Addrs[unix.RTAX_NETMASK])
		}
	}
	global := netip.MustParseAddr("2001:db8::1")
	if written, ok := urTunDarwinHostRouteMessage(unix.RTM_ADD, 4, address, global, 7, 9).Addrs[unix.RTAX_GATEWAY].(*route.Inet6Addr); !ok ||
		written.IP != global.As16() || written.ZoneID != 0 {
		t.Fatalf("a global gateway: %+v", written)
	}
	for _, next := range []netip.Addr{{}, netip.MustParseAddr("192.0.2.1")} {
		wire, err := urTunDarwinHostRouteMessage(unix.RTM_ADD, 7, address, next, 7, 9).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		messages, err := route.ParseRIB(route.RIBTypeRoute, wire)
		if err != nil || len(messages) != 1 {
			t.Fatalf("%v: %d messages, %v", next, len(messages), err)
		}
		parsed := messages[0].(*route.RouteMessage)
		if link, ok := parsed.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr); !ok || link.Index != 7 ||
			parsed.Flags&unix.RTF_GATEWAY != 0 || parsed.Flags&unix.RTF_HOST == 0 {
			t.Fatalf("%v: by the link %+v", next, parsed)
		}
		if held, ok := urTunDarwinParseRoute(parsed); !ok || held.dst != netip.PrefixFrom(address, 128) {
			t.Fatalf("%v: read back as %+v", next, held)
		}
	}
}

// The resolver files: one a zone, lowercase, marked as the tun's; another program's file for a zone is left and the
// step names it; a zone the state no longer holds loses its file; a name that is no zone writes nothing; the revert
// takes the tun's own files alone; and the local addresses read the other program's nameserver, not the tun's.
func TestTunDarwinResolverFiles(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "resolver")
	settings := testUrTunSettings()
	log := sidecar.NewNoopLogger()
	resolver := netip.MustParseAddr("100.70.0.53")
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(directory, "taken.example")
	if err := os.WriteFile(foreign, []byte("nameserver 192.0.2.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	step, set := urTunDarwinSetResolver(directory, "ur-test", resolver,
		[]string{"net.example", "Other.Example.", "taken.example", "../etc/passwd"}, settings, log)
	if !set || !strings.Contains(step, filepath.Join(urTunDarwinResolverDirectory, "taken.example")) ||
		!strings.Contains(step, "nameserver 100.70.0.53") || strings.Contains(step, "net.example") {
		t.Fatalf("set %v, step %q", set, step)
	}
	for _, zone := range []string{"net.example", "other.example"} {
		content, err := os.ReadFile(filepath.Join(directory, zone))
		if err != nil || string(content) != urTunDarwinResolverMarker("ur-test")+"\nnameserver 100.70.0.53\n" {
			t.Fatalf("%s: %q %v", zone, content, err)
		}
	}
	if content, _ := os.ReadFile(foreign); string(content) != "nameserver 192.0.2.53\n" {
		t.Fatalf("the foreign file reads %q", content)
	}
	if entries, _ := os.ReadDir(directory); len(entries) != 3 {
		t.Fatalf("%d files", len(entries))
	}
	if scoped := urTunDarwinScopedResolvers(directory); !slices.Equal(scoped, []netip.Addr{netip.MustParseAddr("192.0.2.53")}) {
		t.Fatalf("scoped %v", scoped)
	}
	// the state drops a zone: its file goes
	if step, _ := urTunDarwinSetResolver(directory, "ur-test", resolver, []string{"net.example"}, settings, log); step != "" {
		t.Fatalf("step %q", step)
	}
	if _, err := os.Stat(filepath.Join(directory, "other.example")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a dropped zone's file: %v", err)
	}
	// another instance's file is not this tun's to remove
	urTunDarwinSetResolver(directory, "ur-other", resolver, []string{"else.example"}, settings, log)
	urTunDarwinRevertResolver(directory, "ur-test")
	entries, _ := os.ReadDir(directory)
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !slices.Equal(names, []string{"else.example", "taken.example"}) {
		t.Fatalf("after the revert: %v", names)
	}
}

// A daemon that was killed leaves its tun's resolver files. The instance's next daemon removes them as it starts, with no
// tun asked for, so the network's names go back to the host's own resolver; another instance's files and another
// program's stay.
func TestTunDarwinDaemonRemovesAPastTunsResolverFiles(t *testing.T) {
	world := newTestDarwinWorld(t)
	directory := world.system.resolverDirectory
	resolver := netip.MustParseAddr("100.70.0.53")
	name := urTunDeviceName("test", world.system.settings.DeviceNameByteCount)
	for owner, zone := range map[string]string{name: "net.example", "ur-other": "else.example"} {
		if step, set := urTunDarwinSetResolver(directory, owner, resolver, []string{zone}, world.system.settings, world.system.log); step != "" || !set {
			t.Fatalf("%s's file: %q %v", zone, step, set)
		}
	}
	if err := os.WriteFile(filepath.Join(directory, "vpn.example"), []byte("nameserver 192.0.2.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bridges := newUrBridgeDaemon(context.Background(), &urBridgeDaemonArgs{Instance: "test", System: world.system, Settings: world.system.settings})
	t.Cleanup(bridges.close)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	zones := []string{}
	for _, entry := range entries {
		zones = append(zones, entry.Name())
	}
	if !slices.Equal(zones, []string{"else.example", "vpn.example"}) {
		t.Fatalf("the resolver files after a new start: %v", zones)
	}
}

// The local addresses: every interface's but the tun's, lo0's among them, the gateways of routes not through the tun,
// and the resolvers of resolv.conf and of the resolver files no tun wrote, less exclude.
func TestTunDarwinReadsTheLocalAddresses(t *testing.T) {
	world := newTestDarwinWorld(t)
	world.kernel.table = append(world.kernel.table,
		urTunDarwinRoute{dst: netip.MustParsePrefix("10.20.0.0/16"), index: 99, gateway: netip.MustParseAddr("100.70.0.1"), flags: unix.RTF_UP | unix.RTF_GATEWAY})
	if err := os.WriteFile(world.system.resolvConfPath, []byte("nameserver 203.0.113.53\nnameserver 100.70.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	urTunDarwinSetResolver(world.system.resolverDirectory, "ur-test", netip.MustParseAddr("100.70.0.53"),
		[]string{"net.example"}, world.system.settings, world.system.log)
	if err := os.WriteFile(filepath.Join(world.system.resolverDirectory, "vpn.example"), []byte("nameserver 198.51.100.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	addresses, _, err := world.system.LocalAddresses("utun99", nil, []netip.Addr{netip.MustParseAddr("100.70.0.53")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"127.0.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.53", "198.51.100.53"} {
		if !slices.Contains(addresses, netip.MustParseAddr(want)) {
			t.Errorf("no %s in %v", want, addresses)
		}
	}
	for _, unwanted := range []string{"100.70.0.53", "100.70.0.1"} {
		if slices.Contains(addresses, netip.MustParseAddr(unwanted)) {
			t.Errorf("%s in %v", unwanted, addresses)
		}
	}
	if !slices.IsSortedFunc(addresses, netip.Addr.Compare) {
		t.Fatalf("unsorted: %v", addresses)
	}
}

// The same by bridge_local.go's rule, in lo0's range, the one that every Mac has joined: a default route's gateway and a
// resolver stay there, another route's gateway does not. Root's own resolver files count anywhere.
func TestTunDarwinReadsWhereItsNetworkIs(t *testing.T) {
	world := newTestDarwinWorld(t)
	lo0, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	world.kernel.table = []urTunDarwinRoute{
		{dst: netip.MustParsePrefix("0.0.0.0/0"), index: lo0.Index, gateway: netip.MustParseAddr("127.20.0.1")},
		{dst: netip.MustParsePrefix("198.51.100.0/24"), index: lo0.Index, gateway: netip.MustParseAddr("127.20.0.77")},
	}
	if err := os.WriteFile(world.system.resolvConfPath, []byte("nameserver 127.20.0.2\nnameserver 198.18.9.9\nnameserver 127.20.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(world.system.resolverDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(world.system.resolverDirectory, "vpn.example"), []byte("nameserver 198.18.9.8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	addresses, loss, err := world.system.LocalAddresses("utun99", []netip.Prefix{netip.MustParsePrefix("127.20.0.0/16"), netip.MustParsePrefix("198.18.0.0/16")},
		[]netip.Addr{netip.MustParseAddr("127.20.0.53")})
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]bool{"127.0.0.1": true, "127.20.0.1": true, "127.20.0.2": true, "198.18.9.8": true,
		"127.20.0.77": false, "198.18.9.9": false, "127.20.0.53": false} {
		if slices.Contains(addresses, netip.MustParseAddr(text)) != want {
			t.Errorf("%s in %v: not %v", text, addresses, want)
		}
	}
	if loss.router.IsValid() || loss.resolvers != nil {
		t.Errorf("lost %+v", loss)
	}
}

// A router at an address that goes into the tunnel isn't found any more. Only the default route's matters that all programs
// take, so neither another interface's own, nor the tun's. A DNS server there is asked past the tunnel.
func TestTunDarwinTellsALostRouter(t *testing.T) {
	world := newTestDarwinWorld(t)
	taken := netip.MustParseAddr("127.20.0.53")
	if err := os.WriteFile(world.system.resolvConfPath, []byte("nameserver 127.20.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	route := func(to string, index int, flags int) urTunDarwinRoute {
		return urTunDarwinRoute{dst: netip.MustParsePrefix(to), index: index, gateway: taken, flags: flags}
	}
	for _, c := range []struct {
		name  string
		route urTunDarwinRoute
		lost  bool
	}{
		{"the computer's", route("0.0.0.0/0", 4, unix.RTF_UP|unix.RTF_GATEWAY), true},
		{"another interface's own", route("0.0.0.0/0", 5, unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_IFSCOPE), false},
		{"the tun's", route("0.0.0.0/0", 99, unix.RTF_UP|unix.RTF_GATEWAY), false},
		{"another route's", route("198.51.100.0/24", 4, unix.RTF_UP|unix.RTF_GATEWAY), false},
	} {
		world.kernel.table = []urTunDarwinRoute{c.route}
		_, loss, err := world.system.LocalAddresses("utun99", []netip.Prefix{netip.MustParsePrefix("127.20.0.0/16")}, []netip.Addr{taken})
		if err != nil {
			t.Fatal(err)
		}
		if (loss.router == taken) != c.lost || loss.resolvers != nil {
			t.Errorf("%s: lost %+v", c.name, loss)
		}
	}
}

// Another interface's route inside the block is an app's bridge holding it; a neighbor's cached address, a route
// that covers the block from outside and the tun's own are not.
func TestTunDarwinFindsTheBlockRoutedElsewhere(t *testing.T) {
	world := newTestDarwinWorld(t)
	block := netip.MustParsePrefix("100.70.0.0/16")
	world.kernel.table = []urTunDarwinRoute{
		{dst: netip.MustParsePrefix("100.64.0.0/10"), index: 4, flags: unix.RTF_UP},
		{dst: netip.MustParsePrefix("100.70.1.1/32"), index: 4, flags: unix.RTF_UP | unix.RTF_LLINFO | unix.RTF_WASCLONED},
		{dst: netip.MustParsePrefix("100.70.2.0/24"), index: 99, flags: unix.RTF_UP},
	}
	if holder, err := world.system.RoutedElsewhere("utun99", block); err != nil || holder != "" {
		t.Fatalf("held by %q: %v", holder, err)
	}
	world.kernel.table = append(world.kernel.table, urTunDarwinRoute{dst: block, index: 4242, flags: unix.RTF_UP})
	if holder, err := world.system.RoutedElsewhere("utun99", block); err != nil || holder != "index 4242" {
		t.Fatalf("held by %q: %v", holder, err)
	}
}

// The routing socket's watch on this machine: changed at once, and the watch ends with its context.
func TestTunDarwinWatchesTheRoutingSocket(t *testing.T) {
	system := newUrTunDarwinSystem(testUrTunSettings(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changes := make(chan struct{}, 1024)
	done := make(chan error, 1)
	go func() {
		done <- system.WatchLocal(ctx, func() {
			select {
			case changes <- struct{}{}:
			default:
			}
		})
	}()
	select {
	case <-changes:
	case <-time.After(urTestTimeout):
		t.Fatal("no first change")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(urTestTimeout):
		t.Fatal("the watch did not end")
	}
	if !urTunDarwinLocalChange([]byte{0, 0, 0, unix.RTM_NEWADDR}) || urTunDarwinLocalChange([]byte{0, 0, 0, unix.RTM_MISS}) {
		t.Fatal("the change filter")
	}
	routeMessage := func(messageType byte, flags uint32) []byte {
		message := make([]byte, unix.SizeofRtMsghdr)
		message[3] = messageType
		binary.NativeEndian.PutUint32(message[8:12], flags)
		return message
	}
	if !urTunDarwinRouteGone(routeMessage(unix.RTM_DELETE, unix.RTF_STATIC)) || urTunDarwinRouteGone(routeMessage(unix.RTM_ADD, unix.RTF_STATIC)) ||
		urTunDarwinRouteGone(routeMessage(unix.RTM_DELETE, unix.RTF_WASCLONED|unix.RTF_LLINFO)) {
		t.Fatal("the filter for what goes")
	}
}

// A real utun, as root only: the device comes up with the host's overlay address and the bridge's routes, its names'
// file goes in a resolver directory of the test's, and the close takes the routes and the device away.
func TestTunDarwinDeviceCarriesTheBridge(t *testing.T) {
	if os.Getenv("UR_TUN_TEST_DEVICE") != "darwin" || unix.Geteuid() != 0 {
		t.Skip("creates a utun and changes the host's routes: runs only as root with UR_TUN_TEST_DEVICE=darwin")
	}
	settings := testUrTunSettings()
	system := newUrTunDarwinSystem(settings, nil).(*urTunDarwinSystem)
	system.resolverDirectory = t.TempDir()
	tunBridge := newTestTunBridge()
	tun, err := startUrTun(context.Background(), &urTunArgs{
		Name:      "ur-test",
		NetworkId: sidecar.NewId(),
		System:    system,
		Bridge:    tunBridge,
		Links:     &testTunLinks{},
		Settings:  settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	name := tun.status().Device
	if !strings.HasPrefix(name, "utun") {
		t.Fatalf("device %q", name)
	}
	link, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	addresses, _ := link.Addrs()
	if !slices.ContainsFunc(addresses, func(address net.Addr) bool {
		return strings.HasPrefix(address.String(), "100.70.9.9")
	}) {
		t.Fatalf("addresses %v", addresses)
	}
	routes, err := system.kernel.Routes()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range tunBridge.Routes() {
		if !slices.ContainsFunc(routes, func(held urTunDarwinRoute) bool { return held.dst == want && held.index == link.Index }) {
			t.Errorf("no route %s through %s", want, name)
		}
	}
	if _, err := os.Stat(filepath.Join(system.resolverDirectory, "net.example")); err != nil {
		t.Fatal(err)
	}
	tun.close()
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatalf("%s outlived the tun", name)
	}
	routes, _ = system.kernel.Routes()
	if slices.ContainsFunc(routes, func(held urTunDarwinRoute) bool { return held.index == link.Index }) {
		t.Fatal("a route outlived the tun")
	}
}

// On this machine's kernel, as root: a carved address's host route goes on by the host's own default route's gateway
// and interface, reads back in the table that way, and comes off, by the routing socket's messages as the tun writes
// them. The address is documentation's, which no host holds. As a person, the kernel refuses the same message.
func TestTunDarwinDeviceTakesAHostRoute(t *testing.T) {
	kernel := &urTunDarwinSockets{}
	table, err := kernel.Routes()
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr("203.0.113.53")
	hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 0, nil, nil)
	if os.Getenv("UR_TUN_TEST_DEVICE") != "darwin" || unix.Geteuid() != 0 {
		if unix.Geteuid() != 0 && len(hostRoutes) == 1 {
			err := kernel.AddHostRoute(int(hostRoutes[0].link), address, hostRoutes[0].gateway)
			if !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES) {
				t.Fatalf("a person's host route: %v", err)
			}
			t.Logf("a person's host route is refused: %v", err)
		}
		t.Skip("changes the host's routes: runs only as root with UR_TUN_TEST_DEVICE=darwin")
	}
	if len(hostRoutes) != 1 {
		t.Skipf("this host reaches the address by a route of its own, or has no default route: %d host routes", len(hostRoutes))
	}
	hostRoute := hostRoutes[0]
	if err := kernel.AddHostRoute(int(hostRoute.link), address, hostRoute.gateway); err != nil {
		t.Fatal(err)
	}
	removed := false
	t.Cleanup(func() {
		if !removed {
			kernel.DeleteHostRoute(int(hostRoute.link), address, hostRoute.gateway)
		}
	})
	isHostRoute := func(held urTunDarwinRoute) bool {
		return held.dst == netip.PrefixFrom(address, 32) && held.index == int(hostRoute.link) &&
			held.gateway == hostRoute.gateway && held.flags&unix.RTF_HOST != 0 && held.flags&unix.RTF_STATIC != 0
	}
	if table, err = kernel.Routes(); err != nil || !slices.ContainsFunc(table, isHostRoute) {
		t.Fatalf("the host route does not read back: %v", err)
	}
	// its own host route is not the host's way to the address, and another's would be
	if again := urTunDarwinHostRoutes([]netip.Addr{address}, table, 0, nil, hostRoutes); !slices.Equal(again, hostRoutes) {
		t.Fatalf("over its own host route: %d host routes", len(again))
	}
	if other := urTunDarwinHostRoutes([]netip.Addr{address}, table, 0, nil, nil); 0 < len(other) {
		t.Fatalf("over another's host route: %d host routes", len(other))
	}
	if err := kernel.AddHostRoute(int(hostRoute.link), address, hostRoute.gateway); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("a second add: %v", err)
	}
	if err := kernel.DeleteHostRoute(int(hostRoute.link), address, hostRoute.gateway); err != nil {
		t.Fatal(err)
	}
	removed = true
	if err := kernel.DeleteHostRoute(int(hostRoute.link), address, hostRoute.gateway); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("a second delete: %v", err)
	}
	if table, err = kernel.Routes(); err != nil || slices.ContainsFunc(table, isHostRoute) {
		t.Fatalf("the host route stayed: %v", err)
	}
}

// On this machine's kernel, as root: a carved IPv6 address's host route goes on by the host's own IPv6 default route's
// gateway and interface, a link-local gateway's scope embedded as route(8) writes it, reads back in the table that
// way, and comes off (QD-971). The address is documentation's, which no host holds. As a person, the kernel refuses
// the same message. A host with no IPv6 default route takes none, and skips.
func TestTunDarwinDeviceTakesAnIpv6HostRoute(t *testing.T) {
	kernel := &urTunDarwinSockets{}
	table, err := kernel.Routes()
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr("2001:db8:ffff::53")
	hostRoutes := urTunDarwinHostRoutes([]netip.Addr{address}, table, 0, nil, nil)
	if os.Getenv("UR_TUN_TEST_DEVICE") != "darwin" || unix.Geteuid() != 0 {
		if unix.Geteuid() != 0 && len(hostRoutes) == 1 {
			err := kernel.AddHostRoute(int(hostRoutes[0].link), address, hostRoutes[0].gateway)
			if !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES) {
				t.Fatalf("a person's IPv6 host route: %v", err)
			}
			t.Logf("a person's IPv6 host route is refused: %v", err)
		}
		t.Skip("changes the host's routes: runs only as root with UR_TUN_TEST_DEVICE=darwin")
	}
	if len(hostRoutes) != 1 {
		t.Skipf("this host has no IPv6 default route, or reaches the address by a route of its own: %d host routes", len(hostRoutes))
	}
	hostRoute := hostRoutes[0]
	if err := kernel.AddHostRoute(int(hostRoute.link), address, hostRoute.gateway); err != nil {
		t.Fatal(err)
	}
	removed := false
	t.Cleanup(func() {
		if !removed {
			kernel.DeleteHostRoute(int(hostRoute.link), address, hostRoute.gateway)
		}
	})
	isHostRoute := func(held urTunDarwinRoute) bool {
		return held.dst == netip.PrefixFrom(address, 128) && held.index == int(hostRoute.link) &&
			held.gateway == hostRoute.gateway && held.flags&unix.RTF_HOST != 0 && held.flags&unix.RTF_STATIC != 0
	}
	if table, err = kernel.Routes(); err != nil || !slices.ContainsFunc(table, isHostRoute) {
		t.Fatalf("the IPv6 host route does not read back: %v", err)
	}
	if again := urTunDarwinHostRoutes([]netip.Addr{address}, table, 0, nil, hostRoutes); !slices.Equal(again, hostRoutes) {
		t.Fatalf("over its own IPv6 host route: %d host routes", len(again))
	}
	if err := kernel.AddHostRoute(int(hostRoute.link), address, hostRoute.gateway); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("a second add: %v", err)
	}
	if err := kernel.DeleteHostRoute(int(hostRoute.link), address, hostRoute.gateway); err != nil {
		t.Fatal(err)
	}
	removed = true
	if err := kernel.DeleteHostRoute(int(hostRoute.link), address, hostRoute.gateway); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("a second delete: %v", err)
	}
	if table, err = kernel.Routes(); err != nil || slices.ContainsFunc(table, isHostRoute) {
		t.Fatalf("the IPv6 host route stayed: %v", err)
	}
}

// The routing table on this machine, which needs no root to read: loopback's own route is in it, through lo0.
func TestTunDarwinReadsTheRoutingTable(t *testing.T) {
	routes, err := (&urTunDarwinSockets{}).Routes()
	if err != nil {
		t.Fatal(err)
	}
	loopback, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(routes, func(held urTunDarwinRoute) bool {
		return held.index == loopback.Index && held.dst.Contains(netip.MustParseAddr("127.0.0.1"))
	}) {
		t.Fatalf("no loopback route in %d routes", len(routes))
	}
}

// Each ioctl's request names its argument's size in bits 16 to 28 (<sys/ioccom.h>'s IOCPARM_LEN), so each struct the
// device's calls pass is that size: struct ifreq's 32 bytes, struct ifaliasreq's 64.
func TestTunDarwinIoctlStructsFitTheirRequests(t *testing.T) {
	size := func(request uint) uintptr {
		return uintptr((request >> 16) & 0x1fff)
	}
	for _, each := range []struct {
		name    string
		request uint
		size    uintptr
	}{
		{"SIOCGIFFLAGS", unix.SIOCGIFFLAGS, unsafe.Sizeof(urTunDarwinIfreqFlags{})},
		{"SIOCSIFFLAGS", unix.SIOCSIFFLAGS, unsafe.Sizeof(urTunDarwinIfreqFlags{})},
		{"SIOCAIFADDR", unix.SIOCAIFADDR, unsafe.Sizeof(urTunDarwinIfaliasreq{})},
		{"SIOCDIFADDR", unix.SIOCDIFADDR, unsafe.Sizeof(urTunDarwinIfreqAddr{})},
	} {
		if size(each.request) != each.size {
			t.Errorf("%s takes %d bytes, and its struct is %d", each.name, size(each.request), each.size)
		}
	}
}

// Whether iface holds every part, IPv4's and IPv6's, the default routes the plan takes; a test fails on a partial set.
func testDarwinPartsHeld(t *testing.T, iface *urTunDarwinInterface) bool {
	t.Helper()
	iface.stateLock.Lock()
	parts := slices.Clone(iface.exitsParts)
	iface.stateLock.Unlock()
	all := append(urTunDarwinExitsParts(), urTunDarwinExitsIpv6Parts()...)
	if 0 < len(parts) && len(parts) != len(all) {
		t.Errorf("a partial set of parts %v", parts)
	}
	return len(parts) == len(all)
}

// Every combination of the plan for default traffic (QD-1052) over macOS's interface on its recorder, through the tun's
// own sync: the parts of both families and the binding go on exactly where the plan takes the default route, and none
// outlives the tun.
func TestTunDarwinPlansDefaultTrafficForEveryCombination(t *testing.T) {
	testTunDefaultCasesOnPlatform(t, func(t *testing.T) (urTunInterface, func() bool) {
		world := newTestDarwinWorld(t)
		iface := world.open(t)
		return iface, func() bool { return testDarwinPartsHeld(t, iface) }
	})
}

// Over macOS's interface on its recorder: default egress off takes the parts off at once and on puts them back, as do
// route local traffic and an exit that comes and goes, with the one utun up throughout (QD-1052).
func TestTunDarwinSwitchesDefaultEgressWithNoRestart(t *testing.T) {
	world := newTestDarwinWorld(t)
	iface := world.open(t)
	testTunDefaultSwitchOnPlatform(t, iface, func() bool { return testDarwinPartsHeld(t, iface) })
	upCount := 0
	for _, call := range world.kernel.take() {
		if call == "up utun99" {
			upCount += 1
		}
	}
	if upCount != 1 {
		t.Fatalf("the utun came up %d times", upCount)
	}
}

// On this machine's kernel, as root: a real utun under exits with an exit takes IPv4's parts through it, default egress
// off takes them off with the utun up, on puts them back, and the close leaves none. The root this needs is the
// person's to give: UR_TUN_TEST_DEVICE=darwin and sudo, as TestTunDarwinDeviceCarriesTheBridge runs.
func TestTunDarwinDeviceSwitchesDefaultEgress(t *testing.T) {
	if os.Getenv("UR_TUN_TEST_DEVICE") != "darwin" || unix.Geteuid() != 0 {
		t.Skip("creates a utun and changes the host's routes: runs only as root with UR_TUN_TEST_DEVICE=darwin")
	}
	settings := testUrTunSettings()
	system := newUrTunDarwinSystem(settings, nil).(*urTunDarwinSystem)
	system.resolverDirectory = t.TempDir()
	tunBridge := newTestTunBridge()
	tunBridge.status.EgressMode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS
	tunBridge.status.EgressExitCount = 1
	tun, err := startUrTun(context.Background(), &urTunArgs{
		Name:      "ur-test",
		NetworkId: sidecar.NewId(),
		System:    system,
		Bridge:    tunBridge,
		Links:     &testTunLinks{},
		Settings:  settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tun.close)
	name := tun.status().Device
	link, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	partsHeld := func() int {
		routes, err := system.kernel.Routes()
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, part := range urTunDarwinExitsParts() {
			if slices.ContainsFunc(routes, func(held urTunDarwinRoute) bool { return held.dst == part && held.index == link.Index }) {
				count += 1
			}
		}
		return count
	}
	if count := partsHeld(); count != testDarwinIpv4PartCount || !tun.status().DefaultRoute {
		t.Fatalf("up: %d parts, %+v", count, tun.status())
	}
	if status := tun.setChoices(urTunChoices{DefaultEgress: false, RouteLocal: true}); status.DefaultRoute || partsHeld() != 0 {
		t.Fatalf("off: %d parts, %+v", partsHeld(), status)
	}
	if status := tun.setChoices(urTunChoices{DefaultEgress: true, RouteLocal: true}); !status.DefaultRoute || partsHeld() != testDarwinIpv4PartCount {
		t.Fatalf("on: %d parts, %+v", partsHeld(), status)
	}
	if _, err := net.InterfaceByName(name); err != nil {
		t.Fatalf("%s went with a change: %v", name, err)
	}
	tun.close()
	routes, _ := system.kernel.Routes()
	if slices.ContainsFunc(routes, func(held urTunDarwinRoute) bool { return held.index == link.Index }) {
		t.Fatal("a route outlived the tun")
	}
}
