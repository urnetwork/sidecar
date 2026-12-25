package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A host whose routes and interfaces a test sets, and whose notices it gives.
type testNetworkHost struct {
	notices chan struct{}
	// one for each reading of the routes
	reads chan struct{}
	// what the watch answers in place of notices
	refusal error

	stateLock sync.Mutex
	routes    []urDefaultRoute
	links     map[int]urNetworkLink
	// how many of the next readings of the routes fail, and of an interface
	failureCount     int
	linkFailureCount int
}

func newTestNetworkHost() *testNetworkHost {
	return &testNetworkHost{notices: make(chan struct{}), reads: make(chan struct{}, 1024), links: map[int]urNetworkLink{}}
}

func (self *testNetworkHost) WatchLocal(ctx context.Context, changed func()) error {
	if self.refusal != nil {
		return self.refusal
	}
	changed()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-self.notices:
			changed()
		}
	}
}

func (self *testNetworkHost) DefaultRoutes() ([]urDefaultRoute, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads <- struct{}{}
	if 0 < self.failureCount {
		self.failureCount -= 1
		return nil, errors.New("the routes did not read")
	}
	return slices.Clone(self.routes), nil
}

func (self *testNetworkHost) link(index int) (urNetworkLink, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < self.linkFailureCount {
		self.linkFailureCount -= 1
		return urNetworkLink{}, errors.New("the interface did not read")
	}
	return self.links[index], nil
}

func (self *testNetworkHost) set(routes []urDefaultRoute, links map[int]urNetworkLink) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.routes, self.links = slices.Clone(routes), maps.Clone(links)
}

func (self *testNetworkHost) failReads(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failureCount = count
}

func (self *testNetworkHost) failLinks(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.linkFailureCount = count
}

func (self *testNetworkHost) notice(t *testing.T) {
	t.Helper()
	select {
	case self.notices <- struct{}{}:
	case <-time.After(urTestTimeout):
		t.Fatal("the watch takes no notice")
	}
}

// A carrying interface with addresses.
func testNetworkLink(addresses ...string) urNetworkLink {
	link := urNetworkLink{carries: true}
	for _, address := range addresses {
		link.addresses = append(link.addresses, netip.MustParsePrefix(address))
	}
	return link
}

func testDefaultRoute(index int, gateway string, rank uint64) urDefaultRoute {
	address := netip.MustParseAddr(gateway)
	return urDefaultRoute{ipv4: address.Is4(), index: index, gateway: address, rank: rank}
}

// A running watch over host, on a clock of the test's.
type testNetworkWatch struct {
	host    *testNetworkHost
	clock   *sidecartest.FakeClock
	changes chan struct{}
	stop    func()
}

func newTestNetworkWatch(t *testing.T, host *testNetworkHost) *testNetworkWatch {
	self := &testNetworkWatch{host: host, clock: sidecartest.NewFakeClock(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)), changes: make(chan struct{}, 1024)}
	watch := newUrNetworkWatch(&urNetworkWatchArgs{System: host, Link: host.link, Clock: self.clock, Changed: func() {
		self.changes <- struct{}{}
	}})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		watch.run(ctx)
	}()
	self.stop = func() {
		cancel()
		<-done
	}
	t.Cleanup(self.stop)
	// the start's reading, which no quiet time holds
	self.awaitRead(t)
	return self
}

func (self *testNetworkWatch) awaitRead(t *testing.T) {
	t.Helper()
	select {
	case <-self.host.reads:
	case <-time.After(urTestTimeout):
		t.Fatal("the path was not read")
	}
}

// Gives count notices and lets the quiet time pass, until the watch has read the path.
func (self *testNetworkWatch) settle(t *testing.T, count int) {
	t.Helper()
	for range count {
		self.host.notice(t)
	}
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	read := make(chan struct{})
	go func() {
		defer cancel()
		select {
		case <-self.host.reads:
			close(read)
		case <-ctx.Done():
		}
	}()
	for self.clock.AwaitTimers(ctx, 1) == nil {
		self.clock.Advance(defaultUrNetworkWatchSettings().QuietTime)
	}
	select {
	case <-read:
	case <-time.After(urTestTimeout):
		t.Fatal("the path was not read")
	}
}

// The changes told since the last look, once the watch is done with its last reading: a notice of nothing new is read
// after it.
func (self *testNetworkWatch) changeCount(t *testing.T) int {
	t.Helper()
	self.settle(t, 1)
	count := 0
	for {
		select {
		case <-self.changes:
			count += 1
		default:
			return count
		}
	}
}

// A laptop's day: connect hears of each path that is new or back, once however many notices it came with, and of nothing
// that leaves the daemon's lines as they are.
func TestNetworkWatchTellsOfAChangedPath(t *testing.T) {
	const home, wired, tunnel = 4, 5, 9
	homeRoute, homeRoute6 := testDefaultRoute(home, "192.0.2.1", 100), testDefaultRoute(home, "fe80::1", 100)
	homeLink := testNetworkLink("192.0.2.20/24", "2001:db8:1::20/64", "fe80::20/64")
	vpn := urNetworkLink{addresses: []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32")}}
	host := newTestNetworkHost()
	host.set([]urDefaultRoute{homeRoute, homeRoute6}, map[int]urNetworkLink{home: homeLink})
	watch := newTestNetworkWatch(t, host)
	if count := watch.changeCount(t); count != 0 {
		t.Fatalf("%d changes at the start", count)
	}
	for _, step := range []struct {
		what    string
		routes  []urDefaultRoute
		links   map[int]urNetworkLink
		changes int
	}{
		{"a renewed lease and a router's advertisement", []urDefaultRoute{homeRoute, homeRoute6}, map[int]urNetworkLink{home: homeLink}, 0},
		{"another interface without a default route", []urDefaultRoute{homeRoute, homeRoute6},
			map[int]urNetworkLink{home: homeLink, wired: testNetworkLink("203.0.113.9/24")}, 0},
		{"a temporary IPv6 address in its network", []urDefaultRoute{homeRoute, homeRoute6},
			map[int]urNetworkLink{home: testNetworkLink("192.0.2.20/24", "2001:db8:1::20/64", "2001:db8:1::beef/64", "fe80::20/64")}, 0},
		{"the first IPv6 address gone, its network not", []urDefaultRoute{homeRoute, homeRoute6},
			map[int]urNetworkLink{home: testNetworkLink("192.0.2.20/24", "2001:db8:1::beef/64", "fe80::20/64")}, 0},
		{"a tunnel's default route before the host's", []urDefaultRoute{testDefaultRoute(tunnel, "198.51.100.7", 0), homeRoute, homeRoute6},
			map[int]urNetworkLink{home: homeLink, tunnel: vpn}, 0},
		{"the tunnel gone", []urDefaultRoute{homeRoute, homeRoute6}, map[int]urNetworkLink{home: homeLink}, 0},
		{"a second network behind the first", []urDefaultRoute{testDefaultRoute(wired, "203.0.113.1", 200), homeRoute, homeRoute6},
			map[int]urNetworkLink{home: homeLink, wired: testNetworkLink("203.0.113.9/24")}, 0},
		{"the second preferred", []urDefaultRoute{testDefaultRoute(wired, "203.0.113.1", 50), homeRoute, homeRoute6},
			map[int]urNetworkLink{home: homeLink, wired: testNetworkLink("203.0.113.9/24")}, 1},
		{"the second gone again", []urDefaultRoute{homeRoute, homeRoute6}, map[int]urNetworkLink{home: homeLink}, 1},
		{"no network", nil, map[int]urNetworkLink{home: {}}, 0},
		{"a route whose interface is down", []urDefaultRoute{homeRoute}, map[int]urNetworkLink{home: {addresses: homeLink.addresses}}, 0},
		{"the same network back", []urDefaultRoute{homeRoute, homeRoute6}, map[int]urNetworkLink{home: homeLink}, 1},
		{"another address of the same network", []urDefaultRoute{homeRoute, homeRoute6},
			map[int]urNetworkLink{home: testNetworkLink("192.0.2.21/24", "2001:db8:1::20/64")}, 1},
		{"another gateway", []urDefaultRoute{testDefaultRoute(home, "192.0.2.2", 100), homeRoute6},
			map[int]urNetworkLink{home: testNetworkLink("192.0.2.21/24", "2001:db8:1::20/64")}, 1},
		{"another IPv6 network", []urDefaultRoute{testDefaultRoute(home, "192.0.2.2", 100), homeRoute6},
			map[int]urNetworkLink{home: testNetworkLink("192.0.2.21/24", "2001:db8:2::20/64")}, 1},
		{"no IPv6", []urDefaultRoute{testDefaultRoute(home, "192.0.2.2", 100)},
			map[int]urNetworkLink{home: testNetworkLink("192.0.2.21/24")}, 1},
	} {
		host.set(step.routes, step.links)
		watch.settle(t, 5)
		if count := watch.changeCount(t); count != step.changes {
			t.Fatalf("%s: %d changes, not %d", step.what, count, step.changes)
		}
	}
}

// Of two networks the system prefers alike, as macOS shows both once a VPN's default route stands before them, the one the
// lines are on stays the path's, whichever the table lists first.
func TestNetworkWatchKeepsItsPathAmongEquals(t *testing.T) {
	first, second := testDefaultRoute(4, "192.0.2.1", 0), testDefaultRoute(5, "203.0.113.1", 1)
	links := map[int]urNetworkLink{4: testNetworkLink("192.0.2.20/24"), 5: testNetworkLink("203.0.113.9/24")}
	host := newTestNetworkHost()
	host.set([]urDefaultRoute{first, second}, links)
	watch := newTestNetworkWatch(t, host)
	first.rank = 1
	for _, routes := range [][]urDefaultRoute{{second, first}, {first, second}} {
		host.set(routes, links)
		watch.settle(t, 1)
		if count := watch.changeCount(t); count != 0 {
			t.Fatalf("%v: %d changes", routes, count)
		}
	}
}

// Notices that never pause for the quiet time are read all the same once QuietMaxTime has passed, and not sooner.
func TestNetworkWatchReadsThroughEndlessNotices(t *testing.T) {
	host := newTestNetworkHost()
	watch := newTestNetworkWatch(t, host)
	host.set([]urDefaultRoute{testDefaultRoute(4, "192.0.2.1", 0)}, map[int]urNetworkLink{4: testNetworkLink("192.0.2.20/24")})
	settings := defaultUrNetworkWatchSettings()
	step := settings.QuietTime / 2
	for elapsed := time.Duration(0); elapsed < settings.QuietMaxTime; elapsed += step {
		select {
		case <-host.reads:
			t.Fatalf("read after %s of notices", elapsed)
		default:
		}
		_, armed := watch.clock.WatchTimers()
		host.notice(t)
		select {
		case <-armed:
		case <-time.After(urTestTimeout):
			t.Fatal("no quiet time after a notice")
		}
		watch.clock.Advance(step)
	}
	watch.awaitRead(t)
	if count := watch.changeCount(t); count != 1 {
		t.Fatalf("%d changes", count)
	}
}

// A change whose last notice met a reading that failed is told all the same, with no further notice.
func TestNetworkWatchReadsAgainAfterAFailure(t *testing.T) {
	host := newTestNetworkHost()
	host.set([]urDefaultRoute{testDefaultRoute(4, "192.0.2.1", 0)}, map[int]urNetworkLink{4: testNetworkLink("192.0.2.20/24")})
	watch := newTestNetworkWatch(t, host)
	if count := watch.changeCount(t); count != 0 {
		t.Fatalf("%d changes at the start", count)
	}
	host.set([]urDefaultRoute{testDefaultRoute(5, "203.0.113.1", 0)}, map[int]urNetworkLink{5: testNetworkLink("203.0.113.9/24")})
	host.failReads(2)
	watch.settle(t, 1)
	// no notice from here on: the second failure, and the reading that finds the new path
	watch.settle(t, 0)
	watch.settle(t, 0)
	if count := watch.changeCount(t); count != 1 {
		t.Fatalf("%d changes", count)
	}
}

// An interface that did not read is no interface that carries nothing: the reading is made again with no further notice,
// and the lines hear of the new path once, where another default route stands behind it too. One that is gone carries
// nothing.
func TestNetworkWatchReadsAgainAfterAnInterfaceThatDidNotRead(t *testing.T) {
	const home, wired = 4, 5
	homeRoute, wiredRoute := testDefaultRoute(home, "192.0.2.1", 100), testDefaultRoute(wired, "203.0.113.1", 50)
	links := map[int]urNetworkLink{home: testNetworkLink("192.0.2.20/24"), wired: testNetworkLink("203.0.113.9/24")}
	host := newTestNetworkHost()
	host.set([]urDefaultRoute{homeRoute}, links)
	watch := newTestNetworkWatch(t, host)
	if count := watch.changeCount(t); count != 0 {
		t.Fatalf("%d changes at the start", count)
	}
	host.set([]urDefaultRoute{wiredRoute, homeRoute}, links)
	host.failLinks(1)
	watch.settle(t, 1)
	// no notice from here on
	watch.settle(t, 0)
	if count := watch.changeCount(t); count != 1 {
		t.Fatalf("%d changes to the preferred network", count)
	}
	host.set([]urDefaultRoute{wiredRoute, homeRoute}, map[int]urNetworkLink{home: links[home]})
	watch.settle(t, 1)
	if count := watch.changeCount(t); count != 1 {
		t.Fatalf("%d changes once its interface was gone", count)
	}
	if link, err := urReadNetworkLink(1 << 30); err != nil || link.carries || len(link.addresses) != 0 {
		t.Fatalf("no interface reads as %+v, %v", link, err)
	}
}

// Keeps the warnings.
type testNetworkLog struct {
	sidecar.Logger
	warnings []string
}

func (self *testNetworkLog) Warningf(format string, args ...any) {
	self.warnings = append(self.warnings, fmt.Sprintf(format, args...))
}

// A system that refuses the notices, or a platform with none, is said once, and the daemon goes on.
func TestNetworkWatchSaysOnceWhereNoNoticesCome(t *testing.T) {
	refusing := newTestNetworkHost()
	refusing.refusal = errors.New("operation not permitted")
	for _, system := range []urNetworkSystem{refusing, nil} {
		log := &testNetworkLog{Logger: sidecar.NewNoopLogger()}
		newUrNetworkWatch(&urNetworkWatchArgs{System: system, Log: log, Changed: func() {
			t.Error("a change with no notices")
		}}).run(t.Context())
		if len(log.warnings) != 1 || !strings.Contains(log.warnings[0], "no notice of a changed network") {
			t.Fatalf("%q", log.warnings)
		}
	}
	// a watch that ends with its daemon says nothing
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	log := &testNetworkLog{Logger: sidecar.NewNoopLogger()}
	newUrNetworkWatch(&urNetworkWatchArgs{System: newTestNetworkHost(), Log: log}).run(ctx)
	if len(log.warnings) != 0 {
		t.Fatalf("%q", log.warnings)
	}
}

// A system whose reading panics, of the notices or of the routes.
type testPanickingNetworkHost struct {
	*testNetworkHost
	notices, routes bool
}

func (self *testPanickingNetworkHost) WatchLocal(ctx context.Context, changed func()) error {
	if self.notices {
		panic("a notice the reader did not expect")
	}
	return self.testNetworkHost.WatchLocal(ctx, changed)
}

func (self *testPanickingNetworkHost) DefaultRoutes() ([]urDefaultRoute, error) {
	if self.routes {
		panic("a table the reader did not expect")
	}
	return self.testNetworkHost.DefaultRoutes()
}

// A reader that panics over what the system wrote is said once, as a system without notices is, and the daemon goes on.
func TestNetworkWatchThatPanicsLeavesTheDaemon(t *testing.T) {
	for _, system := range []*testPanickingNetworkHost{
		{testNetworkHost: newTestNetworkHost(), notices: true},
		{testNetworkHost: newTestNetworkHost(), routes: true},
	} {
		log := &testNetworkLog{Logger: sidecar.NewNoopLogger()}
		newUrNetworkWatch(&urNetworkWatchArgs{System: system, Log: log, Changed: func() {
			t.Error("a change that was not read")
		}}).run(t.Context())
		if len(log.warnings) != 1 || !strings.Contains(log.warnings[0], "no notice of a changed network") || !strings.Contains(log.warnings[0], "did not expect") {
			t.Fatalf("%q", log.warnings)
		}
	}
}

// The daemon's own watch tells connect, whose transports then dial again at once, and this platform answers it.
func TestNetworkWatchTellsConnect(t *testing.T) {
	told := 0
	defer connect.AddNetworkChangeListener(func() {
		told += 1
	})()
	newUrNetworkWatch(&urNetworkWatchArgs{}).changed()
	if told != 1 {
		t.Fatalf("connect was told %d times", told)
	}
	if urTunPlatform != nil && urNetworkPlatform(sidecar.NewNoopLogger()) == nil {
		t.Fatal("this platform's half answers no watch")
	}
}

// A tunnel's interface never carries the daemon's lines, nor does one that is down or has lost its carrier.
func TestNetworkWatchReadsWhatCarries(t *testing.T) {
	const up, down, pulled = net.FlagUp | net.FlagRunning | net.FlagBroadcast, net.FlagBroadcast, net.FlagUp | net.FlagBroadcast
	for _, link := range []struct {
		name    string
		flags   net.Flags
		carries bool
	}{
		{"en0", up, true}, {"eth0", up, true}, {"wlp3s0", up, true}, {"en0", down, false}, {"eth0", pulled, false},
		{"ur-default", up, false}, {"utun4", up, false}, {"wg0", up, false}, {"URnetwork", up, false},
	} {
		if urNetworkLinkCarries(link.name, link.flags) != link.carries {
			t.Errorf("%s with %s: carries %v", link.name, link.flags, !link.carries)
		}
	}
}
