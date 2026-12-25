//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// Only the main table's unicast default routes are the host's own, each next hop with its gateway and the route's metric.
func TestNetworkChangeLinuxDefaultRoutes(t *testing.T) {
	all, all6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	first, second := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.1")
	routes := urLinuxDefaultRoutes([]urTunLinuxRoute{
		{table: unix.RT_TABLE_MAIN, routeType: unix.RTN_UNICAST, dst: all, oifs: []int{2, 3}, gateways: []netip.Addr{first, second}, priority: 100},
		{table: unix.RT_TABLE_MAIN, routeType: unix.RTN_UNICAST, dst: all6, oifs: []int{2}, priority: 1024},
		{table: 52, routeType: unix.RTN_UNICAST, dst: all, oifs: []int{7}},
		{table: unix.RT_TABLE_MAIN, routeType: unix.RTN_UNREACHABLE, dst: all6, oifs: []int{1}},
		{table: unix.RT_TABLE_MAIN, routeType: unix.RTN_UNICAST, dst: netip.MustParsePrefix("192.0.2.0/24"), oifs: []int{2}},
	})
	want := []urDefaultRoute{
		{ipv4: true, index: 2, gateway: first, rank: 100},
		{ipv4: true, index: 3, gateway: second, rank: 100},
		{index: 2, rank: 1024},
	}
	if !slices.Equal(routes, want) {
		t.Fatalf("%+v", routes)
	}
}

// The kernel's routes, each reading told.
type testNetworkReads struct {
	*urTunLinuxSystem
	reads chan struct{}
}

func (self *testNetworkReads) DefaultRoutes() ([]urDefaultRoute, error) {
	routes, err := self.urTunLinuxSystem.DefaultRoutes()
	self.reads <- struct{}{}
	return routes, err
}

// The kernel's own notices, in a namespace with no network: a network that comes, another address, a lost carrier's return
// each reach connect once, and a tunnel's default route and a second address do not. Each step waits for the reading its
// notices bring. It runs in tun_linux_test.go's isolated container, for which it needs no /dev/net/tun:
//
//	docker run --rm --name sidecar-test-tun-isolated --network none --cap-add NET_ADMIN -e UR_TUN_TEST_DEVICE=isolated \
//	    -v <dir>:/t:ro alpine:3.22 /t/cli.test -test.run TestNetworkChangeLinux -test.v
func TestNetworkChangeLinuxHearsTheKernel(t *testing.T) {
	requireTunContainer(t, "isolated")
	system := newUrTunLinuxSystem(testUrTunSettings(), nil).(*urTunLinuxSystem)
	request := func(what string, messageType uint16, flags uint16, body []byte) {
		t.Helper()
		if err := system.request(messageType, flags, body); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	const create = unix.NLM_F_CREATE | unix.NLM_F_EXCL
	addLink := func(name string) int {
		t.Helper()
		body := make([]byte, unix.SizeofIfInfomsg)
		body = append(body, urNetlinkAttribute(unix.IFLA_IFNAME, append([]byte(name), 0))...)
		body = append(body, urNetlinkAttribute(unix.IFLA_LINKINFO, urNetlinkAttribute(unix.IFLA_INFO_KIND, []byte("dummy")))...)
		request("the interface "+name, unix.RTM_NEWLINK, create, body)
		link, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			body := make([]byte, unix.SizeofIfInfomsg)
			binary.NativeEndian.PutUint32(body[4:8], uint32(link.Index))
			system.request(unix.RTM_DELLINK, 0, body)
		})
		return link.Index
	}
	setUp := func(index int, up bool) {
		t.Helper()
		body := make([]byte, unix.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(body[4:8], uint32(index))
		if up {
			binary.NativeEndian.PutUint32(body[8:12], unix.IFF_UP)
		}
		binary.NativeEndian.PutUint32(body[12:16], unix.IFF_UP)
		request("the interface's state", unix.RTM_NEWLINK, 0, body)
	}
	address := func(messageType uint16, index int, text string) {
		t.Helper()
		flags := uint16(0)
		if messageType == unix.RTM_NEWADDR {
			flags = create
		}
		request("the address "+text, messageType, flags, urTunLinuxAddressBody(index, netip.MustParseAddr(text)))
	}
	addDefault := func(index int, metric uint32) {
		t.Helper()
		request("a default route", unix.RTM_NEWROUTE, create,
			urTunLinuxRouteBody(index, netip.MustParsePrefix("0.0.0.0/0"), unix.RT_TABLE_MAIN, metric, true))
	}

	// an interface with no default route, whose addresses give a notice of nothing the daemon uses
	probe := addLink("probe0")

	told := make(chan struct{}, 1024)
	defer connect.AddNetworkChangeListener(func() {
		told <- struct{}{}
	})()
	host := &testNetworkReads{urTunLinuxSystem: system, reads: make(chan struct{}, 1024)}
	watch := newUrNetworkWatch(&urNetworkWatchArgs{System: host, Log: sidecar.NewNoopLogger(),
		Settings: &urNetworkWatchSettings{QuietTime: 200 * time.Millisecond, QuietMaxTime: 5 * time.Second}})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		watch.run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	await := func(what string, events <-chan struct{}) {
		t.Helper()
		select {
		case <-events:
		case <-time.After(urTestTimeout):
			t.Fatalf("%s: nothing came", what)
		}
	}
	await("the start's reading", host.reads)
	home := 0
	for _, step := range []struct {
		what    string
		change  func()
		changes bool
	}{
		{"a network that comes", func() {
			home = addLink("home0")
			address(unix.RTM_NEWADDR, home, "192.0.2.20")
			setUp(home, true)
			addDefault(home, 100)
		}, true},
		{"a tunnel's default route before it", func() {
			tunnel := addLink("wg0")
			address(unix.RTM_NEWADDR, tunnel, "198.51.100.7")
			setUp(tunnel, true)
			addDefault(tunnel, 50)
		}, false},
		{"a second address", func() { address(unix.RTM_NEWADDR, home, "192.0.2.21") }, false},
		{"the first address gone", func() { address(unix.RTM_DELADDR, home, "192.0.2.20") }, true},
		// the kernel takes the routes of an interface that goes down
		{"no network", func() { setUp(home, false) }, false},
		{"the network back", func() {
			setUp(home, true)
			addDefault(home, 100)
		}, true},
	} {
		// a reading of an earlier step's last notices is none of this one's
		for len(host.reads) != 0 {
			<-host.reads
		}
		step.change()
		await(step.what, host.reads)
		if step.changes {
			await(step.what, told)
		}
		// the watch is done with a reading once it makes the next
		address(unix.RTM_NEWADDR, probe, "198.51.100.8")
		await("the reading after "+step.what, host.reads)
		address(unix.RTM_DELADDR, probe, "198.51.100.8")
		if len(told) != 0 {
			t.Fatalf("%s: connect was told once more", step.what)
		}
	}
}
