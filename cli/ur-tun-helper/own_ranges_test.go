//go:build darwin || linux

package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/tunhelper"
)

// Parse the local and tunnel routes used by both platforms.
func testPrefixes(texts ...string) []netip.Prefix {
	prefixes := []netip.Prefix{}
	for _, text := range texts {
		prefixes = append(prefixes, netip.MustParsePrefix(text))
	}
	return prefixes
}

// The pieces of a range that are left without some addresses, as ur asks for it once it knows the local network.
func testWithout(whole string, addresses ...string) []netip.Prefix {
	pieces := testPrefixes(whole)
	for _, text := range addresses {
		address := netip.MustParseAddr(text)
		holds := func(piece netip.Prefix) bool { return piece.Contains(address) }
		for at := slices.IndexFunc(pieces, holds); 0 <= at; at = slices.IndexFunc(pieces, holds) {
			piece := pieces[at]
			pieces = slices.Delete(pieces, at, at+1)
			if !piece.IsSingleIP() {
				pieces = append(pieces, tunhelper.Halves(piece)...)
			}
		}
	}
	return pieces
}

// A network's own ranges beside a local network that has routes for them (tunhelper/own.go): who gets them, with default
// traffic in the tunnel and without. In words, "10.20.0.0/24 joined 10.20.0.5" is the local network's own range and the
// computer's address, "10.20.0.0/17 by 10.20.0.1" one that it hands out, with or without "by".
func TestTheNetworksOwnRangesBesideALocalNetwork(t *testing.T) {
	const network, vpn = 4, 8
	const random, chosen = "100.72.0.0/16", "10.20.0.0/16"
	singles := testPrefixes("100.72.0.53/32", "100.72.9.9/32")
	block := testPrefixes(chosen, "100.72.0.53/32")
	hotel := []string{"10.20.0.0/24 joined 10.20.0.5", "0.0.0.0/0 by 10.20.0.1"}
	// what ur leaves out there: the router, a DNS server and the computer itself
	around := append(testWithout(chosen, "10.20.0.1", "10.20.0.9", "10.20.0.5"), singles...)
	for _, c := range []struct {
		name   string
		own    string
		routes []netip.Prefix
		beside []string
		vpn    string
		// with default traffic in the tunnel, and without, or 0 for both
		traffic int
		ways    map[string]int
		// where a socket that is bound to the network's interface gets, as the tunnel's own is
		bound map[string]int
		left  int
		// whether no name of the network's is asked for
		nameless bool
	}{
		{name: "nothing of it", own: random, routes: singles,
			ways: map[string]int{"100.72.0.53": testTunnelIndex, "100.72.9.9": testTunnelIndex}},
		{name: "both halves, wider than each address", own: random, routes: singles,
			beside: []string{"100.72.0.0/17 by 192.0.2.1", "100.72.128.0/17 by 192.0.2.1"},
			ways:   map[string]int{"100.72.0.53": testTunnelIndex, "100.72.9.9": testTunnelIndex}},
		{name: "the tunnel's own address", own: random, routes: singles,
			beside: []string{"100.72.3.7/32 by 192.0.2.1"}, ways: map[string]int{"100.72.9.9": testTunnelIndex}},
		{name: "both halves of a chosen block", own: chosen, routes: block,
			beside: []string{"10.20.0.0/17 by 192.0.2.1", "10.20.128.0/17 by 192.0.2.1"},
			ways:   map[string]int{"10.20.0.1": testTunnelIndex, "10.20.127.1": testTunnelIndex, "10.20.200.1": testTunnelIndex}},
		{name: "the same range as a chosen block", own: chosen, routes: block,
			beside: []string{"10.20.0.0/16 by 192.0.2.1"},
			ways:   map[string]int{"10.20.0.1": testTunnelIndex, "10.20.200.1": testTunnelIndex}},
		{name: "a hotel in a chosen block, just joined", own: chosen, routes: block, beside: hotel, left: 1,
			ways: map[string]int{"10.20.0.1": network, "10.20.0.9": network, "10.20.0.77": network}},
		{name: "the same, once ur left out what the computer needs", own: chosen, routes: around, beside: hotel, traffic: 1,
			ways:  map[string]int{"10.20.0.1": network, "10.20.0.9": network, "10.20.0.77": testTunnelIndex, "10.20.7.7": testTunnelIndex},
			bound: map[string]int{"10.20.0.77": network, "203.0.113.9": network}},
		{name: "the same without default traffic", own: chosen, routes: around, beside: hotel, traffic: -1, left: 11,
			ways: map[string]int{"10.20.0.1": network, "10.20.0.9": network, "10.20.0.77": network, "10.20.7.7": testTunnelIndex, "203.0.113.9": network}},
		// a router is one where the local network is, and the default one alone
		{name: "a route by an address of a chosen block", own: chosen, routes: block,
			beside: []string{"192.168.50.0/24 by 10.20.9.9"},
			ways:   map[string]int{"10.20.9.9": testTunnelIndex, "10.20.0.1": testTunnelIndex, "192.168.50.9": network}},
		{name: "the hotel's second router, which ur leaves in", own: chosen, routes: around, traffic: 1, left: testSecondRouterLeftCount,
			beside: append([]string{"192.168.50.0/24 by 10.20.0.77"}, hotel...),
			ways:   map[string]int{"10.20.0.1": network, "10.20.0.77": testTunnelIndex, "192.168.50.9": network}},
		{name: "a default router at the resolver's address", own: random, routes: singles, left: testSecondRouterLeftCount,
			beside: []string{"100.72.0.0/24 joined 100.72.0.5", "0.0.0.0/0 by 100.72.0.53"},
			ways:   map[string]int{"100.72.0.53": testTunnelIndex, "100.72.9.9": testTunnelIndex, "100.72.0.9": network}},
		{name: "another VPN's same range", own: chosen, routes: block, vpn: chosen, left: 1,
			ways: map[string]int{"10.20.0.1": vpn}},
		{name: "another VPN has the resolver's address", own: random, routes: singles, vpn: "100.72.0.53/32", left: 1, nameless: true,
			ways: map[string]int{"100.72.0.53": vpn, "100.72.9.9": testTunnelIndex}},
		{name: "another VPN has it inside a wider range", own: random, routes: testPrefixes(random), vpn: "100.72.0.53/32", nameless: true,
			ways: map[string]int{"100.72.0.53": vpn, "100.72.9.9": testTunnelIndex}},
		{name: "a home's range and a part of it", own: random, routes: testPrefixes("100.72.0.53/32", "192.168.0.0/16"),
			beside: []string{"192.168.1.0/24 by 192.0.2.1"}, left: 1,
			ways: map[string]int{"192.168.1.9": network, "192.168.2.9": testTunnelIndex}},
	} {
		for _, traffic := range []bool{false, true} {
			if c.traffic == 1 && !traffic || c.traffic == -1 && traffic {
				continue
			}
			more := []heldRoute{}
			for _, words := range c.beside {
				to, address, joined := strings.Cut(words, " joined ")
				to, router, _ := strings.Cut(to, " by ")
				if joined {
					more = append(more, testJoined(to, address)...)
				} else {
					more = append(more, testHandedOut(to, router))
				}
			}
			if c.vpn != "" {
				more = append(more, testOfVpn(c.vpn, vpn))
			}
			own := newTestOwn(t, vpn, more...)
			done := own.caller.set(&tunhelper.Set{
				Addresses: []netip.Addr{netip.MustParseAddr("100.72.3.7"), netip.MustParseAddr("fd12:3456:789a::1")},
				Own:       testPrefixes(c.own), Routes: c.routes, DefaultTraffic: traffic, TunnelDns: traffic,
				Zones: []string{"plum.ur.network"}, Resolver: netip.MustParseAddr("100.72.0.53"),
			})
			name := fmt.Sprintf("%s, default traffic %v", c.name, traffic)
			wantDefault := ""
			if traffic {
				wantDefault = tunhelper.DefaultOn
				if c.nameless {
					// A tunnel without its resolver can only carry device traffic.
					wantDefault = tunhelper.DefaultRefused
				}
			}
			if done.LeftCount != c.left || done.FailedCount != 0 || done.Names == c.nameless || done.DefaultTraffic != wantDefault {
				t.Errorf("%s: %+v", name, done)
			}
			if own.named() == c.nameless {
				t.Errorf("%s: names are asked: %v", name, c.nameless)
			}
			for to, want := range c.ways {
				if way := own.way(to, 0); way != want {
					t.Errorf("%s: a program reaches %s by interface %d, not %d", name, to, way, want)
				}
			}
			for to, want := range c.bound {
				if way := own.way(to, network); way != want {
					t.Errorf("%s: the tunnel's own traffic to %s leaves by interface %d, not %d", name, to, way, want)
				}
			}
			own.end()
		}
	}
}

// A single address has no narrower range. macOS has one route for it, and Linux one at each metric. Where it stays with the
// local network and is the resolver's, no name is asked of whoever has it.
func TestASingleAddressThatALocalNetworkHandsOut(t *testing.T) {
	for _, c := range []struct {
		handedOut string
		routes    string
		names     bool
	}{
		{"100.72.0.53/32", "100.72.0.53/32", false}, {"100.72.9.9/32", "100.72.9.9/32", true},
		// inside the whole block
		{"100.72.0.53/32", "100.72.0.0/16", false}, {"100.72.9.9/32", "100.72.0.0/16", true},
	} {
		for _, router := range []string{"192.0.2.1", ""} {
			more := testHandedOut(c.handedOut, router)
			own := newTestOwn(t, 8, more)
			routes := testPrefixes(c.routes)
			if routes[0].IsSingleIP() {
				routes = testPrefixes("100.72.0.53/32", "100.72.9.9/32")
			}
			done := own.caller.set(&tunhelper.Set{
				Addresses: []netip.Addr{netip.MustParseAddr("100.72.3.7")}, Own: testPrefixes("100.72.0.0/16"), Routes: routes,
				Zones: []string{"plum.ur.network"}, Resolver: netip.MustParseAddr("100.72.0.53"),
			})
			name, wins := fmt.Sprintf("%s by %q in %s", c.handedOut, router, c.routes), testWinsSingle(more)
			if (done.LeftCount == 0) != wins || done.FailedCount != 0 {
				t.Errorf("%s: %+v", name, done)
			}
			if named := c.names || wins; done.Names != named || own.named() != named {
				t.Errorf("%s: names are asked: %v, %+v", name, own.named(), done)
			}
			want := 4
			if wins {
				want = testTunnelIndex
			}
			if way := own.way(netip.MustParsePrefix(c.handedOut).Addr().String(), 0); way != want {
				t.Errorf("%s goes by interface %d, not %d", name, way, want)
			}
			own.end()
		}
	}
}

// A computer with one network, by interface 4, and the helper that runs on it.
type testOwn struct {
	t      *testing.T
	helper *helper
	kernel *testKernel
	caller *testCaller
	before []heldRoute
}

func (self *testOwn) end() {
	self.t.Helper()
	if err := self.caller.end(); err != nil {
		self.t.Fatal(err)
	}
	if !slices.Equal(self.kernel.held, self.before) {
		self.t.Errorf("the table is %v", self.kernel.held)
	}
}
