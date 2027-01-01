// A network's own ranges beside a local network that has routes for them (tunhelper/own.go): who gets what, with default
// traffic in the tunnel and without. cli/ur-tun-helper has the same table for macOS and Linux.

package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/tunhelper"
)

func testRanges(texts ...string) []netip.Prefix {
	ranges := []netip.Prefix{}
	for _, text := range texts {
		ranges = append(ranges, netip.MustParsePrefix(text))
	}
	return ranges
}

// The interface by which a program reaches address: of the longest routes, the one that costs least.
func (self *testSystem) way(address netip.Addr) uint64 {
	best := heldRoute{}
	for _, held := range self.held {
		if held.To.Contains(address) && (best.Luid == 0 || best.To.Bits() < held.To.Bits() || best.To.Bits() == held.To.Bits() && held.metric < best.metric) {
			best = held
		}
	}
	return best.Luid
}

// In words, "10.20.0.0/24" is the local network's own range, in which the computer has an address, "10.20.0.0/17 by
// 10.20.0.1" one that a router hands out, and "10.20.0.0/17 alone" one that is handed out without one.
func TestOwnRangesBesideALocalNetwork(t *testing.T) {
	const random, chosen = "100.72.0.0/16", "10.20.0.0/16"
	const without, with, both = 1, 2, 3
	singles, block := testRanges("100.72.0.53/32", "100.72.9.9/32"), testRanges(chosen, "100.72.0.53/32")
	// a hotel's network whose addresses lie in the chosen block, and the block without its router
	hotel := []string{"10.20.0.0/24", "0.0.0.0/0 by 10.20.0.1"}
	around := testRanges("10.20.0.0/32", "10.20.0.2/31", "10.20.0.4/30", "10.20.0.8/29", "10.20.0.16/28", "10.20.0.32/27", "10.20.0.64/26",
		"10.20.0.128/25", "10.20.1.0/24", "10.20.2.0/23", "10.20.4.0/22", "100.72.0.53/32")
	for _, c := range []struct {
		name   string
		own    string
		routes []netip.Prefix
		beside []string
		vpn    string
		// with default traffic in the tunnel or without
		traffic int
		// what a program reaches in the tunnel, and what beside it
		inside string
		beyond string
		left   int
		// whether no name of the network's is asked for
		nameless bool
	}{
		{name: "nothing of it", own: random, routes: singles, traffic: both, inside: "100.72.0.53 100.72.9.9"},
		{name: "both halves, wider than each address", own: random, routes: singles, traffic: both,
			beside: []string{"100.72.0.0/17 by 192.0.2.1", "100.72.128.0/17 by 192.0.2.1"}, inside: "100.72.0.53 100.72.9.9"},
		{name: "a device's address", own: random, routes: singles, traffic: both, left: 1,
			beside: []string{"100.72.9.9/32 by 192.0.2.1"}, inside: "100.72.0.53", beyond: "100.72.9.9"},
		{name: "the resolver's address", own: random, routes: singles, traffic: both, left: 1, nameless: true,
			beside: []string{"100.72.0.53/32 by 192.0.2.1"}, inside: "100.72.9.9", beyond: "100.72.0.53"},
		{name: "the resolver's address, without a router, in a whole block", own: random, routes: testRanges(random), traffic: both, left: 1, nameless: true,
			beside: []string{"100.72.0.53/32 alone"}, inside: "100.72.9.9", beyond: "100.72.0.53"},
		{name: "the tunnel's own address", own: random, routes: singles, traffic: both, beside: []string{"100.72.3.7/32 by 192.0.2.1"}, inside: "100.72.0.53"},
		{name: "both halves of a chosen block", own: chosen, routes: block, traffic: both,
			beside: []string{"10.20.0.0/17 by 192.0.2.1", "10.20.128.0/17 by 192.0.2.1"}, inside: "10.20.0.1 10.20.127.1 10.20.200.1"},
		{name: "the same range as a chosen block", own: chosen, routes: block, traffic: both,
			beside: []string{"10.20.0.0/16 by 192.0.2.1"}, inside: "10.20.0.1 10.20.200.1"},
		{name: "a hotel in a chosen block, just joined", own: chosen, routes: block, traffic: both, left: 1, beside: hotel, beyond: "10.20.0.1 10.20.0.77"},
		{name: "the same, once ur left out the router", own: chosen, routes: around, traffic: with, beside: hotel, inside: "10.20.0.77 10.20.7.7", beyond: "10.20.0.1"},
		{name: "the same without default traffic", own: chosen, routes: around, traffic: without, left: 8, beside: hotel, inside: "10.20.7.7", beyond: "10.20.0.1 10.20.0.77"},
		// a router is one where the local network is, and the default one alone
		{name: "a route by an address of a chosen block", own: chosen, routes: block, traffic: both,
			beside: []string{"192.168.50.0/24 by 10.20.9.9"}, inside: "10.20.9.9 10.20.0.1 10.20.200.1", beyond: "192.168.50.9"},
		{name: "the hotel's second router, which ur leaves in", own: chosen, routes: around, traffic: with,
			beside: append([]string{"192.168.50.0/24 by 10.20.0.77"}, hotel...), inside: "10.20.0.77", beyond: "10.20.0.1 192.168.50.9"},
		{name: "another VPN's same range", own: chosen, routes: block, traffic: both, left: 1, vpn: chosen, beyond: "10.20.0.1"},
		{name: "another VPN has the resolver's address", own: random, routes: testRanges(random), traffic: both, vpn: "100.72.0.53/32", nameless: true,
			inside: "100.72.9.9", beyond: "100.72.0.53"},
		{name: "a part of a home's range", own: random, routes: testRanges("100.72.0.53/32", "192.168.0.0/16"), traffic: both, left: 1,
			beside: []string{"192.168.1.0/24 by 192.0.2.1"}, inside: "192.168.2.9", beyond: "192.168.1.9"},
	} {
		for _, traffic := range []int{without, with} {
			if c.traffic&traffic == 0 {
				continue
			}
			name := fmt.Sprintf("%s, default traffic %v", c.name, traffic == with)
			more := []heldRoute{}
			for _, words := range c.beside {
				to, router, _ := strings.Cut(strings.TrimSuffix(words, " alone"), " by ")
				held := testHeld(to, router, testWifiLuid)
				held.joined = held.joined && !strings.HasSuffix(words, " alone")
				more = append(more, held)
			}
			if c.vpn != "" {
				more = append(more, testHeld(c.vpn, "", testOtherLuid))
			}
			system := newTestSystem(more...)
			before := slices.Clone(system.held)
			caller := callTestHelper(t, newHelper(system))
			caller.open()
			wanted := testSet()
			wanted.Own, wanted.Routes, wanted.DefaultTraffic = testRanges(c.own), c.routes, traffic == with
			wanted.TunnelDns = wanted.DefaultTraffic
			done := caller.set(wanted)
			wantDefault := ""
			if wanted.DefaultTraffic {
				wantDefault = tunhelper.DefaultOn
				if c.nameless {
					// A tunnel without its resolver can only carry device traffic.
					wantDefault = tunhelper.DefaultRefused
				}
			}
			if done.LeftCount != c.left || done.FailedCount != 0 || done.Names == c.nameless || done.DefaultTraffic != wantDefault {
				t.Errorf("%s: done %+v, %s", name, done, done.Why())
			}
			if (len(system.zones[0]) == 0) != c.nameless {
				t.Errorf("%s: the names are %v", name, system.zones)
			}
			for addresses, want := range map[string]bool{c.inside: true, c.beyond: false} {
				for _, address := range strings.Fields(addresses) {
					if inside := system.way(netip.MustParseAddr(address)) == testLuid(0); inside != want {
						t.Errorf("%s: a program reaches %s in the tunnel: %v", name, address, inside)
					}
				}
			}
			if err := caller.end(); err != nil {
				t.Fatal(err)
			}
			requireNothingLeft(t, system, before)
		}
	}
}
