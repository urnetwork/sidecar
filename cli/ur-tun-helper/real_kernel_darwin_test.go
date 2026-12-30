// The helper's own calls, on the real kernel. It takes root and changes the computer for a moment, so it runs only where
// root runs it: try-on-a-mac.sh, as its first part. What the other tests take from xnu's source, this one asks macOS.
//
// It says each answer, with yes where that is what the helper is built on and NO where it isn't, and takes everything off
// again, whatever fails.

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRealKernelTakesWhatTheTunnelNeeds(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root may open a tunnel: try-on-a-mac.sh runs this")
	}
	kernel := &darwinKernel{}
	say := func(what string, err error, want error) {
		answer := "ok"
		if err != nil {
			answer = err.Error()
		}
		mark := "yes "
		if !errors.Is(err, want) {
			mark = "NO  "
			t.Fail()
		}
		fmt.Printf("  %s %s: %s\n", mark, what, answer)
	}
	device, name, index, err := kernel.open()
	if err != nil {
		say("a tunnel", err, nil)
		return
	}
	// with it go its addresses and every route into it
	defer device.Close()
	fmt.Printf("  yes  %s is open\n", name)

	// puts each route on, and off again at once
	try := func(when string, want error, routes ...route) {
		for _, route := range routes {
			err := kernel.route(route, true)
			say(when+", "+route.To.String(), err, want)
			if err == nil {
				say(when+", "+route.To.String()+" off again", kernel.route(route, false), nil)
			}
		}
	}
	into := func(prefixes ...netip.Prefix) []route {
		routes := []route{}
		for _, prefix := range prefixes {
			routes = append(routes, route{To: prefix, Index: index})
		}
		return routes
	}
	subnet := netip.MustParsePrefix("100.127.255.0/24")
	own4, next4, own6 := netip.MustParseAddr("100.127.255.1"), netip.MustParseAddr("100.127.255.3"), netip.MustParseAddr("fd12:3456:789a::1")

	try("into a tunnel with no address", unix.ENETUNREACH, into(append(slices.Clone(halves4), subnet)...)...)
	say("an IPv4 address", kernel.address(name, own4, true), nil)
	try("with that address", nil, into(append(slices.Clone(halves4), subnet)...)...)
	try("with that address alone", unix.ENETUNREACH, into(halves6...)...)
	say("an IPv6 address", kernel.address(name, own6, true), nil)
	say("the same again", kernel.address(name, own6, true), nil)
	try("with both", nil, into(halves6...)...)
	if t.Failed() {
		// the other way to keep IPv6 in: a route that refuses it at once. It would outlast a crash, so ur has not taken it
		for _, half := range halves6 {
			message := routeMessage(route{To: half, Index: 1}, true, os.Getpid())
			message.Flags |= unix.RTF_REJECT
			message.Addrs[unix.RTAX_GATEWAY] = routeAddr(netip.IPv6Loopback())
			message.Flags |= unix.RTF_GATEWAY
			err := kernel.send(message)
			fmt.Printf("       the other way, a route that refuses %s: %v\n", half, err)
			if err == nil {
				message.Type = unix.RTM_DELETE
				fmt.Printf("       off again: %v\n", kernel.send(message))
			}
		}
	}

	// the ways round the tunnel, by this computer's own default routes. Each has to read back as it was written, or the
	// helper would take it for lost
	held, err := kernel.table()
	say("the routes read", err, nil)
	own4Way, own6Way := (&tunnel{index: index}).ownDefaults(held)
	for i, own := range []heldRoute{own4Way, own6Way} {
		if own.Index == 0 {
			fmt.Printf("       no way out by IPv%d, so no way round for it\n", 4+2*i)
			continue
		}
		way := route{To: netip.MustParsePrefix([]string{"1.1.1.1/32", "2606:4700:4700::1111/128"}[i]), Gateway: own.Gateway, Index: own.Index}
		what := fmt.Sprintf("a way round for IPv%d", 4+2*i)
		if slices.ContainsFunc(held, func(other heldRoute) bool { return other.To == way.To && other.usable() }) {
			fmt.Printf("       %s is this computer's already\n", what)
			continue
		}
		err := kernel.route(way, true)
		say(what, err, nil)
		if err != nil {
			continue
		}
		held, _ := kernel.table()
		found := slices.IndexFunc(held, func(other heldRoute) bool { return other.is(way) })
		say(what+" reads back", map[bool]error{false: errors.New("as another route")}[0 <= found], nil)
		if 0 <= found && i == 0 {
			say("programs call from the same address by it as before", map[bool]error{false: errors.New("from another")}[held[found].from == own.from], nil)
		}
		say(what+" off again", kernel.route(way, false), nil)
	}

	// an address that goes while a route is on: programs have to call from the one that stays
	into4, untold := into(subnet)[0], into(netip.MustParsePrefix("100.127.254.0/24"))[0]
	from := func() netip.Addr {
		conn, err := net.Dial("udp4", "100.127.255.9:9")
		if err != nil {
			fmt.Printf("       a program can't call through the tunnel: %v\n", err)
			return netip.Addr{}
		}
		defer conn.Close()
		return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	}
	say("the route for programs", kernel.route(into4, true), nil)
	say("a second route", kernel.route(untold, true), nil)
	say("another address", kernel.address(name, next4, true), nil)
	say("the route leans on it", kernel.lean(into4, next4), nil)
	say("the first address goes", kernel.address(name, own4, false), nil)
	source := from()
	say("programs call from the address that stays", map[bool]error{false: fmt.Errorf("they call from %v", source)}[source == next4], nil)
	held, _ = kernel.table()
	from4 := func(route route) string {
		if i := slices.IndexFunc(held, func(other heldRoute) bool { return other.is(route) }); 0 <= i {
			return fmt.Sprint(held[i].from)
		}
		return "nothing: it went with the address"
	}
	fmt.Printf("       the route leans on %s, and the second one, which wasn't told, on %s\n", from4(into4), from4(untold))
	say("the route off again", kernel.route(into4, false), nil)
	say("the second route off again", kernel.route(untold, false), nil)
}
