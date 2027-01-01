// The helper's own calls, on the real kernel. It takes root and changes the computer for a moment, so it runs only where
// root runs it: try-on-a-mac.sh, as its first part. What the other tests take from xnu's source, this one asks macOS.
//
// It says each answer, with yes where that is what the helper is built on and NO where it isn't, and takes everything off
// again, whatever fails.
//
//	TakesWhatTheTunnelNeeds      each address and route of the helper's by itself
//	LetsBoundSocketsGoRound      whether ur's own sockets, bound to the computer's interface, reach the internet while
//	                             everything else goes into the tunnel: with the default route in halves, in our parts, and,
//	                             where those don't do it, with a default route of that interface's own

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"

	routing "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// Says what macOS answered, and fails t where that isn't want.
func sayer(t *testing.T) func(what string, err error, want error) {
	return func(what string, err error, want error) {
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
}

// The interface by which the system would send to host now, by itself or for a socket that is bound to link.
func systemsWay(host string, link string) string {
	args := []string{"-n", "get"}
	if link != "" {
		args = append(args, "-ifscope", link)
	}
	if strings.Contains(host, ":") {
		args = append(args, "-inet6")
	}
	output, _ := exec.Command("/sbin/route", append(args, host)...).CombinedOutput()
	for _, line := range strings.Split(string(output), "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "interface: "); ok {
			return name
		}
	}
	return "nothing"
}

// Gives a socket that is bound to the interface at index the host to send to, which looks its way up and sends nothing.
func aimBound(host string, index int) error {
	dialer := &net.Dialer{Control: func(network string, address string, conn syscall.RawConn) error {
		var bindErr error
		err := conn.Control(func(fd uintptr) {
			if strings.Contains(host, ":") {
				bindErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
			} else {
				bindErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
			}
		})
		return errors.Join(err, bindErr)
	}}
	conn, err := dialer.Dial("udp", net.JoinHostPort(host, "53"))
	if err != nil {
		return err
	}
	return conn.Close()
}

func TestRealKernelLetsBoundSocketsGoRound(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root may open a tunnel: try-on-a-mac.sh runs this")
	}
	kernel, say := &darwinKernel{}, sayer(t)
	device, name, index, err := kernel.open()
	if err != nil {
		say("a tunnel", err, nil)
		return
	}
	defer device.Close()
	for _, address := range []string{"100.127.255.1", "fd12:3456:789a::1"} {
		if err := kernel.address(name, netip.MustParseAddr(address), true); err != nil {
			say("an address of the tunnel's", err, nil)
		}
	}
	held, err := kernel.table()
	if err != nil {
		say("the routes", err, nil)
		return
	}
	own4, own6 := (&tunnel{index: index}).ownDefaults(held)
	for _, c := range []struct {
		family        string
		own           heldRoute
		host          string
		halves, parts []netip.Prefix
		// what a socket hears that finds no way
		none error
	}{
		{"IPv4", own4, "8.8.8.8", []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}, parts4, unix.ENETUNREACH},
		{"IPv6", own6, "2001:4860:4860::8888", []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}, parts6, unix.EHOSTUNREACH},
	} {
		link, err := net.InterfaceByIndex(c.own.Index)
		if err != nil {
			fmt.Printf("       %s: this Mac has no way out by it, so there is nothing to try\n", c.family)
			continue
		}
		// puts routes on, sees where a program and a bound socket go, and takes them off
		see := func(when string, want error, prefixes []netip.Prefix, more ...*routing.RouteMessage) {
			on := []route{}
			for _, to := range prefixes {
				into := route{To: to, Index: index}
				if err := kernel.route(into, true); err != nil {
					say(when+", the route "+to.String(), err, nil)
					continue
				}
				on = append(on, into)
			}
			for _, message := range more {
				message.Type = unix.RTM_ADD
				say(when+", the route by "+link.Name+" itself", kernel.send(message), nil)
			}
			program, bound := systemsWay(c.host, ""), aimBound(c.host, link.Index)
			said := fmt.Sprintf("%s: a program's way is %s, a bound socket's %s", when, program, systemsWay(c.host, link.Name))
			if want := map[bool]string{true: link.Name, false: name}[len(prefixes) == 0]; program != want {
				say(said, fmt.Errorf("a program's should be %s", want), nil)
			}
			say(said+", and one is", bound, want)
			for _, message := range more {
				message.Type = unix.RTM_DELETE
				say(when+", the route by "+link.Name+" itself off again", kernel.send(message), nil)
			}
			for _, into := range slices.Backward(on) {
				if err := kernel.route(into, false); err != nil {
					say(when+", the route "+into.To.String()+" off again", err, nil)
				}
			}
		}
		see(c.family+" with no tunnel", nil, nil)
		see(c.family+" in halves, which hide its way from a bound socket", c.none, c.halves)
		failed := t.Failed()
		see(c.family+" in our parts", nil, c.parts)
		if t.Failed() && !failed {
			// the other way: it would outlive the tunnel, and has to follow the network, so ur has not taken it
			scoped := routeMessage(route{To: netip.PrefixFrom(c.halves[0].Addr(), 0), Gateway: c.own.Gateway, Index: link.Index}, true, os.Getpid())
			scoped.Flags |= unix.RTF_IFSCOPE
			see(c.family+" the other way, in halves with a default route of "+link.Name+"'s own", nil, c.halves, scoped)
		}
		see(c.family+" with no tunnel again", nil, nil)
	}
}

func TestRealKernelTakesWhatTheTunnelNeeds(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root may open a tunnel: try-on-a-mac.sh runs this")
	}
	kernel, say := &darwinKernel{}, sayer(t)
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
		wrong := false
		for _, route := range routes {
			err := kernel.route(route, true)
			if err == nil {
				err = errors.Join(err, kernel.route(route, false))
			}
			if !errors.Is(err, want) {
				say(when+", "+route.To.String(), err, want)
				wrong = true
			}
		}
		if !wrong {
			say(fmt.Sprintf("%s, %d routes, each on and off again", when, len(routes)), want, want)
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

	try("into a tunnel with no address", unix.ENETUNREACH, into(append(slices.Clone(parts4), subnet)...)...)
	say("an IPv4 address", kernel.address(name, own4, true), nil)
	try("with that address", nil, into(append(slices.Clone(parts4), subnet)...)...)
	try("with that address alone", unix.ENETUNREACH, into(parts6...)...)
	say("an IPv6 address", kernel.address(name, own6, true), nil)
	say("the same again", kernel.address(name, own6, true), nil)
	try("with both", nil, into(parts6...)...)
	if t.Failed() {
		// the other way to keep IPv6 in: a route that refuses it at once. It would outlast a crash, so ur has not taken it
		for _, half := range parts6 {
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
	say("a range that has no route leans on nothing", kernel.lean(into(netip.MustParsePrefix("100.127.253.0/24"))[0], next4), unix.ESRCH)
	say("nor does an address that has none", kernel.lean(into(netip.MustParsePrefix("100.127.252.9/32"))[0], next4), unix.ESRCH)
	held, _ = kernel.table()
	still4, _ := (&tunnel{index: index}).ownDefaults(held)
	say("this computer's default route is as before", map[bool]error{false: errors.New("it changed")}[still4 == own4Way], nil)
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
	say("withdraw the ipv6 address on a live interface", kernel.address(name, own6, false), nil)
	say("the ipv6 address is absent", kernel.address(name, own6, false), unix.EADDRNOTAVAIL)
}
