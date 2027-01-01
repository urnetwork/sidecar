// The helper's own calls on the real kernel, in a network namespace that this test makes and that ends with it: no route,
// rule or interface of the computer is touched. It needs root, or a kernel that lets everybody make such a namespace
// beside a user namespace; elsewhere it's skipped. try-on-linux.sh runs it first, as root. What the other tests take from
// Linux' source, this one asks Linux.

package main

import (
	"encoding/binary"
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
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

const insideNamespace = "UR_TUN_HELPER_TEST_NAMESPACE"

// Runs the test name again in a network namespace of its own, and answers whether this is that run.
func inNamespace(t *testing.T, name string) bool {
	t.Helper()
	if os.Getenv(insideNamespace) != "" {
		return true
	}
	command := exec.Command("/proc/self/exe", "-test.run", "^"+name+"$", "-test.v")
	command.Env = append(os.Environ(), insideNamespace+"=1")
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	if os.Geteuid() != 0 {
		command.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
		command.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
		command.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
	}
	output, err := command.CombinedOutput()
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(line, "  ") {
			fmt.Println(line)
		}
	}
	switch {
	case err != nil && len(output) == 0:
		t.Skipf("this kernel gives this account no namespace of its own: %v", err)
	case err != nil:
		t.Errorf("%v\n%s", err, output)
	case strings.Contains(string(output), "--- SKIP"):
		t.Skipf("%s", output)
	}
	return false
}

// A network of the namespace's own: an interface with an address of each family and a default route by a gateway on it. It
// carries nothing, and a socket finds its way without sending.
func testNetwork(t *testing.T, kernel *linuxKernel) int {
	t.Helper()
	link := make([]byte, unix.SizeofIfInfomsg)
	link = append(link, attribute(unix.IFLA_IFNAME, []byte("net0\x00"))...)
	link = append(link, attribute(unix.IFLA_LINKINFO, attribute(unix.IFLA_INFO_KIND, []byte("dummy")))...)
	if err := kernel.ask(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, link); err != nil {
		t.Skipf("no interface to try with: %v", err)
	}
	index := 0
	for _, name := range []string{"lo", "net0"} {
		found, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		index = found.Index
		up := make([]byte, unix.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(up[4:8], uint32(index))
		binary.NativeEndian.PutUint32(up[8:12], unix.IFF_UP)
		binary.NativeEndian.PutUint32(up[12:16], unix.IFF_UP)
		if err := kernel.ask(unix.RTM_NEWLINK, 0, up); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ address, link string }{{"192.0.2.9", "192.0.2.0/24"}, {"2001:db8:1::9", "2001:db8:1::/64"}} {
		if err := kernel.address(index, netip.MustParseAddr(c.address), true); err != nil {
			t.Fatal(err)
		}
		if err := kernel.route(route{Table: unix.RT_TABLE_MAIN, To: netip.MustParsePrefix(c.link), Index: index}, true); err != nil {
			t.Fatal(err)
		}
	}
	defaultRoutes(t, kernel, index, true)
	return index
}

// Puts that network's default routes on, by its gateways, as another program does, or takes them off.
func defaultRoutes(t *testing.T, kernel *linuxKernel, index int, on bool) {
	t.Helper()
	for _, text := range []string{"192.0.2.1", "2001:db8:1::1"} {
		gateway := netip.MustParseAddr(text)
		body := routeBody(route{Table: unix.RT_TABLE_MAIN, To: netip.PrefixFrom(gateway, 0).Masked(), Index: index}, on)
		body[5] = unix.RTPROT_BOOT
		if on {
			body[6] = unix.RT_SCOPE_UNIVERSE
		}
		if err := kernel.change(unix.RTM_NEWROUTE, unix.RTM_DELROUTE, on, append(body, attribute(unix.RTA_GATEWAY, gateway.AsSlice())...)); err != nil {
			t.Fatal(err)
		}
	}
}

// The interface by which a socket reaches host now, bound to the one at index where that isn't 0, or what it hears.
func aim(host string, port string, index int) (string, error) {
	dialer := &net.Dialer{Control: func(network string, address string, conn syscall.RawConn) error {
		var bindErr error
		err := conn.Control(func(fd uintptr) {
			if index != 0 {
				bindErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, index)
			}
		})
		return errors.Join(err, bindErr)
	}}
	conn, err := dialer.Dial("udp", net.JoinHostPort(host, port))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	links, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, link := range links {
		addresses, _ := link.Addrs()
		for _, address := range addresses {
			if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Addr() == local.WithZone("") {
				return link.Name, nil
			}
		}
	}
	return "", fmt.Errorf("from %v, which no interface has", local)
}

func TestRealKernelTakesWhatTheTunnelNeeds(t *testing.T) {
	if !inNamespace(t, "TestRealKernelTakesWhatTheTunnelNeeds") {
		return
	}
	check := func(what string, err error) {
		if err != nil {
			fmt.Printf("  NO   %s: %v\n", what, err)
			t.Fail()
			return
		}
		fmt.Println("  yes ", what)
	}
	kernel := &linuxKernel{busPath: "/nonexistent", ipv6ConfPath: "/proc/sys/net/ipv6/conf"}
	network := testNetwork(t, kernel)
	// the kernel adds its own routes to a new address a little later, and takes them off again by itself
	routes := func() ([]heldRoute, error) {
		held, err := kernel.routes()
		return slices.DeleteFunc(held, func(held heldRoute) bool { return held.protocol == unix.RTPROT_KERNEL }), err
	}
	before, err := routes()
	if err != nil {
		t.Fatal(err)
	}
	beforeRules, _ := kernel.rules()
	helper := &helper{kernel: &testLinkDns{linuxKernel: kernel, t: t}, runDirectory: t.TempDir()}
	tunnel, device, err := helper.open()
	if err != nil {
		check("a tunnel opens", err)
		return
	}
	defer device.Close()
	check(tunnel.name+" opens", nil)

	ways := func(when string, wants map[string][2]string) {
		for host, want := range wants {
			for i, index := range []int{0, network} {
				who := []string{"a program", "a socket bound to net0"}[i]
				way, err := aim(host, "443", index)
				if err == nil && way != want[i] {
					err = fmt.Errorf("it goes by %s, not %s", way, want[i])
				}
				check(fmt.Sprintf("%s, %s reaches %s by %s", when, who, host, want[i]), err)
			}
		}
	}
	ways("with no route of the tunnel's", map[string][2]string{"198.51.100.7": {"net0", "net0"}, "2001:db8:2::7": {"net0", "net0"}})

	wanted := &tunhelper.Set{
		Addresses: []netip.Addr{netip.MustParseAddr("100.127.255.1"), netip.MustParseAddr("fd12:3456:789a::1")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("100.127.255.0/24"), netip.MustParsePrefix("fd12:3456:789a::/64")},
		Keep:      []netip.Addr{netip.MustParseAddr("198.51.100.53"), netip.MustParseAddr("2001:db8:2::53")},
	}
	set := func(what string, defaultTraffic bool) {
		wanted.DefaultTraffic = defaultTraffic
		wanted.TunnelDns = defaultTraffic
		wanted.Resolver = netip.MustParseAddr("100.127.255.53")
		done := tunnel.set(wanted)
		if why := done.Why(); why != "" || done.FailedCount != 0 || done.LeftCount != 0 || (done.DefaultTraffic == tunhelper.DefaultOn) != defaultTraffic {
			check(what, fmt.Errorf("%+v, Linux refused %q", *done, why))
			return
		}
		check(what, nil)
	}
	set("the network's addresses and routes go on", false)
	ways("with the network's routes", map[string][2]string{"198.51.100.7": {"net0", "net0"}, "100.127.255.9": {tunnel.name, "net0"}})
	set("default traffic goes on", true)
	heldRoutes, err := kernel.routes()
	for _, want := range tunnel.routes {
		if !slices.ContainsFunc(heldRoutes, func(other heldRoute) bool { return other.is(want) }) {
			err = errors.Join(err, fmt.Errorf("%v isn't there", want))
		}
	}
	check("each route reads back as it was written", err)
	held, err := kernel.rules()
	for _, want := range tunnel.rules {
		if !slices.ContainsFunc(held, func(other heldRule) bool { return other.is(want) }) {
			err = errors.Join(err, fmt.Errorf("%v isn't there", want))
		}
	}
	check("each rule reads back as it was written", err)
	ways("with default traffic", map[string][2]string{
		"198.51.100.7": {tunnel.name, "net0"}, "2001:db8:2::7": {tunnel.name, "net0"}, "64:ff9b::1": {tunnel.name, "net0"},
		// public resolvers and public prefixes on the local link
		"198.51.100.53": {tunnel.name, "net0"}, "2001:db8:2::53": {tunnel.name, "net0"}, "192.0.2.77": {tunnel.name, "net0"}, "2001:db8:1::77": {tunnel.name, "net0"},
	})
	// The fixed local networks stay out while direct port 53 is
	// captured. A look-up on a bound socket still skips the tunnel.
	for _, host := range []string{"10.0.0.53", "100.71.2.53", "fc00::53"} {
		for _, c := range []struct {
			port  string
			index int
			want  string
		}{
			{port: "443", want: "net0"}, {port: "53", want: tunnel.name}, {port: "53", index: network, want: "net0"},
		} {
			way, err := aim(host, c.port, c.index)
			if err == nil && way != c.want {
				err = fmt.Errorf("uses %s instead of %s", way, c.want)
			}
			check(fmt.Sprintf("port %s to %s bound to %d uses %s", c.port, host, c.index, c.want), err)
		}
	}
	set("the same again", true)
	defaultRoutes(t, kernel, network, false)
	set("default traffic stays on while the computer has no network", true)
	defaultRoutes(t, kernel, network, true)
	ways("with a network again, before the helper hears of it", map[string][2]string{
		"198.51.100.7": {tunnel.name, "net0"}, "2001:db8:2::7": {tunnel.name, "net0"},
	})
	kernel.rule(tunnel.rules[1], false)
	kernel.route(tunnel.routes[len(tunnel.routes)-1], false)
	set("what another program took off goes on again", true)
	ways("then", map[string][2]string{"198.51.100.7": {tunnel.name, "net0"}, "2001:db8:2::53": {tunnel.name, "net0"}})
	set("default traffic comes off", false)
	ways("after it", map[string][2]string{"198.51.100.7": {"net0", "net0"}, "2001:db8:2::7": {"net0", "net0"}})

	nothingLeft := func(what string) {
		after, err := routes()
		afterRules, rulesErr := kernel.rules()
		if !slices.Equal(after, before) || !slices.Equal(afterRules, beforeRules) {
			err = errors.Join(err, fmt.Errorf("before %v %v, now %v %v", before, beforeRules, after, afterRules))
		}
		check(what, errors.Join(err, rulesErr))
	}
	set("default traffic goes on once more", true)
	tunnel.close()
	nothingLeft("the tunnel's end leaves nothing, though its descriptor is still open")

	// a run that is killed: the kernel closes its files, and the interface goes with the descriptor
	dead, deadDevice, err := helper.open()
	if err != nil {
		check("another tunnel opens", err)
		return
	}
	if done := dead.set(wanted); done.DefaultTraffic != tunhelper.DefaultOn {
		check("another tunnel takes default traffic", fmt.Errorf("%+v", *done))
	}
	dead.carrying.Close()
	deadDevice.Close()
	ways("after a killed run", map[string][2]string{"198.51.100.7": {"net0", "net0"}, "2001:db8:2::7": {"net0", "net0"}})
	helper.clearLeft()
	nothingLeft("the next run takes off what a killed one left")
}

// A router advertisement (RFC 4861) that offers a default route, a range to have an address in and another route (RFC 4191),
// and a redirect in the gateway's name (RFC 792): 198.51.100.7 is better reached by 192.0.2.66. The header that the
// descriptor has in front of each packet is all zeros.
func testAdvertisement() []byte {
	from, to := netip.MustParseAddr("fe80::1").As16(), netip.MustParseAddr("ff02::1").As16()
	prefix, route := netip.MustParseAddr("2001:db8:77::").As16(), netip.MustParseAddr("2001:db8:88::").As16()
	// kind, code, sum, hops, flags, lifetime, two timers
	body := []byte{134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0}
	// 64 bits, on the link and for addresses, for an hour; and a route of 64
	body = append(append(body, 3, 4, 64, 0xc0, 0, 0, 0x0e, 0x10, 0, 0, 0x0e, 0x10, 0, 0, 0, 0), prefix[:]...)
	body = append(append(body, 24, 3, 64, 0, 0, 0, 0x0e, 0x10), route[:]...)
	header := append(append([]byte{0x60, 0, 0, 0, 0, uint8(len(body)), 58, 255}, from[:]...), to[:]...)
	binary.BigEndian.PutUint16(body[2:4], testChecksum(slices.Concat(from[:], to[:], []byte{0, 0, 0, uint8(len(body)), 0, 0, 0, 58}, body)))
	return slices.Concat(make([]byte, 10), header, body)
}

func testRedirect() []byte {
	packet := func(from string, to string, body []byte) []byte {
		source, destination := netip.MustParseAddr(from).As4(), netip.MustParseAddr(to).As4()
		header := append(append([]byte{0x45, 0, 0, uint8(20 + len(body)), 0, 1, 0, 0, 64, 1, 0, 0}, source[:]...), destination[:]...)
		binary.BigEndian.PutUint16(header[10:12], testChecksum(header))
		return append(header, body...)
	}
	// the packet it is about: an answer to a ping, which the kernel sends without a socket (icmp_err)
	body := append([]byte{5, 1, 0, 0, 192, 0, 2, 66}, packet("192.0.2.9", "198.51.100.7", []byte{0, 0, 0xff, 0xff, 0, 0, 0, 0})...)
	binary.BigEndian.PutUint16(body[2:4], testChecksum(body))
	return append(make([]byte, 10), packet("192.0.2.1", "192.0.2.9", body)...)
}

func testChecksum(data []byte) uint16 {
	sum := uint32(0)
	for i, value := range data {
		sum += uint32(value) << (8 * (1 - i%2))
	}
	for 0xffff < sum {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// The gateway by which the kernel reaches 198.51.100.7 now, a redirect counted.
func testGateway(t *testing.T) string {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	message := make([]byte, unix.SizeofNlMsghdr+unix.SizeofRtMsg)
	message = append(message, attribute(unix.RTA_DST, []byte{198, 51, 100, 7})...)
	binary.NativeEndian.PutUint32(message[0:4], uint32(len(message)))
	binary.NativeEndian.PutUint16(message[4:6], unix.RTM_GETROUTE)
	binary.NativeEndian.PutUint16(message[6:8], unix.NLM_F_REQUEST)
	message[unix.SizeofNlMsghdr], message[unix.SizeofNlMsghdr+1] = unix.AF_INET, 32
	if err := unix.Sendto(fd, message, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 4096)
	count, _, err := unix.Recvfrom(fd, answer, 0)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(answer[:count])
	if err != nil || len(messages) != 1 || messages[0].Header.Type != unix.RTM_NEWROUTE {
		t.Fatalf("%v, %v", messages, err)
	}
	gateway, _ := netip.AddrFromSlice(parseAttributes(messages[0].Data[unix.SizeofRtMsg:])[unix.RTA_GATEWAY])
	return gateway.String()
}

// What a packet that is written into the descriptor sets in the computer: nothing. The same packets in an interface with
// the kernel's own settings show that they are heard at all.
func TestRealKernelTakesNoSettingsFromPackets(t *testing.T) {
	if !inNamespace(t, "TestRealKernelTakesNoSettingsFromPackets") {
		return
	}
	// what the kernel begins with, whatever the computer has: a filter of 2 for all interfaces would win over the tunnel's
	for setting, value := range map[string]string{"accept_redirects": "1", "rp_filter": "0"} {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/all/"+setting, []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// and a new interface hears of routes in an advertisement, which Linux leaves off and some networks' settings turn on
	wants := []string{"2001:db8:77::/64", "198.51.100.7 by 192.0.2.66"}
	err := os.WriteFile("/proc/sys/net/ipv6/conf/default/accept_ra_rt_info_max_plen", []byte("64"), 0o644)
	switch {
	case err == nil:
		wants = append(wants, "2001:db8:88::/64")
	case !errors.Is(err, os.ErrNotExist): // a kernel without CONFIG_IPV6_ROUTE_INFO hears of none
		t.Fatal(err)
	}
	kernel := &linuxKernel{busPath: "/nonexistent", ipv6ConfPath: "/proc/sys/net/ipv6/conf"}
	network := testNetwork(t, kernel)
	state := func() string {
		held, err := kernel.routes()
		links, linksErr := net.Interfaces()
		if err != nil || linksErr != nil {
			t.Fatal(err, linksErr)
		}
		lines := []string{"198.51.100.7 by " + testGateway(t)}
		for _, link := range links {
			addresses, _ := link.Addrs()
			lines = append(lines, fmt.Sprint(link.Name, " ", link.MTU, " ", addresses))
		}
		for _, other := range held {
			lines = append(lines, fmt.Sprintf("table %d: %v by %d, protocol %d", other.Table, other.To, other.Index, other.protocol))
		}
		slices.Sort(lines)
		return strings.Join(lines, "\n")
	}
	hear := func(device *os.File) (string, string) {
		// the kernel puts its own routes of a new address on a little later
		time.Sleep(time.Second)
		before := state()
		for _, packet := range [][]byte{testAdvertisement(), testRedirect()} {
			if _, err := device.Write(packet); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Second)
		return before, state()
	}
	plain, _, index, err := kernel.open()
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.up(index); err != nil {
		t.Fatal(err)
	}
	_, after := hear(plain)
	for _, want := range wants {
		if !strings.Contains(after, want) {
			t.Fatalf("an interface with the kernel's own settings doesn't take %s: %s", want, after)
		}
	}
	plain.Close()
	// a new route knows nothing of a redirect
	defaultRoutes(t, kernel, network, false)
	defaultRoutes(t, kernel, network, true)
	helper := &helper{kernel: &testLinkDns{linuxKernel: kernel, t: t}, runDirectory: t.TempDir()}
	tunnel, device, err := helper.open()
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	for _, defaultTraffic := range []bool{false, true} {
		done := tunnel.set(&tunhelper.Set{
			Addresses:      []netip.Addr{netip.MustParseAddr("100.127.255.1"), netip.MustParseAddr("fd12:3456:789a::1")},
			DefaultTraffic: defaultTraffic, TunnelDns: defaultTraffic,
			// so that it keeps the gateway's way
			Keep: []netip.Addr{netip.MustParseAddr("198.51.100.7")},
		})
		if done.FailedCount != 0 {
			t.Fatalf("%+v, Linux refused %q", *done, done.Why())
		}
		if before, after := hear(device); before != after {
			fmt.Printf("  NO   a router's packets in the tunnel change nothing, with default traffic %v\n", defaultTraffic)
			t.Fatalf("before\n%s\n\nafter\n%s", before, after)
		}
		fmt.Printf("  yes  a router's packets in the tunnel change nothing, with default traffic %v\n", defaultTraffic)
	}
}

// A network namespace has no system bus. Reach the test bus for this
// link only. All routes, rules and interfaces still go to the kernel.
type testLinkDns struct {
	*linuxKernel
	t *testing.T
}

// A fresh bus accepts the operations for one link update.
func (self *testLinkDns) names(index int, zones []string, resolver netip.Addr, mdns bool) error {
	path, _ := testBus(self.t, nil)
	return setResolved(path, index, zones, resolver, mdns)
}
