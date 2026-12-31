//go:build darwin

// The utun's own addresses, on a kernel that refuses what xnu does (tun_darwin_test.go's recorder).

package cli

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

// The root cause of the owner's second try, 2026-12-29, where the daemon has the right itself: xnu takes no route into a
// utun that has no address of the route's family. So no route of the network went on before the device had claimed an
// address, and no default route went on on a Mac with IPv6, until the translator had given the utun its address.
func TestTunDarwinGivesTheUtunAnAddressOfEachFamily(t *testing.T) {
	world := newTestDarwinDualWorld(t)
	iface := world.open(t)
	block := netip.MustParsePrefix("100.70.0.0/16")
	if err := iface.SetAddresses(nil); err != nil {
		t.Fatal(err)
	}
	if left, err := iface.SetRoutes([]netip.Prefix{block}); len(left) != 0 || err != nil {
		t.Fatalf("left %v, %v", left, err)
	}
	if on, err := iface.SetExits(true); !on || err != nil {
		t.Fatalf("%v, %v", on, err)
	}
	if !slices.Equal(world.kernel.addresses, []netip.Addr{urTunOwnIpv4, urTunOwnIpv6}) {
		t.Fatalf("the utun has %v", world.kernel.addresses)
	}

	// the person claims an address: every IPv4 route has programs use it before the utun's own goes, and stays on
	world.kernel.take()
	claimed := netip.MustParseAddr("100.70.9.9")
	if err := iface.SetAddresses([]netip.Addr{claimed}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(world.kernel.addresses, []netip.Addr{urTunOwnIpv6, claimed}) || 0 < len(world.kernel.stale()) {
		t.Fatalf("the utun has %v, and an address that is gone serves %v", world.kernel.addresses, world.kernel.stale())
	}
	if calls := world.kernel.take(); !slices.Equal(calls, []string{"add address 100.70.9.9"}) {
		t.Fatalf("calls %v", calls)
	}
}

// The root cause of a carved address nobody would reach on another network whose gateway has the same address, as many
// homes' do: the host route read as the one wanted, and went on having programs call from the first network's address.
func TestTunDarwinNetworkWithTheSameGatewayGetsNewHostRoutes(t *testing.T) {
	world := newTestDarwinWorld(t)
	iface := world.open(t)
	world.kernel.table[0].source = netip.MustParseAddr("192.0.2.9")
	if err := iface.SetCarved([]netip.Addr{netip.MustParseAddr("203.0.113.53")}); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"192.0.2.9", "192.0.2.77"} {
		world.kernel.table[0].source = netip.MustParseAddr(source)
		if on, err := iface.SetExits(true); !on || err != nil {
			t.Fatalf("%v, %v", on, err)
		}
	}
	calls := slices.DeleteFunc(world.kernel.take(), func(call string) bool { return !strings.Contains(call, "host route") })
	if !slices.Equal(calls, []string{"add host route 203.0.113.53 by 192.0.2.1 on 4", "delete host route 203.0.113.53 by 192.0.2.1 on 4",
		"add host route 203.0.113.53 by 192.0.2.1 on 4"}) {
		t.Fatalf("calls %q", calls)
	}
}

// Where the utun takes no IPv6 address, a Mac with IPv6 keeps all of its default traffic, and hears why.
func TestTunDarwinHoldsDefaultTrafficWithoutAnIpv6Address(t *testing.T) {
	world := newTestDarwinDualWorld(t)
	world.system.kernel = &testDarwinIpv6RefusingKernel{testDarwinKernel: world.kernel}
	iface := world.open(t)
	on, err := iface.SetExits(true)
	if on || err == nil || !strings.Contains(err.Error(), "the utun took no IPv6 address: "+unix.EPERM.Error()) {
		t.Fatalf("%v, %v", on, err)
	}
	if 0 < len(iface.exitsParts) {
		t.Fatalf("on: %v", iface.exitsParts)
	}
}

type testDarwinIpv6RefusingKernel struct {
	*testDarwinKernel
}

func (self *testDarwinIpv6RefusingKernel) AddIpv6Address(name string, address netip.Addr) error {
	return unix.EPERM
}

// The same root cause where the helper has the right: what is asked of it has an address of each family that the asked
// routes need, the network's own where it gives one, and the utun's else.
func TestTunHelperGivesTheTunnelAnAddressOfEachFamily(t *testing.T) {
	_, helper, iface := openTestTunHelper(t)
	expect := func(when string, want ...netip.Addr) {
		t.Helper()
		if got := helper.last(t).Addresses; !slices.Equal(got, want) {
			t.Errorf("%s: %v", when, got)
		}
	}
	claimed, translator := netip.MustParseAddr("100.70.1.7"), netip.MustParseAddr("fd12::1")
	if _, err := iface.SetRoutes(testPrefixes("100.70.0.0/16")); err != nil {
		t.Fatal(err)
	}
	expect("the network's routes", urTunOwnIpv4)
	if on, err := iface.SetExits(true); !on || err != nil {
		t.Fatalf("%v, %v", on, err)
	}
	expect("default traffic", urTunOwnIpv4, urTunOwnIpv6)
	if err := iface.SetAddresses([]netip.Addr{claimed}); err != nil {
		t.Fatal(err)
	}
	expect("a claimed address", claimed, urTunOwnIpv6)
	if err := iface.SetTranslator(translator, netip.MustParsePrefix("fd12:0:0:1::/96")); err != nil {
		t.Fatal(err)
	}
	expect("the translator's", claimed, translator)
}

// Two accounts of one Mac: the second's tunnel has the next of the few, also where the first took the one that both had
// chosen in between. The second hears of that once, and its next sync has the next.
func TestTunHelperTakesTheNextAddressBesideAnotherAccounts(t *testing.T) {
	_, helper, iface := openTestTunHelper(t)
	helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done {
		done := &tunhelper.Done{}
		if slices.Contains(wanted.Addresses, urTunOwnIpv4) {
			done.FailedCount = 2
			done.Refuse(tunhelper.ChangeAddress, false, unix.EADDRINUSE)
			done.Refuse(tunhelper.ChangeRoute, false, unix.ENETUNREACH)
		}
		return done
	}
	iface.host.ownAddresses = func() (netip.Addr, netip.Addr) {
		held := []netip.Addr{urTunOwnIpv4, urTunOwnIpv6}
		return urTunFreeAddress(urTunOwnIpv4, held), urTunFreeAddress(urTunOwnIpv6, held)
	}
	block := testPrefixes("100.70.0.0/16")
	if _, err := iface.SetRoutes(block); err == nil ||
		err.Error() != "macOS refused IPv4's address, 1: address already in use; IPv4's route, 1: network is unreachable" {
		t.Fatalf("%v", err)
	}
	if _, err := iface.SetRoutes(block); err != nil {
		t.Fatal(err)
	}
	if got := helper.last(t).Addresses; !slices.Equal(got, []netip.Addr{urTunOwnIpv4.Next()}) {
		t.Fatalf("the second account's tunnel has %v", got)
	}
}

// A device's 8 addresses, the translator's and the utun's own are within what the helper takes.
func TestTunHelperTakesEveryAddressThereMayBe(t *testing.T) {
	addresses := []netip.Addr{urTunOwnIpv6, netip.MustParseAddr("fd12::1")}
	for i, address := 0, netip.MustParseAddr("100.70.1.1"); i < 8; i, address = i+1, address.Next() {
		addresses = append(addresses, address)
	}
	if err := (&tunhelper.Set{Addresses: addresses}).Check(); err != nil {
		t.Fatal(err)
	}
}

// What the helper says of a refusal reaches the person: which route, and the kernel's reason.
func TestTunHelperSaysWhatMacosRefused(t *testing.T) {
	_, helper, iface := openTestTunHelper(t)
	helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done {
		done := &tunhelper.Done{}
		if wanted.DefaultTraffic {
			done.DefaultTraffic = tunhelper.DefaultRefused
			done.Refuse(tunhelper.ChangeDefault, true, unix.ENETUNREACH)
			done.Refuse(tunhelper.ChangeDefault, true, unix.ENETUNREACH)
		}
		return done
	}
	if on, err := iface.SetExits(true); on || err == nil || err.Error() != "macOS refused IPv6's default route, 2: network is unreachable" {
		t.Fatalf("%v, %v", on, err)
	}
}

// This daemon, where it runs as root, writes the very messages that the helper writes, which try-on-a-mac.sh shows on a
// real kernel (TestMessagesAreTheDaemonsToo).
func TestTunDarwinWritesTheHelpersMessages(t *testing.T) {
	half, block := netip.MustParsePrefix("8000::/1"), netip.MustParsePrefix("100.72.0.0/16")
	resolver4, gateway4 := netip.MustParseAddr("198.51.100.53"), netip.MustParseAddr("192.0.2.1")
	resolver6, gateway6 := netip.MustParseAddr("2001:db8::53"), netip.MustParseAddr("fe80::1")
	written := ""
	for _, message := range []*route.RouteMessage{
		urTunDarwinRouteMessage(unix.RTM_ADD, 4, half, 77, 0), urTunDarwinRouteMessage(unix.RTM_ADD, 4, block, 77, 0),
		urTunDarwinHostRouteMessage(unix.RTM_ADD, 4, resolver4, gateway4, 77, 0),
		urTunDarwinHostRouteMessage(unix.RTM_ADD, 4, resolver6, gateway6, 77, 0),
		urTunDarwinHostRouteMessage(unix.RTM_DELETE, 4, resolver6, gateway6, 77, 0),
		urTunDarwinLeanMessage(4, block, netip.MustParseAddr("100.72.3.7"), 77, 0),
	} {
		wire, err := message.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		written += fmt.Sprintf("%x\n", bytes.TrimRight(wire, "\x00"))
	}
	if want, err := os.ReadFile("testdata/tun_darwin_messages.txt"); err != nil || written != string(want) {
		t.Fatalf("%v, wrote\n%s", err, written)
	}
}

// The root cause of a host whose default route could go into the tun and away with it: the route that a change means may be
// gone, taken off by another program, and xnu then changes the default route instead. With the tun's scope it finds none but
// the tun's.
func TestTunDarwinAChangeStaysOnTheTun(t *testing.T) {
	for _, to := range []string{"192.0.2.7/32", "100.72.0.0/16", "128.0.0.0/1"} {
		message := urTunDarwinLeanMessage(4, netip.MustParsePrefix(to), netip.MustParseAddr("100.72.3.7"), 77, 0)
		if message.Type != unix.RTM_CHANGE || message.Flags&unix.RTF_IFSCOPE == 0 || message.Index != 4 {
			t.Errorf("%s: type %d, flags %#x, interface %d", to, message.Type, message.Flags, message.Index)
		}
	}
}

// Everybody's utun has the same, since a web page may see them. A second person's beside the first's has the next.
func TestTunDarwinOwnAddressesTellNobodyApart(t *testing.T) {
	for _, first := range []netip.Addr{urTunOwnIpv4, urTunOwnIpv6} {
		if !tunhelper.AddressAllowed(first) {
			t.Errorf("the helper takes no %s", first)
		}
		if address := urTunFreeAddress(first, nil); address != first {
			t.Errorf("one drew %s", address)
		}
		held := []netip.Addr{}
		for range urTunOwnCount {
			address := urTunFreeAddress(first, held)
			if slices.Contains(held, address) {
				t.Errorf("%s is taken", address)
			}
			held = append(held, address)
		}
	}
	// no network's block is there (§17.4)
	if !netip.MustParsePrefix("100.64.0.0/16").Contains(urTunOwnIpv4) {
		t.Errorf("%s may be a network's", urTunOwnIpv4)
	}
}
