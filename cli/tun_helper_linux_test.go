//go:build linux

// ur tun by way of its root helper on Linux, over the test's own helper (tun_helper_unix_test.go) and a recorded host
// (tun_linux_test.go): the sockets' binding, what holds default traffic, and the search on the link.
// cli/ur-tun-helper has the real one's tests.

package cli

import (
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/tunhelper"
)

// Linux' system of a person's daemon, over a recorded host, with helper to call. bound is each binding of connect's sockets.
func testTunHelperLinuxSystem(t *testing.T, helper *testTunHelper) (*urTunHelperSystem, *testTunNetlink, *[][2]uint32) {
	t.Helper()
	recorded, netlink := newTestTunLinuxExits(t)
	helper.device = "ur0"
	bound := &[][2]uint32{}
	return &urTunHelperSystem{
		urTunLinuxSystem: recorded.system,
		privileged:       func() bool { return false },
		socketPath:       helper.socketPath,
		device: func(file *os.File) (tun.Device, error) {
			file.Close()
			return newTestTunIdleDevice(), nil
		},
		setEgressInterface: func(index4 uint32, index6 uint32) { *bound = append(*bound, [2]uint32{index4, index6}) },
		mayBind:            func(index int) bool { return true },
	}, netlink, bound
}

func openTestTunHelperLinux(t *testing.T, change func(system *urTunHelperSystem)) (*urTunHelperLinuxInterface, *testTunHelper, *[][2]uint32) {
	t.Helper()
	helper := newTestTunHelper(t)
	system, _, bound := testTunHelperLinuxSystem(t, helper)
	if change != nil {
		change(system)
	}
	opened, err := system.Open("ur-test", connect.DefaultTunnelMtu)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { opened.Close() })
	return opened.(*urTunHelperLinuxInterface), helper, bound
}

// The helper says how many routes another interface has, and ur ifconfig says which: the tables have them, but this computer's
// own addresses and default traffic's.
func TestTunHelperLinuxNamesTheRoutesThatAnotherHas(t *testing.T) {
	iface, helper, _ := openTestTunHelperLinux(t, func(system *urTunHelperSystem) {
		held := func(table uint32, to string) urTunLinuxRoute {
			return urTunLinuxRoute{family: unix.AF_INET, table: table, routeType: unix.RTN_UNICAST, dst: netip.MustParsePrefix(to), oifs: []int{2}}
		}
		system.netlink.(*testTunNetlink).routes = []urTunLinuxRoute{
			held(unix.RT_TABLE_MAIN, "0.0.0.0/0"), held(unix.RT_TABLE_LOCAL, "100.70.0.0/16"), held(system.settings.ExitsTable, "100.70.0.0/16"),
			held(52, "100.72.3.9/32"), held(unix.RT_TABLE_MAIN, "10.0.0.0/8"),
		}
	})
	helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done { return &tunhelper.Done{LeftCount: 2} }
	left, err := iface.SetRoutes(testPrefixes("100.70.0.0/16", "100.72.3.9/32", "10.7.0.0/16"))
	if !slices.Equal(left, testPrefixes("100.72.3.9/32", "10.7.0.0/16")) || err != nil {
		t.Fatalf("left %v, %v", left, err)
	}
}

// The daemon's sockets are bound before default traffic is asked for, and let go after it is off. The tunnel gets no address
// of ur's choosing: Linux takes a route into an interface that has none.
func TestTunHelperLinuxBindsBeforeDefaultTraffic(t *testing.T) {
	iface, helper, bound := openTestTunHelperLinux(t, nil)
	boundWhenAsked := 0
	helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done {
		if wanted.DefaultTraffic {
			boundWhenAsked = len(*bound)
			return &tunhelper.Done{Names: true, DefaultTraffic: tunhelper.DefaultOn}
		}
		return &tunhelper.Done{Names: true}
	}
	if _, err := iface.SetRoutes(testPrefixes("100.70.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if on, err := iface.SetExits(true); !on || err != nil || boundWhenAsked != 1 || (*bound)[0] != [2]uint32{2, 2} {
		t.Fatalf("%v, %v, bound %v, %d of it when asked", on, err, *bound, boundWhenAsked)
	}
	if got := helper.last(t); 0 < len(got.Addresses) || !got.DefaultTraffic {
		t.Fatalf("asked for %+v", got)
	}
	if on, err := iface.SetExits(false); on || err != nil || !slices.Equal(*bound, [][2]uint32{{2, 2}, {0, 0}}) {
		t.Fatalf("%v, %v, bound %v", on, err, *bound)
	}
}

// The root cause of traffic beside the tunnel each time a computer changes its network: between the two it has no default
// route, and the daemon asked for default traffic to go off, so that the next network carried it until a sync. It stays
// asked for, the sockets stay bound, and they follow to the next network's interface.
func TestTunHelperLinuxHoldsBetweenTwoNetworks(t *testing.T) {
	var netlink *testTunNetlink
	iface, helper, bound := openTestTunHelperLinux(t, func(system *urTunHelperSystem) { netlink = system.netlink.(*testTunNetlink) })
	helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done {
		if wanted.DefaultTraffic {
			return &tunhelper.Done{Names: true, DefaultTraffic: tunhelper.DefaultOn}
		}
		return &tunhelper.Done{Names: true}
	}
	sync := func(when string, want ...[2]uint32) {
		t.Helper()
		if on, err := iface.SetExits(true); !on || err != nil || !helper.last(t).DefaultTraffic || !slices.Equal(*bound, want) {
			t.Fatalf("%s: %v, %v, asked for %+v, bound %v", when, on, err, helper.last(t), *bound)
		}
	}
	sync("on the first network", [2]uint32{2, 2})
	defaultRoute := testTunLinuxIpv6DefaultRoute()
	defaultRoute.family, defaultRoute.dst, defaultRoute.oifs = unix.AF_INET, netip.MustParsePrefix("0.0.0.0/0"), []int{2}
	netlink.replaceRoutes(func(route urTunLinuxRoute) bool { return route.dst.Bits() == 0 })
	sync("with no network", [2]uint32{2, 2})
	netlink.replaceRoutes(func(urTunLinuxRoute) bool { return false }, defaultRoute)
	sync("on the same network again", [2]uint32{2, 2})
	if on, err := iface.SetExits(false); on || err != nil || helper.last(t).DefaultTraffic {
		t.Fatalf("off: %v, %v", on, err)
	}
}

// What holds default traffic says so, and nothing is asked of the helper but to leave it off.
func TestTunHelperLinuxHoldsDefaultTraffic(t *testing.T) {
	for name, c := range map[string]struct {
		change func(system *urTunHelperSystem)
		answer string
		want   error
	}{
		"a kernel before 5.7": {change: func(system *urTunHelperSystem) { system.mayBind = func(int) bool { return false } }, want: errUrTunExitsNoBinding},
		"a strict path filter": {change: func(system *urTunHelperSystem) {
			system.ipv4ConfPath = testTunReversePathFilters(t, map[string]int{"all": 0, "eth0": 1})
		}, want: errUrTunExitsStrictReversePath},
		"no way out":        {change: func(system *urTunHelperSystem) { system.netlink = &testTunNetlink{} }, want: errUrTunExitsNoDefault},
		"another account's": {answer: tunhelper.DefaultHalfInUse, want: errUrTunExitsTaken},
	} {
		iface, helper, bound := openTestTunHelperLinux(t, c.change)
		helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done {
			if wanted.DefaultTraffic {
				return &tunhelper.Done{DefaultTraffic: c.answer}
			}
			return &tunhelper.Done{Names: true}
		}
		if on, err := iface.SetExits(true); on || !errors.Is(err, c.want) || helper.last(t).DefaultTraffic {
			t.Errorf("%s: %v, %v", name, on, err)
		}
		if 0 < len(*bound) && (*bound)[len(*bound)-1] != [2]uint32{0, 0} {
			t.Errorf("%s: bound to %v", name, *bound)
		}
	}
}

func TestTunLinuxDefaultRouteOfTheLeastMetric(t *testing.T) {
	defaultRoute := func(metric uint32, oifs ...int) urTunLinuxRoute {
		return urTunLinuxRoute{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, routeType: unix.RTN_UNICAST,
			dst: netip.MustParsePrefix("0.0.0.0/0"), oifs: oifs, priority: metric}
	}
	other := defaultRoute(0, 9)
	other.table = 52
	routes := []urTunLinuxRoute{other, defaultRoute(600, 3), defaultRoute(100, 2), defaultRoute(50, 7), defaultRoute(200, 4, 5)}
	if index := urTunLinuxDefaultIndex(routes, 7); index != 2 {
		t.Errorf("by %d", index)
	}
	if index := urTunLinuxDefaultIndex(routes[4:], 7); index != 4 {
		t.Errorf("of several ways by %d", index)
	}
	if index := urTunLinuxDefaultIndex(routes[3:4], 7); index != 0 {
		t.Errorf("by the tunnel, %d", index)
	}
}

func TestTunHelperLinuxTurnsTheSearchOn(t *testing.T) {
	iface, helper, _ := openTestTunHelperLinux(t, nil)
	for _, on := range []bool{true, false} {
		if err := iface.SetMulticastDns(on); err != nil || helper.last(t).Mdns != on {
			t.Fatalf("%v: %v, asked for %+v", on, err, helper.last(t))
		}
	}
}

// With no helper the person hears of it, and a daemon with the right, or with no systemd to help it, never asks one.
func TestTunHelperLinuxIsAskedOnlyWhereItHelps(t *testing.T) {
	helper := newTestTunHelper(t)
	system, _, _ := testTunHelperLinuxSystem(t, helper)
	system.socketPath += "x"
	if _, err := system.Open("ur-test", connect.DefaultTunnelMtu); !errors.Is(err, errUrTunPrivilege) || !strings.Contains(err.Error(), urTunHelperRefusal) {
		t.Fatalf("open: %v", err)
	}
	system.ClearPastEnd("ur-test")
	system.socketPath = helper.socketPath
	system.ClearPastEnd("ur-test")
	system.privileged = func() bool { return true }
	system.ClearPastEnd("ur-test")
	if calls, open := helper.counts(); calls != 1 || open != 0 {
		t.Fatalf("%d calls, %d tunnels", calls, open)
	}
}

func TestTunHelperLinuxLostEndsTheTunnel(t *testing.T) {
	iface, helper, _ := openTestTunHelperLinux(t, nil)
	if err := iface.SetAddresses(nil); err != nil {
		t.Fatal(err)
	}
	helper.die()
	if _, err := iface.Read([][]byte{make([]byte, 64)}, make([]int, 1), 4); !errors.Is(err, errUrTunHelperLost) {
		t.Fatalf("read: %v", err)
	}
}

// The routes alone cannot stand for a complete connection. Use the
// private server even where the network has no forward zones.
func TestTunHelperNeedsDnsForDefault(t *testing.T) {
	iface, helper, _ := openTestTunHelperLinux(t, nil)
	if _, err := iface.SetRoutes(testPrefixes("100.70.0.0/16")); err != nil {
		t.Fatal(err)
	}
	resolver := netip.MustParseAddr("100.70.0.53")
	if _, err := iface.SetResolver(resolver, nil); err != nil {
		t.Fatal(err)
	}
	helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done {
		if wanted.DefaultTraffic {
			return &tunhelper.Done{DefaultTraffic: tunhelper.DefaultOn}
		}
		return &tunhelper.Done{Names: true}
	}
	if on, err := iface.SetExits(true); on || err == nil {
		t.Fatalf("reported coverage without DNS, %v %v", on, err)
	}
	if got := helper.last(t); got.Resolver != resolver || len(got.Keep) != 0 {
		t.Fatalf("requested %+v", got)
	}
}

// Root uses the same helper when present. Direct operation without
// one has no way to report full coverage, even with a default route.
func TestTunHelperPrivilegedDefault(t *testing.T) {
	iface, helper, _ := openTestTunHelperLinux(t, func(system *urTunHelperSystem) { system.privileged = func() bool { return true } })
	if _, err := iface.SetRoutes(testPrefixes("100.70.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if _, err := iface.SetResolver(netip.MustParseAddr("100.70.0.53"), nil); err != nil {
		t.Fatal(err)
	}
	if on, err := iface.SetExits(true); !on || err != nil || !helper.last(t).FullResolver() {
		t.Fatalf("privileged helper %v, %v", on, err)
	}
	direct, _ := newTestTunLinuxPlanInterface(t)
	direct.deviceOnly = true
	if on, err := direct.SetExits(true); on || !errors.Is(err, errUrTunNoHelper) {
		t.Fatal("claimed full coverage without a helper")
	}
	if on, err := direct.SetExits(false); on || err != nil {
		t.Fatal("refused device-only operation")
	}
}

// A failed release must be observable, so the owner keeps routing
// ordinary lookups through the tunnel until a later release succeeds.
func TestTunHelperRestoresNamesBeforeRelease(t *testing.T) {
	iface, helper, bound := openTestTunHelperLinux(t, nil)
	if on, err := iface.SetExits(true); !on || err != nil {
		t.Fatal(err)
	}
	helper.answer = func(*tunhelper.Set) *tunhelper.Done { return &tunhelper.Done{} }
	if on, err := iface.SetExits(false); on || err == nil || len(*bound) != 1 {
		t.Fatal("released after a partial change")
	}
	helper.answer = nil
	if on, err := iface.SetExits(false); on || err != nil || len(*bound) != 2 {
		t.Fatal("did not release after recovery")
	}
}

// Even a first, unsuccessful activation can have changed the resolver.
func TestTunHelperRestoresNamesAfterInitialRefusal(t *testing.T) {
	iface, helper, bound := openTestTunHelperLinux(t, nil)
	helper.answer = func(wanted *tunhelper.Set) *tunhelper.Done {
		if wanted.DefaultTraffic {
			return &tunhelper.Done{DefaultTraffic: tunhelper.DefaultRefused}
		}
		return &tunhelper.Done{}
	}
	if on, err := iface.SetExits(true); on || err == nil || len(*bound) != 1 {
		t.Fatal("released despite incomplete rollback")
	}
	helper.answer = nil
	if on, err := iface.SetExits(false); on || err != nil || len(*bound) != 2 {
		t.Fatal("did not release after rollback")
	}
}

// The helper must understand the network's own ranges before it opens a tunnel.
func TestTunHelperLinuxRequiresOwnRanges(t *testing.T) {
	helper := newTestTunHelper(t)
	helper.build = tunhelper.OldestBuild - 1
	system, _, bound := testTunHelperLinuxSystem(t, helper)
	opened, err := system.Open("ur-test", connect.DefaultTunnelMtu)
	if opened != nil {
		opened.Close()
		t.Fatal("opened a tunnel with an incompatible helper")
	}
	if !errors.Is(err, errUrTunHelperOld) || len(*bound) != 0 {
		t.Fatalf("unexpected helper result %v, bindings %v", err, *bound)
	}
}

// An older helper can still connect devices. Never send it a default
// request that would close its socket or leave the old resolver in use.
func TestTunHelperKeepsDeviceRoutesWithAnOlderHelper(t *testing.T) {
	helper := newTestTunHelper(t)
	helper.build = tunhelper.BuildTunnelDns - 1
	system, _, bound := testTunHelperLinuxSystem(t, helper)
	iface, err := system.Open("ur-test", connect.DefaultTunnelMtu)
	if err != nil {
		t.Fatal(err)
	}
	defer iface.Close()
	if _, err := iface.SetRoutes(testPrefixes("100.70.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if _, err := iface.SetResolver(netip.MustParseAddr("100.70.0.53"), nil); err != nil {
		t.Fatal(err)
	}
	if on, err := iface.SetExits(true); on || err == nil || !strings.Contains(err.Error(), "update") {
		t.Fatalf("expected an update request, got %v, %v", on, err)
	}
	if helper.last(t).DefaultTraffic || len(*bound) != 0 {
		t.Fatal("attempted to take traffic with an older helper")
	}
	if on, err := iface.SetExits(false); on || err != nil {
		t.Fatalf("device routes after refusal: %v, %v", on, err)
	}
}
