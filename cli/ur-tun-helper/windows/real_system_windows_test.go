// The helper's own calls on a real Windows, each by itself: what it takes, what it refuses and with which error, which
// the tests' stand-in repeats (helper_test.go). It needs an administrator's rights and changes the computer for a
// moment, so it is skipped unless asked for: try-on-windows.ps1 does, with UR_TUN_HELPER_REAL=1.

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wintun"

	"github.com/urnetwork/sidecar/tunhelper"
)

func realTestSystem(t *testing.T) *windowsSystem {
	t.Helper()
	if os.Getenv("UR_TUN_HELPER_REAL") != "1" {
		t.Skip("it changes the computer: UR_TUN_HELPER_REAL=1 as administrator runs it")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("it takes an administrator's rights")
	}
	// nobody's, so a rule or a note of a person's is never touched
	return &windowsSystem{sid: "S-1-0-0"}
}

// Says how long a call took and what it answered.
func realTestCall(t *testing.T, what string, want error, call func() error) {
	t.Helper()
	began := time.Now()
	err := call()
	t.Logf("%-58s %6d ms  %v", what, time.Since(began).Milliseconds(), err)
	if !errors.Is(err, want) || want == nil && err != nil {
		t.Errorf("%s: %v, not %v", what, err, want)
	}
}

func TestRealWindowsTakesEachChange(t *testing.T) {
	system := realTestSystem(t)
	has := func(to string, luid uint64) bool {
		held, err := system.table()
		return err == nil && slices.ContainsFunc(held, func(held heldRoute) bool { return held.To.String() == to && held.Luid == luid })
	}
	var opened adapter
	realTestCall(t, "an adapter", nil, func() (err error) {
		opened, err = system.open(0)
		return err
	})
	if opened == nil {
		return
	}
	luid := opened.luid()
	closed := false
	defer func() {
		if !closed {
			opened.close()
		}
	}()
	own, own6 := netip.MustParseAddr("100.127.255.1"), netip.MustParseAddr("fdb6:481e:ea1d::7")
	into := func(to string) route { return route{To: netip.MustParsePrefix(to), Luid: luid} }
	put := func(route route, on bool) func() error { return func() error { return system.route(route, on) } }

	for _, half := range []string{"0.0.0.0/1", "::/1"} {
		realTestCall(t, half+" with no address of the family", nil, put(into(half), true))
		realTestCall(t, half+" again", errThere, put(into(half), true))
		realTestCall(t, half+" off", nil, put(into(half), false))
		realTestCall(t, half+" off again", errGone, put(into(half), false))
	}
	for _, address := range []netip.Addr{own, own6} {
		realTestCall(t, "an address", nil, func() error { return system.address(luid, address, true) })
		realTestCall(t, "the address again", nil, func() error { return system.address(luid, address, true) })
		realTestCall(t, "the address off", nil, func() error { return system.address(luid, address, false) })
		realTestCall(t, "the address off again", errGone, func() error { return system.address(luid, address, false) })
	}
	nowhere := into("100.127.255.0/24")
	nowhere.Luid = 0x35000000abcdef
	realTestCall(t, "a route by an interface that isn't there", windows.ERROR_NOT_FOUND, put(nowhere, true))

	held := []heldRoute{}
	realTestCall(t, "the table", nil, func() (err error) {
		held, err = system.table()
		return err
	})
	default4 := (&tunnel{luid: luid}).ownDefault(held, true)
	if default4.Luid == 0 {
		t.Error("this computer has no default route")
	} else {
		way := default4
		way.To = netip.MustParsePrefix("192.0.2.53/32")
		realTestCall(t, "a way round", nil, put(way, true))
		if !has("192.0.2.53/32", way.Luid) {
			t.Error("the way round isn't in the table as it was put there")
		}
		realTestCall(t, "the way round off", nil, put(way, false))
	}

	resolver := netip.MustParseAddr("100.127.255.2")
	rule := namesPath + `\` + system.guid(0).String()
	realTestCall(t, "names", nil, func() error { return system.names(0, []string{"ur-tun-helper-try.ur.network"}, resolver) })
	if key, err := registry.OpenKey(registry.LOCAL_MACHINE, rule, registry.QUERY_VALUE); err != nil {
		t.Errorf("no rule for the names: %v", err)
	} else {
		key.Close()
	}
	realTestCall(t, "names off", nil, func() error { return system.names(0, nil, netip.Addr{}) })
	realTestCall(t, "names off again", nil, func() error { return system.names(0, nil, netip.Addr{}) })

	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		row := &windows.MibIpInterfaceRow{Family: family, InterfaceLuid: luid}
		if err := windows.GetIpInterfaceEntry(row); err != nil || row.NlMtu != tunhelper.Mtu || row.RouterDiscoveryBehavior != 0 || row.DadTransmits != 0 {
			t.Errorf("family %d: MTU %d, router discovery %d, %d searches for a second holder, %v", family, row.NlMtu, row.RouterDiscoveryBehavior, row.DadTransmits, err)
		}
	}
	realTestCall(t, "the adapter's end", nil, func() error { opened.close(); return nil })
	closed = true
	if held, err := system.table(); err != nil || slices.ContainsFunc(held, func(held heldRoute) bool { return held.Luid == luid }) {
		t.Errorf("the adapter's routes are left, %v", err)
	}
}

// How many packets a program with an administrator's rights reads from the adapter itself, to hold try speed's against,
// whose packets go through the helper's pipe.
func TestRealWindowsSpeedWithoutThePipe(t *testing.T) {
	system := realTestSystem(t)
	opened, err := system.open(0)
	if err != nil {
		t.Fatal(err)
	}
	own, to := netip.MustParseAddr("100.127.255.1"), netip.MustParseAddr("100.127.255.2")
	if err := errors.Join(system.address(opened.luid(), own, true),
		system.route(route{To: netip.MustParsePrefix("100.127.255.0/24"), Luid: opened.luid()}, true)); err != nil {
		opened.close()
		t.Fatal(err)
	}
	count, ended := 0, make(chan struct{})
	go func() {
		defer close(ended)
		for frame := []byte{}; ; {
			if frame, err = opened.receive(frame[:0]); err != nil {
				return
			}
			for body := frame[4:]; 0 < len(body); count += 1 {
				if _, body, err = tunhelper.NextPacket(body); err != nil {
					return
				}
			}
		}
	}()
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(to, 9)))
	if err != nil {
		opened.close()
		t.Fatal(err)
	}
	const duration = 4 * time.Second
	sentCount := 0
	for end := time.Now().Add(duration); time.Now().Before(end); sentCount += 1 {
		conn.Write(make([]byte, tunhelper.Mtu-28))
	}
	conn.Close()
	time.Sleep(200 * time.Millisecond)
	opened.close()
	<-ended
	t.Logf("into the tunnel: %d packets and %d Mbit a second, of %d sent", count/4, count/4*tunhelper.Mtu*8/1_000_000, sentCount)
}

// Where a program's packets go while the default routes' halves lead into an adapter that has no address of a family:
// nowhere, and never beside the tunnel. With the tunnel's own address they go into it.
func TestRealWindowsWithoutAnAddress(t *testing.T) {
	system := realTestSystem(t)
	opened, err := system.open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.close()
	from := func(network string, to string) string {
		conn, err := net.Dial(network, to)
		if err != nil {
			return err.Error()
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("x")); err != nil {
			return conn.LocalAddr().String() + ", and then " + err.Error()
		}
		host, _, _ := net.SplitHostPort(conn.LocalAddr().String())
		return host
	}
	for _, family := range []struct {
		network string
		to      string
		halves  []netip.Prefix
		own     netip.Addr
	}{
		{"udp4", "198.51.100.1:9", public4, netip.MustParseAddr("100.127.255.1")},
		{"udp6", "[2001:db8:1::1]:9", public6, netip.MustParseAddr("fdb6:481e:ea1d::7")},
	} {
		before := from(family.network, family.to)
		t.Logf("%s without the tunnel: from %s", family.network, before)
		for _, half := range family.halves {
			if err := system.route(route{To: half, Luid: opened.luid()}, true); err != nil {
				t.Fatal(err)
			}
		}
		without := from(family.network, family.to)
		t.Logf("%s with the halves, and no address: from %s", family.network, without)
		if without == before {
			t.Errorf("%s goes out beside the tunnel", family.network)
		}
		if err := system.address(opened.luid(), family.own, true); err != nil {
			t.Fatal(err)
		}
		if with := from(family.network, family.to); with != family.own.String() {
			t.Errorf("%s with an address: from %s", family.network, with)
		}
	}
}

// A new adapter where one of the same number has just gone, as after ur tun down and ur tun.
func TestRealWindowsOpensOneAfterAnother(t *testing.T) {
	system := realTestSystem(t)
	for i := range 4 {
		opened, err := system.open(0)
		if err != nil {
			t.Fatalf("the %dth: %v", i+1, err)
		}
		opened.close()
	}
}

// How often a new adapter's session doesn't start at the first try, and how long until it does: what open's await is for.
// It asks Wintun as our app does, right after the adapter. It counts, and fails only where no try helps.
func TestRealWindowsCountsLateDevices(t *testing.T) {
	system := realTestSystem(t)
	lateCount := 0
	for i := range 20 {
		guid := system.guid(0)
		created, err := wintun.CreateAdapter(adapterName, adapterKind, &guid)
		if err != nil {
			t.Fatalf("the %dth adapter: %v", i+1, err)
		}
		began, first := time.Now(), error(nil)
		err = await(func() error {
			session, err := created.StartSession(ringByteCount)
			if err == nil {
				session.End()
			} else if first == nil {
				first = err
			}
			return err
		})
		if first != nil {
			lateCount += 1
			t.Logf("the %dth: %v at first, and %v after %d ms", i+1, first, err, time.Since(began).Milliseconds())
		}
		created.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d of 20 were late", lateCount)
}

// Windows' DNS client reads the rule for names while it is written, and says so in its log where it isn't whole (event
// 1023), after which it answers no name at all. try-on-windows.ps1 looks there.
func TestRealWindowsNamesComeWhole(t *testing.T) {
	system := realTestSystem(t)
	resolver := netip.MustParseAddr("100.127.255.2")
	for range 200 {
		if err := errors.Join(system.names(0, []string{"ur-tun-helper-try.ur.network", "127.100.in-addr.arpa"}, resolver),
			system.names(0, nil, netip.Addr{})); err != nil {
			t.Fatal(err)
		}
	}
}

// A program of the person's may put another file in the place of the one that Windows just asked about. The test's own
// program is moved aside while it runs, which Windows allows, and another takes its name.
func TestRealWindowsInstallsNoOtherFile(t *testing.T) {
	realTestSystem(t)
	content, err := ownProgram()
	if err != nil || len(content) == 0 {
		t.Fatalf("%d bytes, %v", len(content), err)
	}
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := errors.Join(os.Remove(path), os.Rename(path+".moved", path)); err != nil {
			t.Error(err)
		}
	}()
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ownProgram(); err == nil {
		t.Error("it would install a file that isn't the one that runs")
	} else {
		t.Log(err)
	}
}

// Both native entry points return usable handles. Each key is unique to this test run.
func TestVolatileRegistryHandles(t *testing.T) {
	realTestSystem(t)
	for _, transacted := range []bool{false, true} {
		func() {
			id, err := windows.GenerateGUID()
			if err != nil {
				t.Fatal(err)
			}
			path := fmt.Sprintf("SOFTWARE\\ur-tun-test-%s", id.String())
			defer registry.DeleteKey(registry.LOCAL_MACHINE, path)
			var transaction uintptr
			if transacted {
				var createErr error
				transaction, _, createErr = createTransaction.Call(0, 0, 0, 0, 0, 0, 0)
				if transaction == uintptr(windows.InvalidHandle) {
					t.Fatal(createErr)
				}
				defer windows.CloseHandle(windows.Handle(transaction))
			}
			key, err := openVolatileKey(path, transaction)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Close()
			if err := key.SetStringValue("test", "ready"); err != nil {
				t.Fatal(err)
			}
			if value, _, err := key.GetStringValue("test"); err != nil || value != "ready" {
				t.Fatalf("%q %v", value, err)
			}
			if transacted {
				if ok, _, err := commit.Call(transaction); ok == 0 {
					t.Fatal(err)
				}
			}
		}()
	}
}
