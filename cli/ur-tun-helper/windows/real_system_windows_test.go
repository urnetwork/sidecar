// The helper's own calls on a real Windows, each by itself: what it takes, what it refuses and with which error, which
// the tests' stand-in repeats (helper_test.go). It needs an administrator's rights and changes the computer for a
// moment, so it is skipped unless asked for: try-on-windows.ps1 does, with UR_TUN_HELPER_REAL=1.

package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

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
