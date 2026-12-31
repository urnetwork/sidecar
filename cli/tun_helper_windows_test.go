//go:build windows

// ur tun's helper as ur installs, calls and judges it on Windows. What Windows' window and an administrator's rights
// would do is the test's own; what a tunnel through the real service does is try-on-windows.ps1's to show.

package cli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A computer whose window is answered as the test says.
type testTunHelperWindows struct {
	*urTunHelperWindows
	ran []string
	// what the helper answers, or the window
	code uint32
	err  error
}

func newTestTunHelperWindows(elevated bool) *testTunHelperWindows {
	self := &testTunHelperWindows{}
	self.urTunHelperWindows = &urTunHelperWindows{
		// nobody's
		sid:      "S-1-0-0",
		elevated: func() bool { return elevated },
		run: func(ctx context.Context, window bool, program string, args []string) (uint32, error) {
			line := program + " " + strings.Join(args, " ")
			if window {
				line = "window: " + line
			}
			self.ran = append(self.ran, line)
			return self.code, self.err
		},
	}
	return self
}

// ur runs one program, the helper itself, for the person's SID, and through Windows' window alone, but where it has the
// right already.
func TestTunHelperWindowsAsksWindowsOnce(t *testing.T) {
	step := &urTunHelperStep{argv: []string{`C:\ur\ur-tun-helper.exe`, "install", "S-1-0-0"}, does: []string{"reads", "makes the service"}}
	for _, elevated := range []bool{false, true} {
		place := newTestTunHelperWindows(elevated)
		if err := place.Run(context.Background(), nil, step); err != nil {
			t.Fatal(err)
		}
		want := `C:\ur\ur-tun-helper.exe install S-1-0-0`
		if !elevated {
			want = "window: " + want
		}
		if !slices.Equal(place.ran, []string{want}) {
			t.Fatalf("ran %q, not %q", place.ran, want)
		}
	}
}

// Where nobody can answer a window, none is opened.
func TestTunHelperWindowsOpensNoWindowForNobody(t *testing.T) {
	place := newTestTunHelperWindows(false)
	step := &urTunHelperStep{argv: []string{"ur-tun-helper.exe", "install", "S-1-0-0"}}
	if err := place.Run(context.Background(), []string{"-n"}, step); err == nil || 0 < len(place.ran) {
		t.Fatalf("%v, ran %q", err, place.ran)
	}
}

// A no in the window, a step that failed, and one that failed with no error of Windows'.
func TestTunHelperWindowsSaysWhatFailed(t *testing.T) {
	step := &urTunHelperStep{argv: []string{"ur-tun-helper.exe", "install", "S-1-0-0"}, does: []string{"reads", "makes the service"}}
	for _, test := range []struct {
		code uint32
		err  error
		want string
	}{
		{err: windows.ERROR_CANCELLED, want: "answered with no"},
		{code: 2<<16 | uint32(windows.ERROR_ACCESS_DENIED), want: "it makes the service: " + windows.ERROR_ACCESS_DENIED.Error()},
		{code: 1 << 16, want: "it reads: that failed"},
		{code: 9<<16 | uint32(windows.ERROR_ACCESS_DENIED), want: "install: " + windows.ERROR_ACCESS_DENIED.Error()},
	} {
		place := newTestTunHelperWindows(false)
		place.code, place.err = test.code, test.err
		if err := place.Run(context.Background(), nil, step); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%x, %v: %v", test.code, test.err, err)
		}
	}
}

// Without the service a daemon with no right of its own has a privilege to ask for, by the words ur tun knows.
func TestTunHelperWindowsMissingIsAPrivilege(t *testing.T) {
	place := newTestTunHelperWindows(false)
	if place.Installed() || place.Fits(context.Background()) {
		t.Fatal("nobody has a helper")
	}
	if _, err := place.Build(); !errors.Is(err, errUrTunHelperMissing) || !strings.Contains(place.Silent(err), "ur tun helper install") {
		t.Fatalf("%v", err)
	}
	system := &urTunHelperSystem{
		urTunWindowsSystem: &urTunWindowsSystem{settings: defaultUrTunSettings()},
		privileged:         func() bool { return false },
		sid:                "S-1-0-0",
	}
	_, err := system.Open("ur-test", defaultUrTunSettings().Mtu)
	privilege := &urTunPrivilegeError{}
	if !errors.As(err, &privilege) || !strings.Contains(err.Error(), urTunHelperRefusal) {
		t.Fatalf("%v", err)
	}
	if _, err := system.Open("ur-test", defaultUrTunSettings().Mtu+1); err == nil {
		t.Fatal("a tunnel of another MTU opened")
	}
}

// The helper says how many routes another adapter has, and ur ifconfig says which: the table has them. A default route holds
// nothing, and what lies in the tunnel is the tunnel's.
func TestTunHelperWindowsNamesTheRoutesThatAnotherHas(t *testing.T) {
	const own, other = 7, 8
	route := func(luid uint64, to string) urTunWindowsRoute {
		return urTunWindowsRoute{luid: luid, dst: netip.MustParsePrefix(to)}
	}
	system := &urTunHelperSystem{urTunWindowsSystem: &urTunWindowsSystem{ipHelper: &testWindowsIpHelper{
		adapters: []urTunWindowsAdapter{{luid: own, name: "ur-test"}, {luid: other, name: "Wi-Fi"}},
		table:    []urTunWindowsRoute{route(other, "0.0.0.0/0"), route(own, "100.70.0.0/16"), route(other, "10.0.0.0/8")},
	}}}
	held, err := system.heldRoutes("ur-test")
	if err != nil {
		t.Fatal(err)
	}
	for to, want := range map[string]bool{"100.70.0.0/16": false, "100.71.0.0/16": false, "10.7.0.0/16": true} {
		if got := urTunHeldByOther(held, netip.MustParsePrefix(to)); got != want {
			t.Errorf("%s with another adapter: %v", to, got)
		}
	}
}

// A folder or a file that others than administrators can change is none that the system may run.
func TestTunHelperWindowsIsAdministratorsAlone(t *testing.T) {
	for access, want := range map[string]bool{
		// a folder below Program Files, as Windows makes it
		"O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICIIO;GA;;;CO)": true,
		"O:SYD:(A;;FA;;;SY)(A;;FR;;;WD)": true,
		// owned by a person, writable by users, removable by everybody, and with no list, which lets everybody
		"O:BUD:(A;;FA;;;SY)":                 false,
		"O:BAD:(A;;FA;;;BA)(A;;FW;;;BU)":     false,
		"O:BAD:(A;;FA;;;BA)(A;;SD;;;WD)":     false,
		"O:BAD:(A;;FA;;;BA)(A;;WD;;;AU)":     false,
		"O:BAD:(A;;FA;;;BA)(A;OICI;DC;;;BU)": false,
		"O:BAD:NO_ACCESS_CONTROL":            false,
	} {
		descriptor, err := windows.SecurityDescriptorFromString(access)
		if err != nil {
			t.Fatalf("%s: %v", access, err)
		}
		if got := urTunHelperAdministratorsAlone(descriptor); got != want {
			t.Errorf("%s: %v", access, got)
		}
	}
}

// The question says what the yes covers: an administrator's rights, all traffic, every program of the account.
func TestTunHelperWindowsQuestion(t *testing.T) {
	for _, words := range []string{"administrator rights", "all internet traffic of this computer, other accounts' too", "any program of your account"} {
		if !strings.Contains(urTunHelperSays.ask, words) {
			t.Errorf("the question doesn't say %q", words)
		}
	}
	if strings.Contains(urTunHelperSays.ask+urTunHelperSays.asks+urTunHelperSays.rowAsks+urTunHelperSays.runs, "sudo") {
		t.Error("the question names sudo")
	}
}

// The person's own service, driver and pipe: what a daemon with no right does with a tunnel. It runs where the helper is
// installed and UR_TUN_HELPER_REAL=1 says that the computer's traffic may go into a tunnel for a moment.
func TestRealTunHelperWindowsCarriesPackets(t *testing.T) {
	if os.Getenv("UR_TUN_HELPER_REAL") != "1" {
		t.Skip("it changes the computer: UR_TUN_HELPER_REAL=1 runs it where the helper is installed")
	}
	system := newUrTunHelperSystem(defaultUrTunSettings(), nil).(*urTunHelperSystem)
	// also in a terminal that has the right, since the helper is what is tried
	system.privileged = func() bool { return false }
	iface, err := system.Open("ur-test", defaultUrTunSettings().Mtu)
	if err != nil {
		t.Fatal(err)
	}
	defer iface.Close()
	if err := iface.SetAddresses([]netip.Addr{netip.MustParseAddr("100.127.255.1")}); err != nil {
		t.Fatal(err)
	}
	if left, err := iface.SetRoutes([]netip.Prefix{netip.MustParsePrefix("100.127.255.0/24")}); 0 < len(left) || err != nil {
		t.Fatalf("left %v, %v", left, err)
	}
	for _, exits := range []bool{true, false} {
		if on, err := iface.SetExits(exits); on != exits || err != nil {
			t.Fatalf("default traffic %v: %v, %v", exits, on, err)
		}
		conn, err := net.Dial("udp4", "100.127.255.2:9")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("into the tunnel")); err != nil {
			t.Fatal(err)
		}
		// whatever else the computer sends comes too
		bufs, sizes := [][]byte{make([]byte, 2048)}, []int{0}
		packet := []byte{}
		for !bytes.HasSuffix(packet, []byte("into the tunnel")) {
			if _, err := iface.Read(bufs, sizes, 0); err != nil {
				t.Fatal(err)
			}
			packet = bufs[0][:sizes[0]]
		}
		// the answer is the packet with both ends exchanged, for which every sum stays right
		answer := slices.Concat(packet[:12], packet[16:20], packet[12:16], packet[22:24], packet[20:22], packet[24:])
		if _, err := iface.Write([][]byte{answer}, 0); err != nil {
			t.Fatal(err)
		}
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		heard := make([]byte, 64)
		if n, err := conn.Read(heard); err != nil || string(heard[:n]) != "into the tunnel" {
			t.Fatalf("%q, %v", heard[:n], err)
		}
	}
}
