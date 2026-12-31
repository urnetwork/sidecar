package bash

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testInterfaces(interfaces ...*Interface) func(context.Context) ([]*Interface, error) {
	return func(context.Context) ([]*Interface, error) { return interfaces, nil }
}

func testInterfaceRun(t *testing.T, script string, interfaces func(context.Context) ([]*Interface, error)) (stdout string, stderr string, status int) {
	t.Helper()
	out, errs := &bytes.Buffer{}, &bytes.Buffer{}
	status, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Dir: "/", Interfaces: interfaces, Stdout: out, Stderr: errs}, script)
	if err != nil {
		t.Fatalf("%s: %v", script, err)
	}
	return out.String(), errs.String(), status
}

// ifconfig prints a tunnel as net-tools' does one of the system's, whose output was looked at in a Debian container, but
// for the line on its hardware address. What isn't known has no line.
func TestIfconfigPrintsATunnel(t *testing.T) {
	up := &Interface{Name: "ur-main", IsUp: true, Mtu: 1280, Addresses: []netip.Prefix{netip.MustParsePrefix("100.72.3.7/16")},
		Received: &Traffic{PacketCount: 5120, ByteCount: 4193280}, Sent: &Traffic{PacketCount: 3001, ByteCount: 1024, ErrorCount: 1, DroppedCount: 2},
		Notes: []string{"network plum-home", "default via lantern"}, AllNotes: []string{"network plum-home", "default via lantern harbor"}}
	const upText = `ur-main: flags=4305<UP,POINTOPOINT,RUNNING,NOARP,MULTICAST>  mtu 1280
        inet 100.72.3.7  netmask 255.255.0.0  destination 100.72.3.7
        RX packets 5120  bytes 4193280 (3.9 MiB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 3001  bytes 1024 (1024.0 B)
        TX errors 1  dropped 2 overruns 0  carrier 0  collisions 0
        network plum-home
        default via lantern

`
	const shortHead = "Iface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n"
	const upShort = shortHead + "ur-main          1280     5120      0      0 0          3001      1      2      0 MOPRU\n"
	down := &Interface{Name: "ur-main", Mtu: 1280, Addresses: []netip.Prefix{netip.MustParsePrefix("100.72.3.7/16"), netip.MustParsePrefix("100.65.3.7/16"), netip.MustParsePrefix("fd12:3456:789a::2e/128")},
		Notes: []string{"tunnel down"}}
	const downText = `ur-main: flags=4240<POINTOPOINT,NOARP,MULTICAST>  mtu 1280
        inet 100.72.3.7  netmask 255.255.0.0  destination 100.72.3.7
        inet 100.65.3.7  netmask 255.255.0.0  destination 100.65.3.7
        inet6 fd12:3456:789a::2e  prefixlen 128  scopeid 0x0<global>
        tunnel down

`
	for _, one := range []struct {
		script string
		shown  *Interface
		stdout string
	}{
		{script: "ifconfig", shown: up, stdout: upText},
		{script: "ifconfig -a", shown: up, stdout: upText},
		{script: "ifconfig -v", shown: up, stdout: strings.ReplaceAll(upText, "lantern", "lantern harbor")},
		{script: "ifconfig -v", shown: down, stdout: downText},
		{script: "ifconfig -a ur-main", shown: up, stdout: upText},
		{script: "ifconfig ur-main inet", shown: up, stdout: upText},
		{script: "ifconfig -s", shown: up, stdout: upShort},
		{script: "ifconfig -a -s ur-main", shown: up, stdout: upShort},
		// one that is down is shown without -a too
		{script: "ifconfig", shown: down, stdout: downText},
		{script: "ifconfig -s", shown: down, stdout: shortHead + "ur-main          1280      - no statistics available -                            MOP\n"},
		{script: "ifconfig", shown: &Interface{Name: "ur"}, stdout: "ur: flags=4240<POINTOPOINT,NOARP,MULTICAST>\n\n"},
	} {
		if stdout, stderr, status := testInterfaceRun(t, one.script, testInterfaces(one.shown)); stdout != one.stdout || stderr != "" || status != 0 {
			t.Errorf("%s\nstatus %d, said %q\nprinted %q\nwant    %q", one.script, status, stderr, stdout, one.stdout)
		}
	}
	for count, text := range map[uint64]string{0: "0.0 B", 1025: "1.0 KiB", 1048576: "1024.0 KiB", 1048577: "1.0 MiB", 1181116172: "1.1 GiB", 1<<64 - 1: "15.9 EiB"} {
		if got := (&Traffic{ByteCount: count}).text(); !strings.HasSuffix(got, "("+text+")") {
			t.Errorf("%d bytes: %s, want %s", count, got, text)
		}
	}
}

// Nothing is changed: what does it is named, in one line. What there is none of, and an option that isn't one, answer as
// the real one does.
func TestIfconfigRefusesWhatItCannotDo(t *testing.T) {
	shown := testInterfaces(&Interface{Name: "ur-main", IsUp: true})
	for script, want := range map[string]struct {
		stderr string
		status int
	}{
		"ifconfig ur-main up":                 {stderr: "ifconfig: nothing changed. To bring the tunnel up, a person runs ur tun\n", status: 1},
		"ifconfig ur-main down":               {stderr: "ifconfig: nothing changed. To take the tunnel down, a person runs ur tun down\n", status: 1},
		"ifconfig ur-main 100.64.1.2":         {stderr: "ifconfig: nothing changed. To claim an address, a person runs ur tun ip 100.64.1.2\n", status: 1},
		"ifconfig ur-main add 100.64.1.2/16":  {stderr: "ifconfig: nothing changed. To claim an address, a person runs ur tun ip 100.64.1.2\n", status: 1},
		"ifconfig ur-main mtu 1400":           {stderr: "ifconfig: nothing changed. A person changes the tunnel with ur tun, ur tun down and ur tun ip\n", status: 1},
		"ifconfig ur-main add fd12:3456::1/9": {stderr: "ifconfig: nothing changed. A person changes the tunnel with ur tun, ur tun down and ur tun ip\n", status: 1},
		"ifconfig en0":                        {stderr: "en0: error fetching interface information: Device not found\n", status: 1},
		"ifconfig lo":                         {stderr: "lo: error fetching interface information: Device not found\n", status: 1},
		"ifconfig ''":                         {stderr: ": error fetching interface information: Device not found\n", status: 1},
		"ifconfig en0 down":                   {stderr: "en0: ERROR while getting interface flags: No such device\n", status: 255},
		"ifconfig -as":                        {stderr: "ifconfig: option `-as' not recognised.\nifconfig: `--help' gives usage information.\n", status: 1},
	} {
		if stdout, stderr, status := testInterfaceRun(t, script, shown); stdout != "" || stderr != want.stderr || status != want.status {
			t.Errorf("%s\nstatus %d, printed %q\nsaid %q\nwant %q", script, status, stdout, stderr, want.stderr)
		}
	}
	if stdout, _, status := testInterfaceRun(t, "ifconfig --help; ifconfig --version", shown); status != 0 || !strings.Contains(stdout, "never shows another interface, address or MAC address of this computer") ||
		!strings.Contains(stdout, "\nifconfig (ur bash), as in net-tools 2.10\n") {
		t.Errorf("status %d, printed %q", status, stdout)
	}
	for line := range strings.SplitSeq(interfaceUsage, "\n") {
		if 80 < len(line) {
			t.Errorf("%q is long", line)
		}
		if option, _, isOption := strings.Cut(strings.TrimPrefix(line, "  "), "  "); isOption && line[2] == '-' {
			if _, stderr, status := testInterfaceRun(t, "ifconfig "+option, shown); status != 0 {
				t.Errorf("the help names %s: status %d, said %q", option, status, stderr)
			}
		}
	}
	// no network, and nobody who could say
	none := func(context.Context) ([]*Interface, error) { return nil, errors.New("no network") }
	if stdout, stderr, status := testInterfaceRun(t, "ifconfig", none); stdout != "" || stderr != "ifconfig: no network\n" || status != 1 {
		t.Errorf("no network: status %d, %q, %q", status, stdout, stderr)
	}
	if stdout, stderr, status := testInterfaceRun(t, "ifconfig; ifconfig ur-main", nil); stdout != "" || !strings.HasPrefix(stderr, "ur-main: error fetching") || status != 1 {
		t.Errorf("no interfaces: status %d, %q, %q", status, stdout, stderr)
	}
}

// Who asks the system's other commands for the same is told of ifconfig.
func TestIfconfigIsNamedForItsLikes(t *testing.T) {
	for _, script := range []string{"ip addr", "ip link", "ip route", "netstat -rn", "route -n"} {
		name, _, _ := strings.Cut(script, " ")
		if _, stderr, status := testInterfaceRun(t, script, nil); status != StatusNotFound || stderr != "bash: line 1: "+name+": command not found\nifconfig shows ur's tunnel: its address, its routes and where it leads\n" {
			t.Errorf("%s: status %d, %q", script, status, stderr)
		}
	}
	if _, stderr, _ := testInterfaceRun(t, "ifconfi", nil); strings.Contains(stderr, "tunnel") {
		t.Errorf("another name: %q", stderr)
	}
}
