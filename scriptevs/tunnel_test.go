package scriptevs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// ifconfig in an agent's shell, over a view of the tunnel.
func tunnelRun(t *testing.T, tunnel func(context.Context) (*sidecar.TunnelView, error), text string) *sidecar.HarnessScriptEnd {
	t.Helper()
	end, err := shell{}.RunScript(t.Context(), &sidecar.HarnessScript{
		Text: text, Now: func() time.Time { return time.UnixMilli(1800000000000) }, Timeout: 10 * time.Second, OutputByteCount: 16000, Tunnel: tunnel,
	})
	if err != nil {
		t.Fatal(err)
	}
	return end
}

// The lines of ifconfig's that begin with name, over view.
func tunnelLines(t *testing.T, view *sidecar.TunnelView, name string) string {
	t.Helper()
	end := tunnelRun(t, func(context.Context) (*sidecar.TunnelView, error) { return view, nil }, "ifconfig | sed -n 's/^ *"+name+" /"+name+" /p'")
	if end.Status != 0 || end.Stderr != "" {
		t.Errorf("status %d, said %q", end.Status, end.Stderr)
	}
	return end.Stdout
}

func testTime(minute int) int64 {
	return time.Date(2026, 12, 29, 15, minute, 0, 0, time.UTC).UnixMilli()
}

// A tunnel that is up, with devices, an exit and everything else that there is to know of one.
func testTunnelView() *sidecar.TunnelView {
	return &sidecar.TunnelView{
		Name: "ur-main", Mtu: 1280, Tunnel: sidecar.TunnelUp, UpSinceMs: testTime(0),
		State: "enforcing_doc", Waits: map[string]int{"link": 1, "seal": 2}, Alarms: []string{"base_refused", "route_conflict"},
		Network: "plum-home", NetworkId: "0193f1a2-0000-0000-0000-000000000001",
		Block: "100.72.0.0/16", PreviousBlock: "100.65.0.0/16", PreviousBlockUntilMs: testTime(50),
		SharedBlocks: []*sidecar.TunnelSharedBlock{{Block: "100.65.0.0/16", NetworkId: "0193f1a2-0000-0000-0000-000000000002", IsFirst: true}},
		Addresses:    []string{"100.72.3.7", "100.65.3.7"}, NameCount: 4, EgressMode: "exits",
		Default: &sidecar.TunnelDefaultChoice{IsEgress: true, IsEgressRequired: true, IsLocal: true},
		Devices: []*sidecar.TunnelDevice{
			{SidecarId: "a1", Name: "harbor", Address: "100.72.1.8", IsDirect: true, Link: sidecar.TunnelLinkMaking, SentMs: testTime(12)},
			{SidecarId: "a2", Name: "kiln", Address: "100.72.1.10", Link: sidecar.TunnelLinkNone},
			{SidecarId: "a3", Name: "lantern", Address: "100.72.1.9", IsExit: true, IsListedExit: true, IsDirect: true, Link: sidecar.TunnelLinkUp, SentMs: testTime(12), RoundTripMs: 24},
			{SidecarId: "a4", Address: "100.72.200.4", IsShared: true, Link: sidecar.TunnelLinkFailed, RetryMs: testTime(13)},
		},
		Paired: []*sidecar.TunnelPaired{
			{SidecarId: "a5", IsRefused: true}, {SidecarId: "a1", LeftRoutes: []string{"100.90.6.0/24 (own)", "100.90.7.0/24 (earlier_pairing)"}, MeetsSidecarId: "a2", MoverSidecarId: "a1"},
		},
		Forwards: []*sidecar.TunnelForward{{Id: "f1", Protocol: "tcp", SidecarId: "a1", Port: 5432, LocalPort: 15432, LocalAddresses: []string{"127.0.0.1:15432"}, ConnectionCount: 1, UntilMs: testTime(30)}},
		Exposed: []*sidecar.TunnelExposed{
			{Id: "e1", Kind: sidecar.TunnelExposedPort, Ports: []string{"tcp:8080"}, Target: "127.0.0.1:3000", UntilMs: testTime(40)},
			{Id: "e2", Kind: sidecar.TunnelExposedSubnet, Prefix: "100.90.8.0/24", Exposed: "100.72.201.0/24"},
			{Id: "e3", Kind: sidecar.TunnelExposedSubnet, Prefix: "100.90.9.0/24"},
			{Id: "e4", Kind: sidecar.TunnelExposedExit},
		},
		ServiceCount: 5,
		Carried: &sidecar.TunnelCarried{
			Routes: []*sidecar.TunnelRoute{
				{Prefix: "100.72.0.0/17", Of: "100.72.0.0/16"}, {Prefix: "100.72.128.0/17", Of: "100.72.0.0/16"}, {Prefix: "100.72.200.4/32", Of: "100.72.200.4/32", Device: "a4"},
				{Prefix: "100.90.4.0/24", Of: "100.90.4.0/24", Via: []string{"a1"}, IsListed: true},
			},
			HeldRoutes: []string{"100.90.5.0/24"}, LeftRouteCount: 1, LostRouteCount: 1,
			Ipv6Address: "fd12:3456:789a::2e", Ipv6Prefix: "fd12:3456:789a:1::/96",
			Resolver: "100.72.0.53", Zones: []string{"plum-home.example", "72.100.in-addr.arpa"}, ResolverUnset: true, ResolverStep: "add 100.72.0.53 to the resolver of eth7", AnsweredCount: 120, PassedCount: 4, UnreadCount: 1,
			DefaultTraffic: "egress", IsDefaultRoute: true,
			Received: sidecar.TunnelTraffic{PacketCount: 5120, ByteCount: 4193280}, Sent: sidecar.TunnelTraffic{PacketCount: 3001, ByteCount: 412009, DroppedCount: 6},
			Dropped:  sidecar.TunnelDropped{LinkCount: 3, DefaultCount: 2, SharedCount: 1, RefusedCount: 7, Ipv6Count: 9, TranslateCount: 8},
			IsBehind: true, BehindError: "adding a route: no buffer space on eth7",
		},
	}
}

// All that is known of the tunnel is said, a line for each thing and in one order, to a person whole and to an agent within
// its limits (CO-254, CO-256).
func TestIfconfigSaysAllThatIsKnownOfTheTunnel(t *testing.T) {
	whole := testTunnelView()
	for name, one := range map[string]struct {
		view *sidecar.TunnelView
		want string
	}{
		"a person": {view: whole, want: `ur-main: flags=4305<UP,POINTOPOINT,RUNNING,NOARP,MULTICAST>  mtu 1280
        inet 100.72.3.7  netmask 255.255.0.0  destination 100.72.3.7
        inet 100.65.3.7  netmask 255.255.0.0  destination 100.65.3.7
        inet6 fd12:3456:789a::2e  prefixlen 128  scopeid 0x0<global>
        RX packets 5120  bytes 4193280 (3.9 MiB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 3001  bytes 412009 (402.3 KiB)
        TX errors 0  dropped 6 overruns 0  carrier 0  collisions 0
        tunnel up  since 2026-12-29T15:00:00Z
        bridge enforcing_doc: the network's rules are in force, with an access list that says who reaches what
        waits for 1 link to be made, 2 rules whose key this device doesn't have yet
        network plum-home  0193f1a2-0000-0000-0000-000000000001
        block 100.72.0.0/16  replaces 100.65.0.0/16 until 2026-12-29T15:50:00Z
        shared 100.65.0.0/16 is also of network 0193f1a2-0000-0000-0000-000000000002, which isn't reached there, since this one joined first
        ipv6 fd12:3456:789a:1::/96 for the services that discovery finds  other IPv6 traffic is refused, as no exit carries it, and programs fall back to IPv4
        resolver 100.72.0.53  zones plum-home.example 72.100.in-addr.arpa  names 4  not asked by this computer: add 100.72.0.53 to the resolver of eth7
        queries answered 120  passed on 4  dropped 1
        route 100.72.0.0/17
        route 100.72.128.0/17
        route 100.72.200.4/32
        route 100.90.4.0/24  via harbor
        route 100.90.5.0/24  not in the tunnel: another route of this computer has it
        route 1 not in the tunnel: this computer has the same addresses beside it
        route 1 in the tunnel, but no device is left that serves it
        egress exits  default egress on, which the network requires  route local on
        default via lantern
        device harbor  100.72.1.8  link being made  last used 2026-12-29T15:12:00Z  direct or by relay
        device kiln  100.72.1.10  no link until something is sent to it  by relay
        device lantern  100.72.1.9  exit  link up  round trip 24 ms  last used 2026-12-29T15:12:00Z  direct or by relay
        device 100.72.200.4  of another network, which shares it  link failed, tried again with what is sent after 2026-12-29T15:13:00Z  by relay
        paired a5  not reached: it gives an address that isn't its own
        paired harbor  routes left out: 100.90.6.0/24 (own), 100.90.7.0/24 (earlier_pairing)  has the address of kiln, and harbor takes another
        forward tcp 127.0.0.1:15432  to harbor port 5432  1 connection  until 2026-12-29T15:30:00Z
        exposed tcp:8080  to 127.0.0.1:3000  until 2026-12-29T15:40:00Z
        exposed subnet 100.90.8.0/24  as 100.72.201.0/24
        exposed subnet 100.90.9.0/24
        exposed as an exit
        services 5 of other devices: ur bridge devices lists them
        dropped 3 while a link was being made or was full, 2 with no way out, 1 to a block that another network has here, 7 to where nothing answers or isn't open to this device, 9 of IPv6, which no exit carries, 8 that didn't translate between IPv6 and IPv4
        alarm base_refused
        alarm route_conflict: a route of the network isn't in the tunnel
        change not applied whole yet, and tried again: adding a route: no buffer space on eth7

`},
		"an agent": {view: whole.ForAgent(), want: `ur-main: flags=4305<UP,POINTOPOINT,RUNNING,NOARP,MULTICAST>  mtu 1280
        inet 100.72.3.7  netmask 255.255.0.0  destination 100.72.3.7
        inet 100.65.3.7  netmask 255.255.0.0  destination 100.65.3.7
        inet6 fd12:3456:789a::2e  prefixlen 128  scopeid 0x0<global>
        RX packets 5120  bytes 4193280 (3.9 MiB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 3001  bytes 412009 (402.3 KiB)
        TX errors 0  dropped 6 overruns 0  carrier 0  collisions 0
        tunnel up  since 2026-12-29T15:00:00Z
        bridge enforcing_doc: the network's rules are in force, with an access list that says who reaches what
        waits for 1 link to be made, 2 rules whose key this device doesn't have yet
        network 0193f1a2-0000-0000-0000-000000000001
        block 100.72.0.0/16  replaces 100.65.0.0/16 until 2026-12-29T15:50:00Z
        shared 100.65.0.0/16 is also of another network of this device, which isn't reached there, since this one joined first
        ipv6 fd12:3456:789a:1::/96 for the services that discovery finds  other IPv6 traffic is refused, as no exit carries it, and programs fall back to IPv4
        resolver 100.72.0.53  names 4  not asked by this computer. A person sees why with ur bash ifconfig
        queries answered 120  passed on 4  dropped 1
        route 100.72.0.0/16
        route 100.90.4.0/24  via 100.72.1.8
        route 2 not in the tunnel. A person sees why with ur bash ifconfig
        egress exits  default egress on, which the network requires  route local on
        default via 100.72.1.9
        device 100.72.1.8  link being made  last used 2026-12-29T15:12:00Z  direct or by relay
        device 100.72.1.9  exit  link up  round trip 24 ms  last used 2026-12-29T15:12:00Z  direct or by relay
        device 100.72.1.10  no link until something is sent to it  by relay
        forward tcp port 15432  to 100.72.1.8 port 5432  1 connection  until 2026-12-29T15:30:00Z
        exposed tcp:8080  until 2026-12-29T15:40:00Z
        exposed subnet  as 100.72.201.0/24
        exposed subnet  rule e3
        exposed as an exit
        dropped 3 while a link was being made or was full, 2 with no way out, 1 to a block that another network has here, 7 to where nothing answers or isn't open to this device, 9 of IPv6, which no exit carries, 8 that didn't translate between IPv6 and IPv4
        alarm base_refused
        alarm route_conflict: a route of the network isn't in the tunnel
        change not applied whole yet, and tried again. A person sees why with ur bash ifconfig

`},
		"a person, with the tunnel down and no address": {
			view: &sidecar.TunnelView{Name: "ur-main", Mtu: 1280, Tunnel: sidecar.TunnelDown, Network: "plum-home", State: "pending", Waits: map[string]int{"state": 1}, Block: "100.72.0.0/16", NameCount: 2},
			want: `ur-main: flags=4240<POINTOPOINT,NOARP,MULTICAST>  mtu 1280
        tunnel down: a person brings it up with ur tun
        bridge pending: the network's rules aren't here yet, and nothing private is reached until they are
        waits for the network's rules
        network plum-home
        block 100.72.0.0/16
        address none: a person claims one with ur tun ip auto
        ipv6 none: the network's addresses are IPv4, and IPv6 traffic goes outside the tunnel
        names 2, which resolve while the tunnel is up

`},
		"an agent of ours on a phone": {
			view: &sidecar.TunnelView{Mtu: 1280, Tunnel: sidecar.TunnelUp, IsApp: true, State: "enforcing_nodoc", NetworkId: "0193f1a2-0000-0000-0000-000000000001", Block: "100.72.0.0/16", Addresses: []string{"100.72.3.7"}, EgressMode: "auto",
				Devices: []*sidecar.TunnelDevice{{SidecarId: "a2", Address: "100.72.1.10"}}},
			want: `ur: flags=4305<UP,POINTOPOINT,RUNNING,NOARP,MULTICAST>  mtu 1280
        inet 100.72.3.7  netmask 255.255.0.0  destination 100.72.3.7
        tunnel up
        bridge enforcing_nodoc: the network's rules are in force, with no access list, so its devices all reach each other
        network 0193f1a2-0000-0000-0000-000000000001
        block 100.72.0.0/16
        ipv6 none: the network's addresses are IPv4
        egress auto
        device 100.72.1.10  by relay

`},
		"no bridge yet": {view: &sidecar.TunnelView{Name: "ur-main", Mtu: 1280, Tunnel: sidecar.TunnelNone}, want: `ur-main: flags=4240<POINTOPOINT,NOARP,MULTICAST>  mtu 1280
        tunnel none: ur has none on this system
        bridge none running here now, so this is all that is known
        ipv6 none: the network's addresses are IPv4, and IPv6 traffic goes outside the tunnel

`},
	} {
		end := tunnelRun(t, func(context.Context) (*sidecar.TunnelView, error) { return one.view, nil }, "ifconfig")
		if end.Stdout != one.want || end.Stderr != "" || end.Status != 0 {
			t.Errorf("%s: status %d, said %q, printed\n%swant\n%s", name, end.Status, end.Stderr, end.Stdout, one.want)
		}
	}
	unread := func(context.Context) (*sidecar.TunnelView, error) { return nil, errors.New("no verified log") }
	if end := tunnelRun(t, unread, "ifconfig"); end.Status != 1 || end.Stderr != "ifconfig: no verified log\n" {
		t.Errorf("no log: %+v", end)
	}
	if end := tunnelRun(t, nil, "ifconfig; ip addr"); end.Stdout != "" || end.Status != 127 || !strings.Contains(end.Stderr, "ip: command not found\nifconfig shows ur's tunnel") {
		t.Errorf("nobody who could say: %+v", end)
	}
}

// A long list shows its first ones and how many more there are, and with -v all of them.
func TestIfconfigCutsALongList(t *testing.T) {
	view := &sidecar.TunnelView{Tunnel: sidecar.TunnelDown}
	for i := range DefaultTunnelSettings().ListCount + 3 {
		view.Devices = append(view.Devices, &sidecar.TunnelDevice{SidecarId: fmt.Sprintf("a%d", i), Address: fmt.Sprintf("100.72.1.%d", i+1)})
	}
	tunnel := func(context.Context) (*sidecar.TunnelView, error) { return view, nil }
	if end := tunnelRun(t, tunnel, "ifconfig | grep -c ' device 100.72'; ifconfig | grep ' device ' | tail -n 1; ifconfig -v | grep -c ' device 100.72'; ifconfig -v | grep -c more"); end.Stdout != "8\n        device 3 more: ifconfig -v lists them\n11\n0\n" {
		t.Errorf("%+v", end)
	}
	settings := &TunnelSettings{ListCount: 2}
	if notes := Interfaces(view, settings)[0].Notes; !strings.HasSuffix(strings.Join(notes, "\n"), "device 100.72.1.2  by relay\ndevice 9 more: ifconfig -v lists them") {
		t.Errorf("two of them: %q", notes)
	}
}

// Whether the tunnel is up is always said, with how a person changes it.
func TestIfconfigSaysWhetherTheTunnelIsUp(t *testing.T) {
	for want, view := range map[string]*sidecar.TunnelView{
		"tunnel up\n": {Tunnel: sidecar.TunnelUp},
		"tunnel down: a person brings it up with ur tun\n":                                        {Tunnel: sidecar.TunnelDown},
		"tunnel down: a person brings it up with the VPN of the URnetwork app\n":                  {Tunnel: sidecar.TunnelDown, IsApp: true},
		"tunnel down here: it carries another network, and a person ends that with ur tun down\n": {Tunnel: sidecar.TunnelElsewhere},
		"tunnel none: a browser has none, and this page reaches devices by links of its own\n":    {Tunnel: sidecar.TunnelNone, IsApp: true},
		"tunnel unknown: the URnetwork app says whether its VPN is on\n":                          {IsApp: true},
	} {
		if got := tunnelLines(t, view, "tunnel"); got != want {
			t.Errorf("%+v: %q, want %q", view, got, want)
		}
	}
}

// Where default traffic goes and what becomes of IPv6, in few words.
func TestIfconfigSaysWhereDefaultTrafficGoes(t *testing.T) {
	const own, none = "default by this computer's own way", "ipv6 none: the network's addresses are IPv4, and IPv6 traffic "
	exit := []*sidecar.TunnelDevice{{SidecarId: "a3", Name: "lantern", Address: "100.72.1.9", IsExit: true}}
	for _, one := range []struct {
		mode     string
		devices  []*sidecar.TunnelDevice
		carried  sidecar.TunnelCarried
		want     string
		wantIpv6 string
	}{
		{mode: "exits", devices: exit, carried: sidecar.TunnelCarried{DefaultTraffic: "egress", IsDefaultRoute: true}, want: "default via lantern\n", wantIpv6: "is refused, as no exit carries it, and programs fall back to IPv4\n"},
		{mode: "exits", carried: sidecar.TunnelCarried{DefaultTraffic: "egress", IsDefaultRoute: true}, want: "default via an exit\n", wantIpv6: "is refused, as no exit carries it, and programs fall back to IPv4\n"},
		{mode: "auto", carried: sidecar.TunnelCarried{DefaultTraffic: "egress", IsDefaultRoute: true}, want: "default via a public exit\n", wantIpv6: "goes where other default traffic does\n"},
		{mode: "exits", devices: exit, carried: sidecar.TunnelCarried{DefaultTraffic: "egress", DefaultHeld: true, DefaultHeldReason: "rp_filter 1 on eth7"}, want: own + ": the exits are held and tried again: rp_filter 1 on eth7\n", wantIpv6: "goes outside the tunnel\n"},
		{mode: "exits", carried: sidecar.TunnelCarried{DefaultTraffic: "local"}, want: own + ": no exit is usable now\n", wantIpv6: "goes outside the tunnel\n"},
		{mode: "auto", carried: sidecar.TunnelCarried{DefaultTraffic: "off"}, want: own + "\n", wantIpv6: "goes outside the tunnel\n"},
		{mode: "exits", carried: sidecar.TunnelCarried{DefaultTraffic: "refused", IsDefaultRoute: true}, want: "default refused: no exit is usable now\n", wantIpv6: "is refused, as other default traffic is\n"},
		{mode: "none", carried: sidecar.TunnelCarried{DefaultTraffic: "refused", IsDefaultRoute: true}, want: "default refused: there is no exit\n", wantIpv6: "is refused, as other default traffic is\n"},
	} {
		view := &sidecar.TunnelView{Tunnel: sidecar.TunnelUp, EgressMode: one.mode, Devices: one.devices, Carried: &one.carried}
		if got := tunnelLines(t, view, "default"); got != one.want {
			t.Errorf("%s %+v: %q, want %q", one.mode, one.carried, got, one.want)
		}
		if got := tunnelLines(t, view, "ipv6"); got != none+one.wantIpv6 {
			t.Errorf("%s %+v: %q, want %q", one.mode, one.carried, got, none+one.wantIpv6)
		}
	}
	// the network holds default egress on, whatever the person chose
	for want, choice := range map[string]*sidecar.TunnelDefaultChoice{
		"egress exits  default egress off  route local on\n":                                                        {IsLocal: true},
		"egress exits  default egress on, which the network requires where the person chose off  route local off\n": {IsEgressRequired: true},
	} {
		if got := tunnelLines(t, &sidecar.TunnelView{EgressMode: "exits", Default: choice}, "egress"); got != want {
			t.Errorf("%+v: %q, want %q", choice, got, want)
		}
	}
	if got := tunnelLines(t, &sidecar.TunnelView{NameCount: 3, Carried: &sidecar.TunnelCarried{}}, "names"); got != "names 3, which don't resolve here now\n" {
		t.Errorf("no resolver: %q", got)
	}
	// why there is none for what discovery finds
	view := &sidecar.TunnelView{Tunnel: sidecar.TunnelUp, Carried: &sidecar.TunnelCarried{Ipv6Unset: true, Ipv6Error: "no IPv6 here"}}
	if got := tunnelLines(t, view, "ipv6"); got != none+"goes outside the tunnel  the services that discovery finds have none: no IPv6 here\n" {
		t.Errorf("no translator: %q", got)
	}
}

// Each kind that the bridge has for a state or a wait has its meaning.
func TestIfconfigKnowsEachStateAndWait(t *testing.T) {
	for state, meaning := range tunnelStateMeanings {
		if got := tunnelLines(t, &sidecar.TunnelView{State: state}, "bridge"); got != "bridge "+state+": "+meaning+"\n" {
			t.Errorf("%s: %q", state, got)
		}
	}
	waits := map[string]int{"delegation": 1, "link": 2, "seal": 1, "state": 1, "tide": 3}
	if got, want := tunnelLines(t, &sidecar.TunnelView{Waits: waits}, "waits"), "waits for 1 link to be signed by this device, 2 links to be made, 1 rule whose key this device doesn't have yet, the network's rules, 3 tide\n"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}
