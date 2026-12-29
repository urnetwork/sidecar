package scriptevs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// ifconfig in an agent's shell, over a view of the tunnel.
func tunnelRun(t *testing.T, tunnel func(context.Context) (*sidecar.TunnelView, error), text string) *sidecar.HarnessScriptEnd {
	t.Helper()
	end, err := shell{}.RunScript(t.Context(), &sidecar.HarnessScript{
		Text: text, Now: func() time.Time { return time.UnixMilli(1800000000000) }, Timeout: 10 * time.Second, OutputByteCount: 4000, Tunnel: tunnel,
	})
	if err != nil {
		t.Fatal(err)
	}
	return end
}

// What is known of the tunnel is said, a line for each, and nothing of what isn't (CO-254).
func TestIfconfigSaysWhatIsKnownOfTheTunnel(t *testing.T) {
	for name, one := range map[string]struct {
		view *sidecar.TunnelView
		want string
	}{
		"an agent of ours, on any device": {
			view: &sidecar.TunnelView{State: "enforcing_doc", Block: "100.72.0.0/16", PreviousBlock: "100.65.0.0/16", Addresses: []string{"100.72.3.7", "100.65.3.7"}, EgressMode: "exits"},
			want: `ur: flags=4240<POINTOPOINT,NOARP,MULTICAST>
        inet 100.72.3.7  netmask 255.255.0.0  destination 100.72.3.7
        inet 100.65.3.7  netmask 255.255.0.0  destination 100.65.3.7
        block 100.72.0.0/16  replaces 100.65.0.0/16
        egress exits
        bridge enforcing_doc
        tunnel for a person to see and to bring up: ur tun, or the VPN of the URnetwork app

`},
		"a person, with the tunnel up": {
			view: &sidecar.TunnelView{Name: "ur-main", Mtu: 1280, Tunnel: sidecar.TunnelUp, Network: "plum-home", State: "enforcing_doc", Waits: []string{"delegation", "link"}, Block: "100.72.0.0/16", Addresses: []string{"100.72.3.7"}, EgressMode: "exits",
				Carried: &sidecar.TunnelCarried{Routes: []string{"100.72.0.0/16", "100.90.4.0/24"}, Ipv6Address: "fd12:3456:789a::2e", Resolver: "100.72.0.53", Zones: []string{"plum-home.example", "72.100.in-addr.arpa"},
					DefaultTraffic: "egress", Exits: []string{"harbor", "lantern"}, Received: sidecar.TunnelTraffic{PacketCount: 5120, ByteCount: 4193280}, Sent: sidecar.TunnelTraffic{PacketCount: 3001, ByteCount: 412009, DroppedCount: 2}}},
			want: `ur-main: flags=4305<UP,POINTOPOINT,RUNNING,NOARP,MULTICAST>  mtu 1280
        inet 100.72.3.7  netmask 255.255.0.0  destination 100.72.3.7
        inet6 fd12:3456:789a::2e  prefixlen 128  scopeid 0x0<global>
        RX packets 5120  bytes 4193280 (3.9 MiB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 3001  bytes 412009 (402.3 KiB)
        TX errors 0  dropped 2 overruns 0  carrier 0  collisions 0
        network plum-home
        block 100.72.0.0/16
        resolver 100.72.0.53  zones plum-home.example 72.100.in-addr.arpa
        route 100.72.0.0/16
        route 100.90.4.0/24
        default via harbor lantern
        bridge enforcing_doc  waits for delegation link

`},
		"a person, with the tunnel down and no address": {
			view: &sidecar.TunnelView{Name: "ur-main", Mtu: 1280, Tunnel: sidecar.TunnelDown, Network: "plum-home", State: "pending", Waits: []string{"state"}, Block: "100.72.0.0/16"},
			want: `ur-main: flags=4240<POINTOPOINT,NOARP,MULTICAST>  mtu 1280
        network plum-home
        block 100.72.0.0/16
        address none: a person claims one with ur tun ip auto
        bridge pending  waits for state
        tunnel down: a person brings it up with ur tun

`},
		"nothing known": {view: &sidecar.TunnelView{Name: "ur-main", Tunnel: sidecar.TunnelNone}, want: `ur-main: flags=4240<POINTOPOINT,NOARP,MULTICAST>
        tunnel none: ur has none on this system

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

// Where default traffic goes, in few words.
func TestIfconfigSaysWhereDefaultTrafficGoes(t *testing.T) {
	for want, one := range map[string]struct {
		mode    string
		carried sidecar.TunnelCarried
	}{
		"default via lantern\n":       {mode: "exits", carried: sidecar.TunnelCarried{DefaultTraffic: "egress", Exits: []string{"lantern"}}},
		"default via a public exit\n": {mode: "auto", carried: sidecar.TunnelCarried{DefaultTraffic: "egress"}},
		"default by this computer's own way: the exits are held, and ur tun says why\n": {mode: "exits", carried: sidecar.TunnelCarried{DefaultTraffic: "egress", DefaultHeld: true, Exits: []string{"lantern"}}},
		"default by this computer's own way: no exit is usable now\n":                   {mode: "exits", carried: sidecar.TunnelCarried{DefaultTraffic: "local"}},
		"default by this computer's own way\n":                                          {mode: "auto", carried: sidecar.TunnelCarried{DefaultTraffic: "off"}},
		"default refused: no exit is usable now\n":                                      {mode: "exits", carried: sidecar.TunnelCarried{DefaultTraffic: "refused"}},
		"default refused: there is no exit\n":                                           {mode: "none", carried: sidecar.TunnelCarried{DefaultTraffic: "refused"}},
		"":                                                                              {mode: "exits"},
	} {
		view := &sidecar.TunnelView{Name: "ur-main", Tunnel: sidecar.TunnelUp, EgressMode: one.mode, Carried: &one.carried}
		if end := tunnelRun(t, func(context.Context) (*sidecar.TunnelView, error) { return view, nil }, "ifconfig | sed -n 's/^ *default/default/p'"); end.Stdout != want {
			t.Errorf("%+v: %q, want %q", one, end.Stdout, want)
		}
	}
}
