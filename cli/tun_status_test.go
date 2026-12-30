package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A bridge with two devices, one of them the exit, one more that has no name, and a subnet behind the exit.
func setTestTunState(t *testing.T, tunBridge *testTunBridge) (lantern, harbor, unnamed sidecar.Id) {
	t.Helper()
	lantern, harbor, unnamed = sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	entry := func(address uint32, length uint32, sidecarId sidecar.Id, ruleId []byte) *bridge.BridgeRuleEntry {
		return &bridge.BridgeRuleEntry{Prefix: &bridge.BridgeIpv4Prefix{Address: address, Length: length}, Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK,
			Links: []*bridge.BridgeRuleLink{{TargetSidecarId: sidecarId.Bytes(), RuleId: ruleId}}}
	}
	rules, err := proto.Marshal(&bridge.BridgeRules{
		Block: &bridge.BridgeIpv4Prefix{Address: 0x64460000, Length: 16},
		Entries: []*bridge.BridgeRuleEntry{
			entry(0x64460102, 32, lantern, nil), entry(0x64460103, 32, harbor, nil), entry(0x64460104, 32, unnamed, nil), entry(0x645A0400, 24, lantern, []byte{0xAB}),
		},
		Maps:   []*bridge.BridgeRuleMap{{MapId: []byte{1}, Protocol: 6, Ports: []*bridge.BridgePortRange{{First: 8080, Last: 8080}}, Target: []byte{127, 0, 0, 1}, TargetPort: 3000}},
		Egress: &bridge.BridgeRuleEgress{Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, Exits: []*bridge.BridgeRuleLink{{TargetSidecarId: lantern.Bytes(), RuleId: []byte{0xAC}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tunBridge.stateLock.Lock()
	defer tunBridge.stateLock.Unlock()
	tunBridge.state = &bridge.BridgeState{Rules: rules, Names: map[string]uint32{"lantern": 0x64460102, "harbor": 0x64460103}}
	tunBridge.routes = []netip.Prefix{netip.MustParsePrefix("100.70.0.53/32"), netip.MustParsePrefix("100.70.1.2/32"), netip.MustParsePrefix("100.70.1.3/32"), netip.MustParsePrefix("100.70.1.4/32"), netip.MustParsePrefix("100.90.4.0/24"), netip.MustParsePrefix("100.90.5.0/24")}
	tunBridge.links = []device.BridgeLinkStatus{
		{SidecarId: connect.Id(lantern), State: device.BridgeLinkUp, LastSentAt: time.UnixMilli(1900000012000), RoundTrip: 24 * time.Millisecond},
		{SidecarId: connect.Id(harbor), State: device.BridgeLinkFailed, RetryAt: time.UnixMilli(1900000030000)},
		{SidecarId: connect.Id(harbor), State: device.BridgeLinkNone},
	}
	tunBridge.status.EgressMode, tunBridge.status.EgressExitCount, tunBridge.status.DefaultEgressRequired = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, 1, true
	tunBridge.status.RouteConflictCount, tunBridge.status.HeldRejectCount = 1, 2
	tunBridge.status.PreviousBlock, tunBridge.status.PreviousBlockDrainUntil = netip.MustParsePrefix("100.65.0.0/16"), time.UnixMilli(1900000060000)
	tunBridge.status.Waits = []device.BridgeWait{{Kind: device.BridgeWaitLink, Count: 2}}
	tunBridge.status.Alarms = []device.BridgeAlarm{{Kind: device.BridgeAlarmRouteConflict}}
	tunBridge.status.PostureAlarms = []device.PostureAlarm{{Kind: device.PostureAlarmBaseRefused}, {Kind: device.PostureAlarmBaseRefused}}
	tunBridge.status.Overdue = &device.PostureOverdue{}
	tunBridge.status.RejectSentCount, tunBridge.status.ResolverAnsweredCount = 100, 50
	return lantern, harbor, unnamed
}

// tun.status answers with all that the daemon knows of its tunnel: what the bridge has, up or not, and what the tunnel
// carries while it is up, counted since then (CO-256).
func TestTunStatusTellsAllThatTheDaemonKnows(t *testing.T) {
	networkId, other := sidecar.NewId(), sidecar.NewId()
	system := newTestTunSystem()
	system.iface.conflicts = []netip.Prefix{netip.MustParsePrefix("100.90.5.0/24")}
	bridges, tunBridge := newTestUrBridgeDaemon(t, system, networkId, false)
	clock := sidecartest.NewFakeClock(time.UnixMilli(1900000000000))
	bridges.clock = clock
	lantern, harbor, unnamed := setTestTunState(t, tunBridge)
	listErr := error(nil)
	shown := &urTunShown{bridges: bridges, networkName: func(sidecar.Id) string { return "plum-home" },
		listed: func(context.Context, sidecar.Id, *sidecar.Sidecar) (*sidecar.DaemonBridgeStatusReply, error) {
			list := urBridgeListOf(networkId, sidecar.Id{}, tunBridge.Status(), nil)
			list.Waits["seal"] = 1
			list.Rules = []*sidecar.DaemonBridgeRule{{Kind: "route", Owner: lantern, Prefixes: []string{"100.90.4.0/24"}}, {Kind: "route", Owner: harbor, Prefixes: []string{"0.0.0.0/0"}}, {Kind: "map", Owner: lantern, Prefixes: []string{"0.0.0.0/0"}}}
			list.Paired = []*sidecar.DaemonBridgePaired{{SidecarId: harbor}, {SidecarId: other, Dropped: []*sidecar.DaemonBridgePairedDrop{{Prefix: "100.90.6.0/24", Reason: "own"}}, MeetsSidecarId: &harbor, MoverSidecarId: &other}}
			return &sidecar.DaemonBridgeStatusReply{List: list, Forwards: []*sidecar.DaemonBridgeForwardStatus{
				{ForwardId: "f1", Protocol: "tcp", Target: harbor, Port: 5432, LocalPort: 15432, LocalAddresses: []string{"127.0.0.1:15432"}, ConnCount: 2, ExpiresMs: 99},
			}}, listErr
		}}
	view := func(networkId sidecar.Id) *sidecar.TunnelView {
		t.Helper()
		view, err := shown.view(t.Context(), networkId, nil)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	same := func(what string, got, want *sidecar.TunnelView) {
		t.Helper()
		gotJson, _ := json.Marshal(got)
		wantJson, _ := json.Marshal(want)
		if !bytes.Equal(gotJson, wantJson) {
			t.Errorf("%s:\n%s\nwant\n%s", what, gotJson, wantJson)
		}
	}
	known := &sidecar.TunnelView{
		Name: "ur-test", Mtu: 1280, Tunnel: sidecar.TunnelDown, State: "enforcing_doc", Waits: map[string]int{"link": 2, "seal": 1}, Alarms: []string{"base_refused", "narrowing_overdue", "route_conflict"},
		Network: "plum-home", NetworkId: networkId.String(), Block: "100.70.0.0/16", PreviousBlock: "100.65.0.0/16", PreviousBlockUntilMs: 1900000060000,
		Addresses: []string{"100.70.9.9"}, NameCount: 2, EgressMode: "exits", Default: &sidecar.TunnelDefaultChoice{IsEgress: true, IsEgressRequired: true, IsLocal: true},
		Devices: []*sidecar.TunnelDevice{
			{SidecarId: harbor.String(), Name: "harbor", Address: "100.70.1.3", Link: sidecar.TunnelLinkFailed, RetryMs: 1900000030000},
			{SidecarId: lantern.String(), Name: "lantern", Address: "100.70.1.2", IsExit: true, Link: sidecar.TunnelLinkUp, SentMs: 1900000012000, RoundTripMs: 24},
			{SidecarId: unnamed.String(), Address: "100.70.1.4", Link: sidecar.TunnelLinkNone},
		},
		Paired:   []*sidecar.TunnelPaired{{SidecarId: other.String(), LeftRoutes: []string{"100.90.6.0/24 (own)"}, MeetsSidecarId: harbor.String(), MoverSidecarId: other.String()}},
		Forwards: []*sidecar.TunnelForward{{Id: "f1", Protocol: "tcp", SidecarId: harbor.String(), Port: 5432, LocalPort: 15432, LocalAddresses: []string{"127.0.0.1:15432"}, ConnectionCount: 2, UntilMs: 99}},
		Exposed:  []*sidecar.TunnelExposed{{Id: "01", Kind: sidecar.TunnelExposedPort, Ports: []string{"tcp:8080"}, Target: "127.0.0.1:3000"}},
	}
	same("down", view(networkId), known)

	system.iface.stateLock.Lock()
	system.iface.exitsErr = errors.New("rp_filter 1 on eth7")
	system.iface.stateLock.Unlock()
	if _, err := bridges.tunUp(networkId, nil, nil); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)
	tunBridge.stateLock.Lock()
	// what the bridge refused and answered before the tunnel came up isn't the tunnel's
	tunBridge.status.RejectSentCount, tunBridge.status.RejectUnsentCount, tunBridge.status.Ipv6RejectedCount = 106, 1, 3
	tunBridge.status.ResolverAnsweredCount, tunBridge.status.ResolverPassedCount, tunBridge.status.ResolverDroppedCount = 57, 2, 1
	tunBridge.stateLock.Unlock()
	known.Tunnel, known.UpSinceMs = sidecar.TunnelUp, 1900000000000
	known.Carried = &sidecar.TunnelCarried{
		Routes: []*sidecar.TunnelRoute{
			{Prefix: "100.70.0.53/32", Of: "100.70.0.53/32"}, {Prefix: "100.70.1.2/32", Of: "100.70.1.2/32", Device: lantern.String()}, {Prefix: "100.70.1.3/32", Of: "100.70.1.3/32", Device: harbor.String()},
			{Prefix: "100.70.1.4/32", Of: "100.70.1.4/32", Device: unnamed.String()}, {Prefix: "100.90.4.0/24", Of: "100.90.4.0/24", Via: []string{lantern.String()}, IsListed: true},
		},
		HeldRoutes: []string{"100.90.5.0/24"}, LeftRouteCount: 1, LostRouteCount: 2,
		Resolver: "100.70.0.53", Zones: []string{"net.example", "70.100.in-addr.arpa"}, AnsweredCount: 7, PassedCount: 2, UnreadCount: 1,
		DefaultTraffic: "egress", DefaultHeld: true, DefaultHeldReason: "rp_filter 1 on eth7",
		Dropped: sidecar.TunnelDropped{RefusedCount: 4, Ipv6Count: 3},
	}
	same("up", view(networkId), known)

	// without the rules' listing an agent isn't told of the subnet, and the rest stands
	listErr = errors.New("no config")
	unlisted := view(networkId)
	if len(unlisted.Forwards) != 0 || unlisted.Carried.Routes[4].IsListed || unlisted.Waits["link"] != 2 || len(unlisted.Devices) != 3 {
		t.Errorf("without the listing: %+v", unlisted)
	}
	// the tunnel is another network's, for one without a bridge here among them
	elsewhere := view(other)
	if elsewhere.Tunnel != sidecar.TunnelElsewhere || elsewhere.State != "" || elsewhere.Mtu != 1280 || elsewhere.Carried != nil {
		t.Errorf("another network's: %+v", elsewhere)
	}
	// a system without a tunnel for ur
	none, _ := newTestUrBridgeDaemon(t, nil, networkId, false)
	shown.bridges = none
	if got := view(networkId); got.Tunnel != sidecar.TunnelNone {
		t.Errorf("no tunnel here: %+v", got)
	}
}

// Each block that a network has with another of this device is shown, with which of them joined first.
func TestTunStatusTellsOfSharedBlocks(t *testing.T) {
	networkId, other, third := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	bridges := &urBridgeDaemon{sharedBlocks: []urSharedBlock{
		{Block: netip.MustParsePrefix("100.65.0.0/16"), NetworkId: other, OwnerNetworkId: networkId}, {Block: netip.MustParsePrefix("100.98.0.0/16"), NetworkId: other, OwnerNetworkId: third},
		{Block: netip.MustParsePrefix("100.99.0.0/16"), NetworkId: networkId, OwnerNetworkId: other},
	}}
	want := []*sidecar.TunnelSharedBlock{{Block: "100.65.0.0/16", NetworkId: other.String(), IsFirst: true}, {Block: "100.99.0.0/16", NetworkId: other.String()}}
	if got := bridges.shownSharedBlocks(networkId); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// ifconfig in ur bash, over a daemon and the bridge of a real network: the tunnel down, up and down again, with this
// device's own address from the log, and nothing of this computer's own interfaces (CO-254).
func TestUrBashShowsTheTunnel(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	key, _, err := sidecar.NewGkmFirstGeneration(network.ConfigRepoId(), network.Id("ifconfig config group"), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: network.Tip(), Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	holdTestUrConfigKey(t, key)
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)
	// after the follower's own, which it installs before it stands
	t.Cleanup(running.InstallConfigKeys(testUrForwardKeys{key}))
	socketPath := world.daemon(running).socketPath
	ur := func(words ...string) (stdout string, stderr string, code int) {
		t.Helper()
		cli, out, errs := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		code = cli.main(world.ctx, append([]string{"ur"}, words...))
		return out.String(), errs.String(), code
	}
	want := func(script string, wanted string, wantedCode int) {
		t.Helper()
		if stdout, stderr, code := ur("bash", script); stdout+stderr != wanted || code != wantedCode {
			t.Errorf("%s: exit %d, printed\n%s%swant\n%s", script, code, stdout, stderr, wanted)
		}
	}
	if _, stderr, code := ur("tun", "ip"); code != urExitOk {
		t.Fatalf("ur tun ip: %s", stderr)
	}
	world.awaitEnforcing(world.heldBridges()[network.NetworkId()])
	down := `ur-test: flags=4240<POINTOPOINT,NOARP,MULTICAST>  mtu 1280
        tunnel down: a person brings it up with ur tun
        bridge enforcing_nodoc: the network's rules are in force, with no access list, so its devices all reach each other
        network plum-home  ` + network.NetworkId().String() + `
        block 100.80.0.0/16
        address none: a person claims one with ur tun ip auto
        ipv6 none: the network's addresses are IPv4, and IPv6 traffic goes outside the tunnel
        egress auto  default egress on  route local on

`
	want("ifconfig", down, 0)
	want("ifconfig -a ur-test", down, 0)
	want("ifconfig lo", "lo: error fetching interface information: Device not found\n", 1)
	want("ifconfig ur-test up", "ifconfig: nothing changed. To bring the tunnel up, a person runs ur tun\n", 1)
	if world.bridges.tunStatus() != nil {
		t.Error("ifconfig brought the tunnel up")
	}
	if _, stderr, code := ur("tun", "ip", "100.80.3.7"); code != urExitOk {
		t.Fatalf("ur tun ip 100.80.3.7: %s", stderr)
	}
	network.Sync()
	world.standing(running, network)
	if _, stderr, code := ur("tun"); code != urExitOk {
		t.Fatalf("ur tun: %s", stderr)
	}
	waitTunEvents(t, world.system.iface.events, "the address on the device", func() bool {
		status := world.bridges.tunStatus()
		return status != nil && slices.Equal(status.Addresses, []string{"100.80.3.7"})
	})
	tun := func() *urTun {
		world.bridges.stateLock.Lock()
		defer world.bridges.stateLock.Unlock()
		return world.bridges.tun
	}()
	tun.write(connect.TransferPath{}, 0, nil, testTunPacket("100.80.0.53", "100.80.3.7", 17, []byte("an answer")))
	shown, stderr, code := ur("bash", "ifconfig")
	for _, line := range []string{"ur-test: flags=4305<UP,POINTOPOINT,RUNNING,NOARP,MULTICAST>  mtu 1280\n        inet 100.80.3.7  netmask 255.255.0.0  destination 100.80.3.7\n        RX packets 1  bytes ",
		"        tunnel up  since 20", "\n        bridge enforcing_nodoc: ", "\n        network plum-home  ", "\n        block 100.80.0.0/16\n        ipv6 none: ", "\n        route 100.80.", "\n        default by this computer's own way\n"} {
		if !strings.Contains(shown, line) {
			t.Errorf("up: exit %d, %q, no %q in\n%s", code, stderr, line, shown)
		}
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, one := range interfaces {
		if strings.Contains(shown, one.Name+": ") || 0 < len(one.HardwareAddr) && strings.Contains(shown, one.HardwareAddr.String()) {
			t.Errorf("it shows %s of this computer:\n%s", one.Name, shown)
		}
	}

	// an agent's shell, whose process a harness started
	previous := urTunUnderHarness
	t.Cleanup(func() { urTunUnderHarness = previous })
	urTunUnderHarness = func(context.Context, *sidecar.DaemonCall) bool { return true }
	forAgent, _, _ := ur("bash", "ifconfig")
	if want := strings.NewReplacer("network plum-home  ", "network ", ": this platform's tun carries no IPv6 for the translator", ". A person sees why with ur bash ifconfig").Replace(shown); testTunNames.ReplaceAllString(forAgent, "") != testTunNames.ReplaceAllString(want, "") || strings.Contains(forAgent, "plum-home") {
		t.Errorf("an agent is shown\n%s\nand a person\n%s", forAgent, shown)
	}
	// and one of ours, which has no shell of its own
	(&urTunShown{bridges: world.bridges, networkName: func(sidecar.Id) string { return "plum-home" }}).serve(running)
	if view, err := running.AgentTunnelView(world.ctx); err != nil || view.Tunnel != sidecar.TunnelUp || view.Network != "" || !slices.Equal(view.Addresses, []string{"100.80.3.7"}) {
		t.Errorf("our own agent is told %+v, %v", view, err)
	}
	urTunUnderHarness = previous
	if _, stderr, code := ur("tun", "down"); code != urExitOk {
		t.Fatalf("ur tun down: %s", stderr)
	}
	if shown, _, _ := ur("bash", "ifconfig"); !strings.Contains(shown, "flags=4240<POINTOPOINT,NOARP,MULTICAST>") || !strings.Contains(shown, "inet 100.80.3.7") || !strings.Contains(shown, "tunnel down: ") {
		t.Errorf("down again:\n%s", shown)
	}
}

// The zones that a person sees, which an agent isn't told.
var testTunNames = regexp.MustCompile(`  zones [^ ]+(?: [^ ]+)*`)

// On a device in no network ifconfig says so, and how it comes into one.
func TestUrBashIfconfigWithoutANetwork(t *testing.T) {
	bridges := newUrBridgeDaemon(t.Context(), &urBridgeDaemonArgs{Instance: "test"})
	t.Cleanup(bridges.close)
	socketPath := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod((&urTunShown{bridges: bridges, networkName: daemon.NetworkName}).method()); err != nil {
			t.Fatal(err)
		}
	}).socketPath
	cli, stdout, stderr := newTestUrCli(socketPath)
	cli.settings.ScriptTemporary = t.TempDir()
	if code := cli.main(t.Context(), []string{"ur", "bash", "ifconfig"}); code != 1 || stdout.Len() != 0 || stderr.String() != "ifconfig: nobody is signed in on this computer yet: run ur login\n" {
		t.Errorf("exit %d, printed %q, said %q", code, stdout, stderr)
	}
}
