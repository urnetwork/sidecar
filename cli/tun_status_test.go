package cli

import (
	"context"
	"crypto/sha256"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// tun.status answers the person with all that the tunnel carries, and an agent's shell with what bridge.status, tun.ip
// and bridge.devices tell it already.
func TestTunStatusTellsAnAgentLess(t *testing.T) {
	networkId := sidecar.NewId()
	bridges, _ := newTestUrBridgeDaemon(t, newTestTunSystem(), networkId, false)
	view := func(networkId sidecar.Id, underHarness bool) *sidecar.TunnelView {
		t.Helper()
		view, err := bridges.tunnelView(networkId, nil, underHarness)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	known := &sidecar.TunnelView{Name: "ur-test", Mtu: testUrTunSettings().Mtu, Tunnel: sidecar.TunnelDown, State: "enforcing_doc", Block: "100.70.0.0/16", Addresses: []string{"100.70.9.9"}, EgressMode: "auto"}
	for _, underHarness := range []bool{false, true} {
		if got := view(networkId, underHarness); !reflect.DeepEqual(got, known) {
			t.Errorf("down, under a harness %t: %+v, want %+v", underHarness, got, known)
		}
	}
	if _, err := bridges.tunUp(networkId, nil, nil); err != nil {
		t.Fatal(err)
	}
	known.Tunnel = sidecar.TunnelUp
	if got := view(networkId, true); !reflect.DeepEqual(got, known) {
		t.Errorf("up, to an agent: %+v, want %+v", got, known)
	}
	known.Carried = &sidecar.TunnelCarried{Routes: []string{"100.70.0.53/32", "100.70.1.2/32"}, Resolver: "100.70.0.53", Zones: []string{"net.example", "70.100.in-addr.arpa"}, DefaultTraffic: "local"}
	if got := view(networkId, false); !reflect.DeepEqual(got, known) {
		t.Errorf("up, to a person: %+v %+v, want %+v", got, got.Carried, known.Carried)
	}
	// the tunnel is another network's: the person hears so, and an agent that it isn't this one's
	bridges.stateLock.Lock()
	bridges.tun.networkId = sidecar.NewId()
	bridges.stateLock.Unlock()
	if person, agent := view(networkId, false), view(networkId, true); person.Tunnel != sidecar.TunnelElsewhere || person.Carried != nil || agent.Tunnel != sidecar.TunnelDown {
		t.Errorf("another network's: %q to a person, %q to an agent", person.Tunnel, agent.Tunnel)
	}
}

// An exit is named as its private name, else its address, else its id.
func TestTunExitsHaveNames(t *testing.T) {
	lantern, harbor, kiln := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	link := func(sidecarId sidecar.Id, ruleId []byte) []*bridge.BridgeRuleLink {
		return []*bridge.BridgeRuleLink{{TargetSidecarId: sidecarId.Bytes(), RuleId: ruleId}}
	}
	host := func(ipv4 uint32) *bridge.BridgeIpv4Prefix { return &bridge.BridgeIpv4Prefix{Address: ipv4, Length: 32} }
	rules, err := proto.Marshal(&bridge.BridgeRules{
		Entries: []*bridge.BridgeRuleEntry{
			{Prefix: host(0x64460107), Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK, Links: link(lantern, nil)},
			{Prefix: host(0x64460108), Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK, Links: link(harbor, nil)},
			// a route of one address isn't its host's own
			{Prefix: host(0x64460109), Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK, Links: link(kiln, []byte("a route"))},
		},
		Egress: &bridge.BridgeRuleEgress{Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, Exits: slices.Concat(link(lantern, []byte("x")), link(harbor, []byte("y")), link(kiln, []byte("z")))},
	})
	if err != nil {
		t.Fatal(err)
	}
	names, err := urTunExitNames(&bridge.BridgeState{Rules: rules, Names: map[string]uint32{"lantern": 0x64460107, "nobody": 0x64460109}})
	want := []string{"100.70.1.8", kiln.String(), "lantern"}
	slices.Sort(want)
	if err != nil || !slices.Equal(names, want) {
		t.Errorf("%q, %v, want %q", names, err, want)
	}
	if names, err := urTunExitNames(nil); err != nil || len(names) != 0 {
		t.Errorf("no state: %q, %v", names, err)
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
	t.Cleanup(running.InstallConfigKeys(testUrForwardKeys{key}))
	world.standing(running, network)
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
	const down = `ur-test: flags=4240<POINTOPOINT,NOARP,MULTICAST>  mtu 1280
        network plum-home
        block 100.80.0.0/16
        address none: a person claims one with ur tun ip auto
        egress auto
        bridge enforcing_nodoc
        tunnel down: a person brings it up with ur tun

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
		"        network plum-home\n        block 100.80.0.0/16\n", "        route 100.80.", "        default by this computer's own way\n        bridge enforcing_nodoc\n"} {
		if !strings.Contains(shown, line) {
			t.Errorf("up: exit %d, %q, no %q in\n%s", code, stderr, line, shown)
		}
	}
	if strings.Contains(shown, "tunnel") {
		t.Errorf("up, and says how to bring it up:\n%s", shown)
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
	want("ifconfig", `ur-test: flags=4305<UP,POINTOPOINT,RUNNING,NOARP,MULTICAST>  mtu 1280
        inet 100.80.3.7  netmask 255.255.0.0  destination 100.80.3.7
        network plum-home
        block 100.80.0.0/16
        egress auto
        bridge enforcing_nodoc
        tunnel up: a person sees its routes, names and default traffic

`, 0)
	urTunUnderHarness = previous
	if _, stderr, code := ur("tun", "down"); code != urExitOk {
		t.Fatalf("ur tun down: %s", stderr)
	}
	if shown, _, _ := ur("bash", "ifconfig"); !strings.Contains(shown, "flags=4240<POINTOPOINT,NOARP,MULTICAST>") || !strings.Contains(shown, "inet 100.80.3.7") || !strings.Contains(shown, "tunnel down: ") {
		t.Errorf("down again:\n%s", shown)
	}
}

// On a device in no network ifconfig says so, and how it comes into one.
func TestUrBashIfconfigWithoutANetwork(t *testing.T) {
	bridges := newUrBridgeDaemon(t.Context(), &urBridgeDaemonArgs{Instance: "test"})
	t.Cleanup(bridges.close)
	socketPath := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(urTunStatusMethod(bridges, daemon.NetworkName)); err != nil {
			t.Fatal(err)
		}
	}).socketPath
	cli, stdout, stderr := newTestUrCli(socketPath)
	cli.settings.ScriptTemporary = t.TempDir()
	if code := cli.main(t.Context(), []string{"ur", "bash", "ifconfig"}); code != 1 || stdout.Len() != 0 || stderr.String() != "ifconfig: nobody is signed in on this computer yet: run ur login\n" {
		t.Errorf("exit %d, printed %q, said %q", code, stdout, stderr)
	}
}
