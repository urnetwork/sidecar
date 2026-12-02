//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

const (
	s8DiscoveryService      = "_remotepairing._tcp"
	s8DiscoveryPhone        = "S8FixturePhone"
	s8DiscoveryLabel        = "s8-fixture-phone"
	s8DiscoveryHostLabel    = "s8-advertiser"
	s8DiscoveryControl      = "S8FixtureControl"
	s8DiscoveryTxt          = "fixture=s8-phone"
	s8DiscoveryPort         = 8627
	s8DiscoveryControlPort  = 8628
	s8ExistingFixtureSubnet = "198.51.100.0/30"
	s8PartitionTestTimeout  = 220 * time.Second
	s8PartitionRecovery     = 75 * time.Second

	// org.freedesktop.resolve1's MDNS_IPV4, MDNS_IPV6 and NO_SYNTHESIZE query flags.
	s8ResolvedMdns         = uint64(1<<3 | 1<<4)
	s8ResolvedNoSynthesize = uint64(1 << 11)
)

// The advertiser supplies the gathered records of a private synthetic device. Publication, the watch, and the
// viewer's TUN and resolver run through the normal daemon composition.
type s8DiscoveryAdvertiser struct {
	lan     netip.Addr
	phone   bool
	control bool
}

func (advertiser s8DiscoveryAdvertiser) Gather(ctx context.Context, _ []string, report func([]*sidecar.BridgeDiscoveryGathered)) {
	expires := time.Now().Add(4 * time.Minute)
	var instances []*sidecar.BridgeDiscoveryGathered
	if advertiser.phone {
		instances = append(instances, &sidecar.BridgeDiscoveryGathered{
			Name: s8DiscoveryPhone, Service: s8DiscoveryService, Port: s8DiscoveryPort,
			HostName: s8DiscoveryLabel + ".local.", Addresses: []netip.Addr{advertiser.lan}, Expires: expires,
			Txt: append([]byte{byte(len(s8DiscoveryTxt))}, s8DiscoveryTxt...),
		})
	}
	if advertiser.control {
		instances = append(instances, &sidecar.BridgeDiscoveryGathered{
			Name: s8DiscoveryControl, Service: s8DiscoveryService, Port: s8DiscoveryControlPort,
			HostName: "s8-fixture-control.local.", Addresses: []netip.Addr{advertiser.lan}, Own: true, Expires: expires,
		})
	}
	report(instances)
	<-ctx.Done()
}

type s8DiscoveryMode int

const (
	s8DiscoveryLifecycle s8DiscoveryMode = iota
	s8DiscoveryPeerLoss
	s8DiscoveryPartition
)

func TestLinuxDiscoveryWatchLifecycleOnPrivateTun(t *testing.T) {
	if os.Getenv("UR_MDNS_WATCH_LIFECYCLE_TEST") != "1" {
		t.Skip("requires the private Linux mDNS watch lifecycle fixture")
	}
	testS8DiscoveryLifecycle(t, s8DiscoveryLifecycle)
}

func TestLinuxDiscoveryWatchWithdrawsAfterPeerLoss(t *testing.T) {
	if os.Getenv("UR_MDNS_WATCH_PEER_LOSS_TEST") != "1" {
		t.Skip("requires the private Linux mDNS peer-loss fixture")
	}
	testS8DiscoveryLifecycle(t, s8DiscoveryPeerLoss)
}

func TestLinuxDiscoveryWatchWithdrawsDuringPeerPartition(t *testing.T) {
	if os.Getenv("UR_MDNS_WATCH_PARTITION_TEST") != "1" {
		t.Skip("requires the private Linux mDNS peer-partition fixture")
	}
	testS8DiscoveryLifecycle(t, s8DiscoveryPartition)
}

func testS8DiscoveryLifecycle(t *testing.T, mode s8DiscoveryMode) {
	t.Helper()
	independentControl := mode != s8DiscoveryLifecycle
	withService := mode != s8DiscoveryPeerLoss
	requireLinuxMdnsPacketScope(t)
	expectLinuxMdnsReflectorFile(t, "no")
	linuxMdnsLinks(t, "lo", linuxMdnsLan, linuxMdnsPeer)

	nativeGkm, nativeGatherer := urDaemonGkmClient, urDiscoveryGathererOf
	t.Cleanup(func() {
		urDaemonGkmClient, urDiscoveryGathererOf = nativeGkm, nativeGatherer
	})
	worldTimeout := 5 * urTestTimeout
	if mode == s8DiscoveryPartition {
		worldTimeout = s8PartitionTestTimeout
	}
	world := newTestUrFollowWorldWithTimeout(t, 1, nil, worldTimeout)
	// The signed contract's lifetime is checked by the host bridge's wall clock.
	if advance := time.Since(world.net.Clock().Now()); withService && advance > 0 {
		world.net.Clock().Advance(advance)
	}
	network := world.networks[0]
	key := useLinuxMdnsBrowseConfigKey(t, world)
	world.saveBlock(network, 80)
	viewer := world.host(network, nil)
	hostInstance, host := startS8DiscoveryPeer(t, world, network, s8DiscoveryHostLabel)
	control := host
	controlAddress := "100.80.1.33"
	nameRows := []*protocol.ConfigName{
		{SidecarId: host.Identity().SidecarId.Bytes(), Name: s8DiscoveryHostLabel},
		{SidecarId: viewer.Identity().SidecarId.Bytes(), Name: "s8-viewer"},
	}
	if independentControl {
		_, control = startS8DiscoveryPeer(t, world, network, "s8-control")
		controlAddress = "100.80.1.34"
		nameRows = append(nameRows, &protocol.ConfigName{SidecarId: control.Identity().SidecarId.Bytes(), Name: "s8-control"})
	}
	names, err := proto.Marshal(&protocol.ConfigNameTable{Names: nameRows})
	if err != nil {
		t.Fatal(err)
	}
	network.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadNamesPath, names)
	})
	savePolicy := func(narrowed bool) *sidecar.AclSavePlan {
		const route = `"src":["autogroup:member"],"dst":["ip:192.0.2.0/24"],"via":["autogroup:member"],"allow":["route"]`
		policy := `{"grants":[
			{"id":"s8 retained port",` + route + `,"ip":["tcp:8629"]},
			{"id":"s8 existing subnet","src":["autogroup:member"],"dst":["ip:` + s8ExistingFixtureSubnet + `"],"via":["autogroup:member"],"allow":["route"]},
			{"id":"s8 control service","src":["autogroup:member"],"dst":["autogroup:self"],"allow":["dial"],"ip":["tcp:8628"]}`
		if !narrowed {
			policy += `,{"id":"s8 all ports",` + route + `}`
		}
		policy += `]}`
		plan, _ := network.SaveAclPolicy([]byte(policy), nil)
		world.standing(viewer, network)
		world.standing(host, network)
		return plan
	}
	savePolicy(false)
	assignLinuxMdnsBrowserAddress(t, world, viewer, key)
	fileS8DiscoveryAddress(t, network, host.Identity().SidecarId, key, "100.80.1.33")
	if independentControl {
		fileS8DiscoveryAddress(t, network, control.Identity().SidecarId, key, controlAddress)
		world.standing(control, network)
	}
	world.standing(host, network)
	world.standing(viewer, network)
	t.Cleanup(host.InstallConfigKeys(testUrForwardKeys{key}))
	lan := netip.MustParseAddr("192.0.2.2")
	var service *s8DiscoveryServiceFixture
	var window *sidecartest.S8BridgeWindowFixture
	if withService {
		window, err = sidecartest.NewS8BridgeWindowFixture(world.net, viewer.Identity(), host.Identity())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(window.Close)
		service = newS8DiscoveryServiceFixture(t, lan)
	}

	settings := testUrTunSettings()
	log := newUrStderrLogger(os.Stderr)
	viewerBridges := newS8DiscoveryBridgeDaemon(t, world.ctx, "mdns", newUrTunLinuxSystem(settings, log), settings, log, window)
	hostBridges := newS8DiscoveryBridgeDaemon(t, world.ctx, "s8-advertiser", world.system, settings, log, nil)
	hostCli := newS8DiscoveryCli(t, network.NetworkId(), hostBridges, host)
	viewerCli := newS8DiscoveryCli(t, network.NetworkId(), viewerBridges, viewer)

	urDiscoveryGathererOf = func(sidecar.Logger, *sidecar.BridgeDiscoverySettings) sidecar.BridgeDiscoveryGatherer {
		return s8DiscoveryAdvertiser{lan: lan, phone: true, control: !independentControl}
	}
	hostCli.devices(t, world.ctx)
	controlCli := hostCli
	if independentControl {
		controlBridges := newS8DiscoveryBridgeDaemon(t, world.ctx, "s8-control", world.system, settings, log, nil)
		controlCli = newS8DiscoveryCli(t, network.NetworkId(), controlBridges, control)
		urDiscoveryGathererOf = func(sidecar.Logger, *sidecar.BridgeDiscoverySettings) sidecar.BridgeDiscoveryGatherer {
			return s8DiscoveryAdvertiser{lan: netip.MustParseAddr("192.0.2.1"), control: true}
		}
		controlCli.devices(t, world.ctx)
	}
	// The viewer learns about the fixture records through its watch.
	urDiscoveryGathererOf = nil
	hostBridge, err := hostBridges.bridgeNetwork(network.NetworkId(), host)
	if err != nil {
		t.Fatal(err)
	}
	world.awaitEnforcing(hostBridge)
	// This lane begins with a separately approved, non-overlapping synthetic subnet already exposed by the
	// advertiser. The share still files its own /32 normally. The empty allocation pool is its own diagnostic.
	hostCli.run(t, world.ctx, "bridge", "expose", "--remap", s8ExistingFixtureSubnet)
	network.Sync()
	world.standing(host, network)
	world.standing(viewer, network)
	waitS8Discovery(t, world.ctx, "the advertiser's visible control and unshared fixture", func(ctx context.Context) (bool, string) {
		reply := hostCli.devices(t, ctx)
		controlReply := reply
		if independentControl {
			controlReply = controlCli.devices(t, ctx)
		}
		heldControl := slices.ContainsFunc(controlReply.Published, func(instance *sidecar.DaemonBridgeInstance) bool {
			return instance.Name == s8DiscoveryControl && instance.Service == s8DiscoveryService && instance.Port == s8DiscoveryControlPort &&
				instance.Address == controlAddress && instance.Own
		})
		phone := slices.ContainsFunc(reply.Lan, func(device *sidecar.DaemonBridgeLanDevice) bool {
			return device.HostLabel == s8DiscoveryLabel && device.Address == "192.0.2.2" && device.Share == ""
		})
		return heldControl && phone, fmt.Sprintf("advertiser control=%t, unshared fixture=%t", heldControl, phone)
	})
	viewerCli.run(t, world.ctx, "tun", "ip")
	viewerBridge, err := viewerBridges.bridgeNetwork(network.NetworkId(), viewer)
	if err != nil {
		t.Fatal(err)
	}
	world.awaitEnforcing(viewerBridge)
	viewerCli.run(t, world.ctx, "tun")
	tun := linuxMdnsLinks(t, "lo", linuxMdnsLan, linuxMdnsPeer, linuxMdnsTun)[linuxMdnsTun]
	if tun.Flags&net.FlagPointToPoint == 0 {
		t.Fatalf("%s is missing its point-to-point flag: %s", tun.Name, tun.Flags)
	}
	waitLinuxMdnsResolver(t, world.ctx, tun, "yes")

	bus, err := dbus.ConnectSystemBus(dbus.WithContext(world.ctx))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	resolver := bus.Object(urResolvedDestination, urResolvedPath)
	hostId := host.Identity().SidecarId
	controlId := control.Identity().SidecarId
	awaitS8DiscoveryListing(t, world.ctx, viewerCli, hostId, controlId, "", urTestTimeout)
	t.Log("the viewer's peer watch received the control before sharing")
	awaitS8DiscoveryBrowse(t, world.ctx, resolver, tun.Index, false)

	var shareRuleId string
	share := func() netip.Addr {
		t.Helper()
		hostCli.run(t, world.ctx, "bridge", "share", s8DiscoveryLabel)
		network.Sync()
		world.standing(host, network)
		world.standing(viewer, network)
		var address netip.Addr
		waitS8Discovery(t, world.ctx, "the active share's exposed address", func(ctx context.Context) (bool, string) {
			reply := hostCli.devices(t, ctx)
			for _, device := range reply.Lan {
				if device.HostLabel != s8DiscoveryLabel || device.Share != "active" || device.RuleId == "" || device.SharedAddress == "" {
					continue
				}
				var err error
				address, err = netip.ParseAddr(device.SharedAddress)
				if err != nil || !netip.MustParsePrefix("100.80.128.0/17").Contains(address) ||
					address.As4()[3] == 0 || address.As4()[3] == 255 {
					t.Fatalf("the active share's exposed address is %q: %v", device.SharedAddress, err)
				}
				shareRuleId = device.RuleId
				return true, ""
			}
			return false, fmt.Sprintf("LAN status %+v", reply.Lan)
		})
		return address
	}

	address := share()
	awaitS8DiscoveryListing(t, world.ctx, viewerCli, hostId, controlId, address.String(), urTestTimeout)
	awaitS8DiscoveryBrowse(t, world.ctx, resolver, tun.Index, true)
	endpoints := s8CheckResolvedService(t, world.ctx, resolver, tun.Index, viewerBridge.bridge, address)
	switch mode {
	case s8DiscoveryPeerLoss:
		hostInstance.Close()
		awaitS8DiscoveryListing(t, world.ctx, viewerCli, hostId, controlId, "", 125*time.Second)
		awaitS8DiscoveryBrowse(t, world.ctx, resolver, tun.Index, false)
		t.Log("the native OS browse removed the service after the advertiser stopped while the independent peer remained visible")
		return
	case s8DiscoveryPartition:
		advertiserClient := host.Identity().ClientId
		advertiserGeneration := host.Status().Generation
		configVersion := network.Tip().GetVersion()
		service.checkTCPPartition(t, world.ctx, endpoints[0], func() {
			if window.DelegatedDataContracts() == 0 {
				t.Fatal("the healthy TCP exchange used no issued delegated data contract")
			}
			window.SetPartitioned(true)
		})
		t.Log("the authorized TCP flow carried bytes before the cut and the advertiser received none across it")
		awaitS8DiscoveryListing(t, world.ctx, viewerCli, hostId, controlId, "", 125*time.Second)
		awaitS8DiscoveryBrowse(t, world.ctx, resolver, tun.Index, false)
		advertiser := hostCli.devices(t, world.ctx)
		keptShare := slices.ContainsFunc(advertiser.Lan, func(device *sidecar.DaemonBridgeLanDevice) bool {
			return device.HostLabel == s8DiscoveryLabel && device.Share == "active" && device.RuleId == shareRuleId &&
				device.SharedAddress == address.String()
		})
		identity := host.Identity()
		status := host.Status()
		if status.State != sidecar.SidecarStateOnline || status.Generation != advertiserGeneration ||
			identity == nil || identity.ClientId != advertiserClient ||
			network.Tip().GetVersion() != configVersion || !keptShare ||
			!slices.ContainsFunc(advertiser.Published, func(instance *sidecar.DaemonBridgeInstance) bool {
				return instance.Name == s8DiscoveryPhone && instance.Service == s8DiscoveryService &&
					instance.Port == s8DiscoveryPort && instance.Address == address.String()
			}) {
			t.Fatal("the advertiser's existing generation and signed share must stay live during the partition")
		}
		t.Log("the native OS browse withdrew the partitioned share while its advertiser and the independent peer stayed up")
		window.SetPartitioned(false)
		// The unchanged share can take a full watch hold to answer again after the link heals.
		awaitS8DiscoveryListing(t, world.ctx, viewerCli, hostId, controlId, address.String(), s8PartitionRecovery)
		awaitS8DiscoveryBrowse(t, world.ctx, resolver, tun.Index, true)
		restored := s8CheckResolvedService(t, world.ctx, resolver, tun.Index, viewerBridge.bridge, address)
		if !slices.Equal(restored, endpoints) {
			t.Fatalf("resolved endpoints after healing: %v, want %v", restored, endpoints)
		}
		if err := service.roundTrip(t, world.ctx, restored[0], false); err != nil {
			t.Fatalf("authorized routed TCP exchange after healing: %v", err)
		}
		t.Log("healing restored the same native resolver endpoints and the authorized TCP exchange")
		return
	}
	// Each exchange is a case of its own: a failed one is reported, naming its family, and the rest still run.
	families := []string{"IPv4", "IPv6"}
	contractsBefore := window.DelegatedDataContracts()
	for i, endpoint := range endpoints {
		if err := service.roundTrip(t, world.ctx, endpoint, false); err != nil {
			t.Errorf("TCP over %s: authorized routed TCP connection to %s: %v", families[i], endpoint, err)
			continue
		}
		t.Logf("resolved endpoint %s carried the chosen TCP tunnel", endpoint)
	}
	if window.DelegatedDataContracts() <= contractsBefore {
		t.Error("the two tunnel exchanges issued no authenticated delegated data contract")
	}
	if err := service.roundTrip(t, world.ctx, netip.AddrPortFrom(lan, s8DiscoveryPort), true); err != nil {
		t.Errorf("the private LAN's QUIC control: %v", err)
	} else {
		t.Log("the private LAN completed the certificate-verified QUIC exchange")
	}
	for i, endpoint := range endpoints {
		for _, size := range []int{16, 1200} {
			if err := service.udpRoundTrip(world.ctx, endpoint.Addr(), size); err != nil {
				t.Errorf("UDP of %d bytes over %s: %v", size, families[i], err)
			}
		}
		if err := service.roundTrip(t, world.ctx, endpoint, true); err != nil {
			t.Errorf("QUIC over %s: authorized routed QUIC connection to %s: %v", families[i], endpoint, err)
			continue
		}
		t.Logf("resolved endpoint %s carried the chosen authenticated QUIC tunnel", endpoint)
	}

	// The control service stays visible through each update, proving the same OS browse continues to work.
	hostCli.run(t, world.ctx, "bridge", "unshare", s8DiscoveryLabel)
	awaitS8DiscoveryListing(t, world.ctx, viewerCli, hostId, controlId, "", urTestTimeout)
	awaitS8DiscoveryBrowse(t, world.ctx, resolver, tun.Index, false)
	t.Log("the native OS browse removed the fixture after the confirmed unshare")
	address = share()
	awaitS8DiscoveryListing(t, world.ctx, viewerCli, hostId, controlId, address.String(), urTestTimeout)
	awaitS8DiscoveryBrowse(t, world.ctx, resolver, tun.Index, true)

	// Remove the broad route grant after re-sharing. Both enrolled followers adopt the new signed policy, which
	// retains the separate TCP 8629 grant. The same working OS browse must stop offering the advertised port.
	narrowed := savePolicy(true)
	awaitS8DiscoveryListing(t, world.ctx, viewerCli, hostId, controlId, "", urTestTimeout)
	awaitS8DiscoveryBrowse(t, world.ctx, resolver, tun.Index, false)
	t.Log("the native OS browse removed the fixture after the signed policy narrowed")
	reportS8NarrowedRoute(t, world.ctx, hostCli, hostBridge, narrowed, shareRuleId)
}

func reportS8NarrowedRoute(t *testing.T, ctx context.Context, host *s8DiscoveryCli, network *urBridgeNetwork, plan *sidecar.AclSavePlan, shareRuleId string) {
	t.Helper()
	var retained []byte
	for _, rule := range plan.Rows.GetRules() {
		if local := plan.Local.Rule(rule.GetRuleId()); local != nil && local.DocumentId == "s8 retained port" {
			retained = rule.GetRuleId()
			break
		}
	}
	if len(retained) == 0 {
		t.Fatal("the new signed policy has no retained port rule")
	}
	rules, err := network.config.Rules(ctx)
	if err != nil {
		t.Fatalf("list signed rules after narrowing: %v", err)
	}
	for _, rule := range rules {
		if fmt.Sprintf("%x", rule.RuleId) == shareRuleId {
			citesRetained := slices.ContainsFunc(rule.RouteRuleIds, func(id []byte) bool { return bytes.Equal(id, retained) })
			t.Logf("after narrowing the filed rule is void=%t pending=%t withdrawn=%t cites retained grant=%t", rule.Void, rule.Pending, rule.Withdrawn != nil, citesRetained)
		}
	}
	for _, device := range host.devices(t, ctx).Lan {
		if device.HostLabel == s8DiscoveryLabel {
			t.Logf("after narrowing the advertiser reports share=%s exposed=%q ports=%v", device.Share, device.SharedAddress, device.RoutePorts)
		}
	}
}

func startS8DiscoveryPeer(t *testing.T, world *testUrFollowWorld, network *sidecartest.AdmissionNet, label string) (*sidecartest.TestInstance, *sidecar.Sidecar) {
	t.Helper()
	instance, err := world.net.StartInstance(label, &sidecartest.TestInstanceArgs{
		Start: func(running *sidecar.Sidecar) error {
			if startUrConfigFollower(running, sidecar.NewNoopLogger()) == nil {
				return fmt.Errorf("discovery fixture has no config follower")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	peer, err := instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), peer.Identity(), network.Owner().MemberId, 0)
	return instance, peer
}

func fileS8DiscoveryAddress(t *testing.T, network *sidecartest.AdmissionNet, host sidecar.Id, key *sidecar.EvsRepoKey, ip string) {
	t.Helper()
	kind := bridge.SignedType_SIGNED_BRIDGE_ADDRESS
	header := network.Header()
	address := netip.MustParseAddr(ip)
	sealed, err := sidecar.SealConfigBody(key, sidecar.NewConfigSealContext(kind, header), &bridge.BridgeAddressBody{
		Ipv4: sidecartest.BridgeNetIpv4(address),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	network.MustLand(network.Sign(network.Owner(), kind, &bridge.BridgeAddress{Header: header, SidecarId: host.Bytes(), SealedBody: sealed}))
}

func newS8DiscoveryBridgeDaemon(t *testing.T, ctx context.Context, instance string, system urTunSystem, settings *urTunSettings, log sidecar.Logger, window *sidecartest.S8BridgeWindowFixture) *urBridgeDaemon {
	t.Helper()
	build := newUrBridgeBuild(&urBridgeBuildArgs{StateDirectory: t.TempDir(), Settings: sidecar.DefaultSidecarSettings(), Log: log})
	daemon := newUrBridgeDaemon(ctx, &urBridgeDaemonArgs{
		Instance: instance, System: system, Settings: settings,
		Build: func(ctx context.Context, networkId sidecar.Id, running *sidecar.Sidecar) (*urBridgeNetwork, error) {
			network, err := build(ctx, networkId, running)
			if err != nil {
				return nil, err
			}
			if window != nil {
				native := network.links.(*urBridgeHost)
				native.newGenerator = func(ctx context.Context, generation *urBridgeGeneration, target connect.Id) connect.MultiClientGenerator {
					return window.Generator(ctx, generation.sourceClientId, target, generation.credentials)
				}
			}
			return network, nil
		},
	})
	t.Cleanup(daemon.close)
	return daemon
}

type s8DiscoveryCli struct {
	cli      *urCli
	output   *bytes.Buffer
	stderr   *bytes.Buffer
	selector string
}

func newS8DiscoveryCli(t *testing.T, network sidecar.Id, bridges *urBridgeDaemon, running *sidecar.Sidecar) *s8DiscoveryCli {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(network, running); err != nil {
			t.Fatal(err)
		}
		target := &urDaemonNetwork{bridges: bridges, daemon: daemon}
		methods := append(urTunDaemonMethods(bridges), urBridgeDiscoveryMethods(target)...)
		for _, method := range append(methods, urBridgeMethods(target)...) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, output, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	return &s8DiscoveryCli{cli: cli, output: output, stderr: stderr, selector: "--network=" + network.String()}
}

func (client *s8DiscoveryCli) run(t *testing.T, ctx context.Context, args ...string) {
	t.Helper()
	client.output.Reset()
	client.stderr.Reset()
	command := append([]string{"ur"}, args...)
	command = append(command, client.selector)
	if code := client.cli.main(ctx, command); code != urExitOk {
		t.Fatalf("%s exited %d: %s%s", strings.Join(command, " "), code, client.output, client.stderr)
	}
}

func (client *s8DiscoveryCli) devices(t *testing.T, ctx context.Context) *sidecar.DaemonBridgeDevicesReply {
	t.Helper()
	client.run(t, ctx, "bridge", "devices", "--json")
	var reply sidecar.DaemonBridgeDevicesReply
	if err := json.Unmarshal(client.output.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	return &reply
}

func waitS8Discovery(t *testing.T, parent context.Context, stage string, inspect func(context.Context) (bool, string)) {
	t.Helper()
	waitS8DiscoveryFor(t, parent, urTestTimeout, stage, inspect)
}

// Inspects until the stage holds, and fails the test at timeout if it never does. No timer paces the loop: each pass
// is a request, to the daemon or the private resolver, as tls_acme_pebble_test.go's polls are, and yields before the
// next, so the stage ends the wait as soon as it holds, and the context's deadline fails a run that never gets there.
// A quiet wait costs a core while it lasts, within its limit.
func waitS8DiscoveryFor(t *testing.T, parent context.Context, timeout time.Duration, stage string, inspect func(context.Context) (bool, string)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	var observation string
	for ctx.Err() == nil {
		attempt, done := context.WithTimeout(parent, 8*time.Second)
		ok, last := inspect(attempt)
		done()
		observation = last
		if ok {
			return
		}
		runtime.Gosched()
	}
	t.Fatalf("waiting on %s: %s (%v)", stage, observation, ctx.Err())
}

func awaitS8DiscoveryListing(t *testing.T, ctx context.Context, viewer *s8DiscoveryCli, hostId, controlId sidecar.Id, address string, timeout time.Duration) {
	t.Helper()
	waitS8DiscoveryFor(t, ctx, timeout, "viewer watch and native registration", func(ctx context.Context) (bool, string) {
		reply := viewer.devices(t, ctx)
		var control, phone bool
		var phoneAddress string
		var discarded int
		for _, host := range reply.Remote {
			if host.SidecarId != hostId && host.SidecarId != controlId {
				continue
			}
			if host.SidecarId == hostId {
				discarded = host.DroppedCount
			}
			for _, instance := range host.Instances {
				if instance.Service != s8DiscoveryService {
					continue
				}
				switch instance.Name {
				case s8DiscoveryControl:
					control = host.SidecarId == controlId && instance.Port == s8DiscoveryControlPort
				case s8DiscoveryPhone:
					if host.SidecarId != hostId {
						t.Fatal("the fixture was attributed to a different peer")
					}
					phone, phoneAddress = true, instance.Address
					if instance.Port != s8DiscoveryPort {
						t.Fatalf("watched service port: got %d, want %d", instance.Port, s8DiscoveryPort)
					}
				}
			}
		}
		count := 1
		if address != "" {
			count++
		}
		status := reply.ProxyStatus
		return control && phone == (address != "") && phoneAddress == address && status != nil &&
				status.RegisteredCount == count && status.RefusedCount == 0 && status.Note == "",
			fmt.Sprintf("watch control=%t, phone=%t at %q, discarded=%d, proxy=%+v", control, phone, phoneAddress, discarded, status)
	})
}

type s8ResolvedRecord struct {
	IfIndex int32
	Class   uint16
	Type    uint16
	Data    []byte
}

func resolveS8Records(ctx context.Context, resolver dbus.BusObject, index int, name string, kind dnsmessage.Type) ([]dnsmessage.Resource, error) {
	var records []s8ResolvedRecord
	var flags uint64
	err := resolver.CallWithContext(ctx, urResolvedManager+".ResolveRecord", 0, int32(index), name,
		uint16(dnsmessage.ClassINET), uint16(kind), s8ResolvedMdns|s8ResolvedNoSynthesize).Store(&records, &flags)
	if err != nil {
		return nil, err
	}
	if flags&s8ResolvedMdns == 0 {
		return nil, fmt.Errorf("systemd-resolved %s flags: %#x", kind, flags)
	}
	var resources []dnsmessage.Resource
	for _, record := range records {
		if record.IfIndex != int32(index) || record.Class != uint16(dnsmessage.ClassINET) || record.Type != uint16(kind) {
			return nil, fmt.Errorf("systemd-resolved returned %s from the wrong interface or question: %+v", kind, record)
		}
		// ResolveRecord returns one uncompressed DNS resource record. Add a DNS header for the independent decoder.
		packet := make([]byte, 12, 12+len(record.Data))
		binary.BigEndian.PutUint16(packet[6:8], 1)
		packet = append(packet, record.Data...)
		var message dnsmessage.Message
		if err := message.Unpack(packet); err != nil {
			return nil, fmt.Errorf("decode systemd-resolved %s record: %w", kind, err)
		}
		resource := message.Answers[0]
		if !strings.EqualFold(resource.Header.Name.String(), name+".") || resource.Header.Type != kind ||
			resource.Header.Class != dnsmessage.ClassINET {
			return nil, fmt.Errorf("systemd-resolved returned the wrong %s record: %+v", kind, resource)
		}
		resources = append(resources, resource)
	}
	return resources, nil
}

func awaitS8DiscoveryBrowse(t *testing.T, ctx context.Context, resolver dbus.BusObject, index int, phone bool) {
	t.Helper()
	waitS8Discovery(t, ctx, fmt.Sprintf("systemd-resolved PTR view with phone=%t", phone), func(ctx context.Context) (bool, string) {
		queryCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		name := s8DiscoveryService + ".local"
		records, err := resolveS8Records(queryCtx, resolver, index, name, dnsmessage.TypePTR)
		if err != nil {
			return false, err.Error()
		}
		found := map[string]bool{}
		for _, record := range records {
			ptr, ok := record.Body.(*dnsmessage.PTRResource)
			if !ok {
				t.Fatalf("systemd-resolved returned the wrong PTR: %+v", record)
			}
			found[strings.ToLower(ptr.PTR.String())] = true
		}
		control := strings.ToLower(s8DiscoveryControl + "." + name + ".")
		target := strings.ToLower(s8DiscoveryPhone + "." + name + ".")
		return found[control] && found[target] == phone, fmt.Sprint(found)
	})
}

type s8ResolvedAddress struct {
	IfIndex int32
	Family  int32
	Address []byte
}

type s8ResolvedService struct {
	Priority      uint16
	Weight        uint16
	Port          uint16
	Host          string
	Addresses     []s8ResolvedAddress
	CanonicalHost string
}

func s8CheckResolvedService(t *testing.T, ctx context.Context, resolver dbus.BusObject, index int, native urTunBridge, ipv4 netip.Addr) []netip.AddrPort {
	t.Helper()
	translator, ok := native.(urTunTranslatorBridge)
	if !ok {
		t.Fatal("the native bridge did not expose a translator")
	}
	prefix, _ := translator.TranslatorAddresses()
	if prefix.Bits() != 96 || !prefix.Addr().Is6() {
		t.Fatalf("the native translator prefix is %v", prefix)
	}
	ipv6 := prefix.Addr().As16()
	copy(ipv6[12:], ipv4.AsSlice())
	families := []struct {
		family  int32
		kind    dnsmessage.Type
		address netip.Addr
	}{
		{family: unix.AF_INET, kind: dnsmessage.TypeA, address: ipv4},
		{family: unix.AF_INET6, kind: dnsmessage.TypeAAAA, address: netip.AddrFrom16(ipv6)},
	}
	var endpoints []netip.AddrPort
	for _, family := range families {
		endpoint := s8ResolveServiceFamily(t, ctx, resolver, index, family.family, family.kind, family.address)
		endpoints = append(endpoints, endpoint)
	}
	return endpoints
}

func s8ResolveServiceFamily(t *testing.T, ctx context.Context, resolver dbus.BusObject, index int, family int32, kind dnsmessage.Type, want netip.Addr) netip.AddrPort {
	t.Helper()
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	target := s8DiscoveryLabel + "." + s8DiscoveryHostLabel + ".local"
	records, err := resolveS8Records(queryCtx, resolver, index, target, kind)
	if err != nil || len(records) == 0 {
		t.Fatalf("systemd-resolved %s lookup for %s returned %d records: %v", kind, target, len(records), err)
	}
	for _, record := range records {
		var address netip.Addr
		switch body := record.Body.(type) {
		case *dnsmessage.AResource:
			address = netip.AddrFrom4(body.A)
		case *dnsmessage.AAAAResource:
			address = netip.AddrFrom16(body.AAAA)
		}
		if address != want {
			t.Fatalf("systemd-resolved %s address %v, want %v", kind, address, want)
		}
	}
	var services []s8ResolvedService
	var txt [][]byte
	var name, service, domain string
	var flags uint64
	err = resolver.CallWithContext(queryCtx, urResolvedManager+".ResolveService", 0, int32(index), s8DiscoveryPhone, s8DiscoveryService,
		"local", family, s8ResolvedMdns|s8ResolvedNoSynthesize).Store(&services, &txt, &name, &service, &domain, &flags)
	if err != nil {
		t.Fatalf("systemd-resolved service lookup for %s: %v", kind, err)
	}
	if flags&s8ResolvedMdns == 0 || name != s8DiscoveryPhone || service != s8DiscoveryService || strings.TrimSuffix(domain, ".") != "local" ||
		len(services) != 1 || services[0].Port != s8DiscoveryPort || !strings.EqualFold(strings.TrimSuffix(services[0].Host, "."), target) ||
		len(txt) != 1 || !bytes.Equal(txt[0], []byte(s8DiscoveryTxt)) || len(services[0].Addresses) == 0 {
		t.Fatalf("systemd-resolved service %q %q %q flags=%#x records=%+v txt=%q", name, service, domain, flags, services, txt)
	}
	var resolved netip.Addr
	for _, record := range services[0].Addresses {
		address, ok := netip.AddrFromSlice(record.Address)
		if !ok || record.IfIndex != int32(index) || record.Family != family || address != want {
			t.Fatalf("systemd-resolved service address %+v, want %v on interface %d", record, want, index)
		}
		resolved = address
	}
	endpoint := netip.AddrPortFrom(resolved, services[0].Port)
	t.Logf("native peer advertisement resolved through %s to %s with a matching %s record", s8DiscoveryService, endpoint, kind)
	return endpoint
}
