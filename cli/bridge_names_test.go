// The network's private names as ur daemon answers and dials them (§12.9; owner decision 85): the zones its bridge
// takes from the network's label, and the overlay its connected services and calendar links reach them by.

package cli

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A network composed as network.start composes it, its bridge built as cmd_daemon.go builds one: once api has named
// the network, the device's own client name answers its overlay address under the label's zone and the alias's, another
// host under the zone passes through, and a connected service's private host is dialed over the bridge rather than
// refused as no private name. Nothing here gives the bridge a zone.
func TestUrDaemonAnswersTheNetworksPrivateNames(t *testing.T) {
	const label, alias, client = "a7q2m9x4k1", "team-alpha", "laptop"
	world := newTestUrFollowWorldWithSettings(t, 1, func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.UserRoot = testUrLabelRoot
		return settings
	})
	network := world.networks[0]
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	if err := api.SetNetworkLabel(network.NetworkId(), &sidecartest.FakeApiNetworkLabel{Label: label, Alias: alias}); err != nil {
		t.Fatal(err)
	}
	key, _, err := sidecar.NewGkmFirstGeneration(network.ConfigRepoId(), network.Id("private names config group"), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: network.Tip(), Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	holdTestUrConfigKey(t, key)
	running := world.host(network, nil)
	sidecarId := running.Identity().SidecarId
	world.saveBlock(network, 80)
	names, err := proto.Marshal(&protocol.ConfigNameTable{Names: []*protocol.ConfigName{{SidecarId: sidecarId.Bytes(), Name: client}}})
	if err != nil {
		t.Fatal(err)
	}
	network.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadNamesPath, names)
	})
	header := network.Header()
	kind := bridge.SignedType_SIGNED_BRIDGE_ADDRESS
	sealed, err := sidecar.SealConfigBody(key, sidecar.NewConfigSealContext(kind, header), &bridge.BridgeAddressBody{Ipv4: 0x6450010e}, nil)
	if err != nil {
		t.Fatal(err)
	}
	network.MustLand(network.Sign(network.Owner(), kind, &bridge.BridgeAddress{Header: header, SidecarId: sidecarId.Bytes(), SealedBody: sealed}))
	world.standing(running, network)

	var control *sidecar.DaemonBridges
	bridges := newUrBridgeDaemon(world.ctx, &urBridgeDaemonArgs{
		Instance: "test",
		System:   world.system,
		Settings: testUrTunSettings(),
		Build: newUrBridgeBuild(&urBridgeBuildArgs{
			StateDirectory: t.TempDir(),
			DaemonBridges:  func() *sidecar.DaemonBridges { return control },
			Settings:       sidecar.DefaultSidecarSettings(),
			Log:            sidecar.NewNoopLogger(),
		}),
	})
	t.Cleanup(bridges.close)
	control, err = newUrDaemonBridges(bridges, sidecar.DaemonLocalListen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { control.Close() })
	built, err := bridges.bridgeNetwork(network.NetworkId(), running)
	if err != nil {
		t.Fatal(err)
	}
	world.awaitEnforcing(built)
	// the label arrives after the bridge stands, as at a network's first start
	startUrDns(running, nil, sidecar.NewNoopLogger())
	startUrNetworkLabels(running, nil, sidecar.NewNoopLogger())

	deviceRole, ok := built.bridge.(interface{ LocalZone() connect.LocalZone })
	if !ok {
		t.Fatal("the daemon's bridge has no zone")
	}
	answer := func(host string) ([]netip.Addr, bool) {
		zone := deviceRole.LocalZone()
		if zone == nil {
			return nil, false
		}
		addrs, _, owned := zone.Answer(host, uint16(dnsmessage.TypeA))
		return addrs, owned
	}
	want := []netip.Addr{netip.MustParseAddr("100.80.1.14")}
	guard := time.After(urTestTimeout)
	changed := make(chan struct{}, 1)
	defer built.bridge.AddChangeCallback(func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})()
	for {
		if addrs, owned := answer(client + "." + label + "." + testUrLabelRoot); owned && slices.Equal(addrs, want) {
			break
		}
		select {
		case <-changed:
		case <-guard:
			addrs, owned := answer(client + "." + label + "." + testUrLabelRoot)
			t.Fatalf("the device's private name answers %v, owned %t; want %v", addrs, owned, want)
		}
	}
	if addrs, owned := answer(client + "." + alias + "." + testUrLabelRoot); !owned || !slices.Equal(addrs, want) {
		t.Fatalf("the name under the alias answers %v, owned %t", addrs, owned)
	}
	if _, owned := answer("www." + label + "." + testUrLabelRoot); owned {
		t.Fatal("a host no device has is taken from the public zone")
	}

	egress, err := running.ServiceEgress()
	if err != nil {
		t.Fatal(err)
	}
	pinCtx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	if _, err := egress.PrivateKeyPin(pinCtx, client+"."+label+"."+testUrLabelRoot, 443); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable {
		t.Fatalf("a private name no service listens on: %v", err)
	}
	if _, err := egress.PrivateKeyPin(pinCtx, "www.service.example", 443); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAddressRefused {
		t.Fatalf("a public host over the overlay: %v", err)
	}
}

// Has the key client of each device hosted from now on hold key, the config repo's, which the bridge opens the network's
// sealed addresses with: a device is given it by another one, and a test's network has no other.
func holdTestUrConfigKey(t *testing.T, key *sidecar.EvsRepoKey) {
	t.Helper()
	native := urDaemonGkmClient
	t.Cleanup(func() { urDaemonGkmClient = native })
	urDaemonGkmClient = func(running *sidecar.Sidecar) (sidecar.GkmClient, error) {
		client, err := native(running)
		if err != nil {
			return nil, err
		}
		daemonClient, ok := client.(*urNetworkGkm)
		if !ok {
			return nil, fmt.Errorf("the daemon's key client is a %T", client)
		}
		return &testUrConfigKeyGkm{urNetworkGkm: daemonClient, key: key}, nil
	}
}

type testUrConfigKeyGkm struct {
	*urNetworkGkm
	key *sidecar.EvsRepoKey
}

func (self *testUrConfigKeyGkm) RepoKey(ctx context.Context, repoId sidecar.Id, generation uint64) (*sidecar.EvsRepoKey, error) {
	if repoId == self.key.RepoId() && generation == self.key.Generation() {
		return self.key, nil
	}
	return self.urNetworkGkm.RepoKey(ctx, repoId, generation)
}

// A zone of one name for the overlay alone.
type testUrNameZone struct {
	name string
	addr netip.Addr
}

func (self testUrNameZone) Answer(host string, qtype uint16) ([]netip.Addr, uint32, bool) {
	if host != self.name {
		return nil, 0, false
	}
	return []netip.Addr{self.addr}, 60, true
}

// The daemon's overlay reads a private service's key over the network's own bridge, its packets routed by the bridge to
// the far host's link, says which of its names a sidecar of the network holds, and dials no address the bridge routes
// nowhere.
func TestUrServiceOverlayDialsThroughTheNetworksBridge(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	farSettings := connect.DefaultTunSettings()
	farSettings.DisableIpv6 = true
	far, err := connect.CreateTun(ctx, farSettings)
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	farAddress := far.LocalAddresses()[0]
	listener, err := far.ListenTCP(&net.TCPAddr{IP: farAddress.AsSlice(), Port: 8443})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Listener.Close()
	server.Listener = listener
	server.StartTLS()
	defer server.Close()

	networkId, holderId := sidecar.NewId(), sidecar.NewId()
	bridges, tunBridge := newTestUrBridgeDaemon(t, newTestTunSystem(), networkId, false)
	link := &testBridgeFarLink{far: far}
	tunBridge.stateLock.Lock()
	tunBridge.routes = append(tunBridge.routes, netip.PrefixFrom(farAddress, farAddress.BitLen()))
	tunBridge.route = func(packet []byte) connect.UserNatClient { return link }
	tunBridge.stateLock.Unlock()
	bridges.stateLock.Lock()
	links := bridges.networks[networkId].links.(*testTunLinks)
	bridges.stateLock.Unlock()
	go func() {
		for {
			packet, err := far.Read()
			if err != nil {
				return
			}
			if receive := links.current(); receive != nil {
				receive(connect.TransferPath{}, connectprotocol.ProvideMode_Network, nil, packet)
			}
			connect.MessagePoolReturn(packet)
		}
	}()
	previous := urBridgeConfigOf
	urBridgeConfigOf = func(ctx context.Context, network *urBridgeNetwork, running *sidecar.Sidecar) (*urBridgeConfig, error) {
		return &urBridgeConfig{SidecarId: sidecar.NewId(), Filer: (*sidecar.BridgeFiler)(nil)}, nil
	}
	defer func() { urBridgeConfigOf = previous }()
	backends := &urBridgeBackends{bridges: bridges, networkIdBackends: map[sidecar.Id]*urBridgeBackend{}}
	defer backends.close()
	backend, err := backends.backend(ctx, networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialer, ok := backend.(*urBridgeBackend)
	if !ok {
		t.Fatalf("the backend is %T", backend)
	}
	const name = "nas.a7q2m9x4k1.users.example"
	overlay := &urServiceOverlay{
		zones:     func() []string { return []string{"a7q2m9x4k1.users.example"} },
		published: func() []string { return []string{"www"} },
		localZone: func() connect.LocalZone { return testUrNameZone{name: name, addr: farAddress} },
		routes:    tunBridge.Routes,
		resolve: func(ctx context.Context, address string) (sidecar.Id, error) {
			if address != farAddress.String() {
				return sidecar.Id{}, errUrServiceOverlayUnreached
			}
			return holderId, nil
		},
		dial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
			return dialer.DialPrivate(ctx, networkId, address)
		},
	}
	egress, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{Dialer: testUrNoServiceDialer{}, Overlay: overlay})
	if err != nil {
		t.Fatal(err)
	}
	pin, err := egress.PrivateKeyPin(ctx, name, 8443)
	if want := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo); err != nil || !slices.Equal(pin, want[:]) {
		t.Fatalf("the private service's key: %x, %v; want %x", pin, err, want)
	}
	if address, held, err := overlay.Resolve(ctx, name); err != nil || !held || address != farAddress {
		t.Fatalf("the private name: %s, a sidecar's %t, %v", address, held, err)
	}
	if overlay.PrivateName("www.a7q2m9x4k1.users.example") {
		t.Fatal("a published host is taken for a private name")
	}
	if conn, err := dialer.DialPrivate(ctx, networkId, netip.MustParseAddrPort("100.99.0.1:8443")); err == nil || conn != nil {
		t.Fatal("dialed an address the bridge routes nowhere")
	}
	if conn, err := dialer.DialPrivate(ctx, sidecar.NewId(), netip.AddrPortFrom(farAddress, 8443)); err == nil || conn != nil {
		t.Fatal("dialed for another network")
	}
}

// A public egress that opens nothing.
type testUrNoServiceDialer struct{}

func (self testUrNoServiceDialer) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	return nil, sidecar.ErrServiceEgressUnavailable
}
