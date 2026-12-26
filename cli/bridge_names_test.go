// The network's private names as ur daemon answers them (§12.9; owner decision 85): the zones its bridge takes from the
// network's label.

package cli

import (
	"crypto/sha256"
	"net/netip"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A network composed as network.start composes it, its bridge built as cmd_daemon.go builds one: once api has named
// the network, the device's own client name answers its overlay address under the label's zone and the alias's, another
// host under the zone passes through. Nothing here gives the bridge a zone.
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
	key, _, err := sidecar.NewGkmFirstGeneration(network.ConfigRepoId(), network.Id("private names config group"), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: network.Tip(), Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(running.InstallConfigKeys(testUrForwardKeys{key}))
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
	control, err = newUrDaemonBridges(bridges, nil)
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
		addrs, _, owned := zone.Answer(host, 1)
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
}
