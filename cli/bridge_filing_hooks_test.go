//go:build sidecar_testhooks

// What the daemon's builder gives the bridge of a standing network, each part asked of the bridge it built: a part the
// builder leaves out refuses nothing and logs nothing, and the bridge runs on without it.

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The bridge the daemon builds over running's standing follower.
func testUrBuiltBridge(world *testUrFollowWorld, network *sidecartest.AdmissionNet, running *sidecar.Sidecar) *urBridgeNetwork {
	world.t.Helper()
	world.saveBlock(network, 80)
	world.standing(running, network)
	built, err := world.bridges.bridgeNetwork(network.NetworkId(), running)
	if err != nil {
		world.t.Fatal(err)
	}
	return built
}

// The filer refuses a map on the port the bridge keeps for ur ssh, holds the ShareKeys a renewal signs with, and says
// both changes a forward rechecks its rule at: the rules', and those of the details the rules wait for.
func TestBuiltBridgeFilerKnowsItsHost(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	built := testUrBuiltBridge(world, network, running)

	// a map that is not refused waits for a person's approval, which none gives here
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	own := &sidecar.BridgeMapRequest{FirstPort: uint32(device.BridgeDeviceSshPort)}
	_, err := built.config.Filer.ExposeMap(ctx, &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActConfirmed}, own)
	if !errors.Is(err, sidecar.ErrBridgeFileRefused) || !strings.Contains(err.Error(), "is its daemon's own") {
		t.Errorf("a map on the port ur ssh reaches: %v", err)
	}
	if _, err := built.config.Filer.(*sidecar.BridgeFiler).ShareSignerRenewer(nil); err != nil {
		t.Errorf("the filer renews no share signer: %v", err)
	}

	state, detail := built.config.rulesChanged()
	if state == nil || detail == nil {
		t.Fatalf("the rules' changes: %v, their details': %v", state, detail)
	}
	world.saveBlock(network, 81)
	world.standing(running, network)
	guard := time.After(urTestTimeout)
	for what, changed := range map[string]<-chan struct{}{"rules": state, "details": detail} {
		select {
		case <-changed:
		case <-guard:
			t.Fatalf("a new state said no change of its %s", what)
		}
	}
}

// The bridge's names answer under the network's own label, as the label table keeps it.
func TestBuiltBridgeAnswersUnderItsNetworksLabel(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	label, err := sidecar.NewDnsLabel(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	labels, err := running.NetworkLabels()
	if err != nil {
		t.Fatal(err)
	}
	const root = "ur.example"
	if err := labels.SetNetwork(sidecar.NetworkLabelRow{Root: root, NetworkId: network.NetworkId(), Label: label}); err != nil {
		t.Fatal(err)
	}
	built := testUrBuiltBridge(world, network, running)
	world.awaitEnforcing(built)
	if zones := built.bridge.Decision().BridgeState.GetNameZones(); !slices.Contains(zones, label+"."+root) {
		t.Fatalf("the bridge's names answer under %q, not under %s.%s", zones, label, root)
	}
}

// A share accepted on this device has its signer written by the daemon itself, with nobody asking.
func TestBuiltBridgeRenewsTheSignerOfAnAcceptedShare(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	// the head reader ur daemon's follower has, whose ref takes the saves a signer is written by
	urDaemonConfigHeads = func(running *sidecar.Sidecar) sidecar.ConfigHeadReader {
		return &testUrConfirmedConfigHeads{testUrConfigHeads: &testUrConfigHeads{world: world, running: running}}
	}
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	network := world.networks[0]
	running := world.host(network, nil)
	// a follower that comes to stand puts its own config keys in place of any installed before
	world.saveBlock(network, 80)
	world.standing(running, network)
	key, _, err := sidecar.NewGkmFirstGeneration(network.ConfigRepoId(), network.Id("share config group"), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: network.Tip(), Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(running.InstallConfigKeys(testUrForwardKeys{key}))
	store, err := running.LocalStore().Directory(urBridgeShareKeysDirectory, urBridgeShareKeysClass)
	if err != nil {
		t.Fatal(err)
	}
	shareKeys, err := sidecar.NewBridgeShareKeyLocalStore(store)
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := sidecar.NewBridgeShareKeyring(&sidecar.BridgeShareKeyringArgs{Store: shareKeys})
	if err != nil {
		t.Fatal(err)
	}
	shareId := network.Id("accepted share")
	if _, err := keyring.Create(ctx, shareId); err != nil {
		t.Fatal(err)
	}

	barriers := world.net.Barriers()
	before := sidecartest.BarrierSite("bridge_share_signer.renew.write.before", shareId.String())
	after := sidecartest.BarrierSite("bridge_share_signer.renew.write.after", shareId.String())
	for _, site := range []string{before, after} {
		if err := barriers.Arm(site, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	testUrBuiltBridge(world, network, running)
	for _, site := range []string{before, after} {
		if err := barriers.AwaitHeld(ctx, site, ""); err != nil {
			t.Fatalf("no renewal of the accepted share's signer came to %s: %v", site, err)
		}
		if err := barriers.Release(site); err != nil {
			t.Fatal(err)
		}
	}
	base := running.ConfigFollower().Client().State().Base()
	head, err := network.Heads().ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		t.Fatal(err)
	}
	if signer, err := sidecar.ReadBridgeShareSigner(head, shareId); err != nil || signer == nil {
		t.Fatalf("the network's head holds the share's signer as %v: %v", signer, err)
	}
}

// The posture of a network whose store a device holds is that store's own, by its genesis: the bridge of a device that
// joins another store of the network then starts anew and refuses no state of it.
func TestBuiltBridgeKeepsAPosturePerHeldStore(t *testing.T) {
	world := newTestUrFollowWorldWithSettings(t, 1, func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.Storage.Device.LimitsRefreshInterval = time.Second
		return settings
	})
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	network := world.networks[0]
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)
	genesis := running.ConfigFollower().Client().Log().State().GenesisSha256()
	running.SetCurrentStoreGenesis(genesis)

	// the network turns Community, which the device reads at its next ask for the limits: it holds the store itself then
	raised := make(chan struct{}, 1)
	t.Cleanup(running.AddEventCallback(func(sidecar.SidecarEvent) {
		select {
		case raised <- struct{}{}:
		default:
		}
	}))
	world.net.Fakes().Quota.SetLimits(connect.Id(network.NetworkId()), &sidecar.QuotaLimits{Tier: "free", Limits: map[string]int64{}})
	for {
		// read before the move, so an ask that comes to wait after it is seen, and the clock moved again
		_, waiting := network.Clock().WatchTimers()
		if current, _ := running.StorageStoreRefs(); current.Mode == sidecar.StorageModeIsland {
			break
		}
		network.Clock().Advance(time.Second)
		select {
		case <-raised:
		case <-waiting:
		case <-ctx.Done():
			t.Fatal("the device never read that its network is Community")
		}
	}

	stateDirectory := t.TempDir()
	bridges := newUrBridgeDaemon(world.ctx, &urBridgeDaemonArgs{
		Instance: "test", System: world.system, Settings: testUrTunSettings(),
		Build: newUrBridgeBuild(&urBridgeBuildArgs{
			StateDirectory: stateDirectory, Settings: sidecar.DefaultSidecarSettings(), Log: sidecar.NewNoopLogger(),
		}),
	})
	defer bridges.close()
	built, err := bridges.bridgeNetwork(network.NetworkId(), running)
	if err != nil {
		t.Fatal(err)
	}
	world.awaitEnforcing(built)
	held, err := os.ReadDir(filepath.Join(stateDirectory, "bridge"))
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%s-%s-%x", network.NetworkId(), sidecar.StorageModeIsland, genesis[:8])
	if len(held) != 1 || held[0].Name() != want {
		t.Fatalf("the posture's folders: %v, want %s", held, want)
	}
}
