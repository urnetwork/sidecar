//go:build sidecar_testhooks

// What the daemon's builder gives the bridge of a standing network, each part asked of the bridge it built: a part the
// builder leaves out refuses nothing and logs nothing, and the bridge runs on without it.

package cli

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

// The filer refuses a map on the port the bridge keeps for ur ssh, and says both changes a forward rechecks its rule at:
// the rules', and those of the details the rules wait for. The network's filer has the keys that a renewal of a share
// signs with, which TestBuiltBridgeRenewsTheSignerOfAnAcceptedShare holds as a whole.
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
	if shares, err := running.BridgeShareFilerArgs(); err != nil || shares.Keys == nil {
		t.Errorf("the network's filer renews no share signer: %v, %v", shares, err)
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

// The generations of a config key a device holds, the newest last.
type testUrConfigKeyLadder struct{ keys []*sidecar.EvsRepoKey }

func (self *testUrConfigKeyLadder) CurrentConfigKey(context.Context) (*sidecar.EvsRepoKey, error) {
	return self.keys[len(self.keys)-1], nil
}

func (self *testUrConfigKeyLadder) ConfigKeyAt(generation uint64) *sidecar.EvsRepoKey {
	for _, key := range self.keys {
		if key.Generation() == generation {
			return key
		}
	}
	return nil
}

// A share that a person accepted on running's device and that the other network has on for a month. Their yes wrote its
// first signer, by the config's key of then; from there on it is the daemon's to renew.
type testUrAcceptedShare struct {
	ctx     context.Context
	world   *testUrFollowWorld
	network *sidecartest.AdmissionNet
	running *sidecar.Sidecar
	shareId sidecar.Id
	// the config's key at the yes, and the one after it, which the device holds too
	first  *sidecar.EvsRepoKey
	second *sidecar.EvsRepoKey
}

func newTestUrAcceptedShare(t *testing.T) *testUrAcceptedShare {
	t.Helper()
	world := newTestUrFollowWorld(t, 1)
	// the head reader ur daemon's follower has, whose ref takes the saves a signer is written by
	urDaemonConfigHeads = func(running *sidecar.Sidecar) sidecar.ConfigHeadReader {
		return &testUrConfirmedConfigHeads{testUrConfigHeads: &testUrConfigHeads{world: world, running: running}}
	}
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	t.Cleanup(cancel)
	network := world.networks[0]
	running := world.host(network, nil)
	// a follower that comes to stand puts its own config keys in place of any installed before
	world.saveBlock(network, 80)
	world.standing(running, network)
	generationArgs := &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: network.Tip(), Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	}
	first, firstRotate, err := sidecar.NewGkmFirstGeneration(network.ConfigRepoId(), network.Id("share config group"), generationArgs)
	if err != nil {
		t.Fatal(err)
	}
	second, secondRotate, err := first.NextGeneration(generationArgs)
	if err != nil {
		t.Fatal(err)
	}
	// the device's writer folds the share's aliases into the config by the key that its keychain holds, and without the
	// aliases there nothing says whose the share is: no renewal of its signer is signed
	if err := errors.Join(running.HoldRepoKeyForTest(first, firstRotate), running.HoldRepoKeyForTest(second, secondRotate)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(running.InstallConfigKeys(&testUrConfigKeyLadder{keys: []*sidecar.EvsRepoKey{first}}))
	server := newTestUrShareServer(world, network)
	shares, err := running.NetworkShares()
	if err != nil {
		t.Fatal(err)
	}
	origin := &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActConfirmed}
	look, err := shares.LookInvite(ctx, origin, server.code)
	if err != nil {
		t.Fatal(err)
	}
	// a save goes again after a wait, and a pass waits a few seconds after an entry of the log for those that follow it
	t.Cleanup(passTestTime(ctx, world.net))
	accepted, err := shares.AcceptInvite(ctx, origin, server.code, look.Digest)
	if err != nil || accepted.Status != sidecar.BridgeShareAcceptStatusActive {
		t.Fatalf("the share was not accepted: %+v, %v", accepted, err)
	}
	now := world.net.Clock().Now()
	server.turnOn(now, now.Add(30*24*time.Hour))
	self := &testUrAcceptedShare{ctx: ctx, world: world, network: network, running: running, shareId: accepted.ShareId, first: first, second: second}
	if signer := self.signer(); signer.Generation != first.Generation() {
		t.Fatalf("the person's yes wrote a signer of generation %d, want %d", signer.Generation, first.Generation())
	}
	return self
}

// The share's signer as the network's newest head holds it.
func (self *testUrAcceptedShare) signer() *sidecar.BridgeShareSignerFile {
	self.world.t.Helper()
	base := self.running.ConfigFollower().Client().State().Base()
	head, err := self.network.Heads().ReadConfigHead(self.ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		self.world.t.Fatal(err)
	}
	signer, err := sidecar.ReadBridgeShareSigner(head, self.shareId)
	if err != nil || signer == nil {
		self.world.t.Fatalf("the network's head holds the share's signer as %v: %v", signer, err)
	}
	return signer
}

// Holds that the daemon renews the signer by itself once due made it due, until isRenewed says so of the one that stands.
func (self *testUrAcceptedShare) renews(due func(), isRenewed func(signer *sidecar.BridgeShareSignerFile) bool) {
	self.world.t.Helper()
	barriers := self.world.net.Barriers()
	before := sidecartest.BarrierSite("bridge_share_signer.renew.write.before", self.shareId.String())
	after := sidecartest.BarrierSite("bridge_share_signer.renew.write.after", self.shareId.String())
	for _, site := range []string{before, after} {
		if err := barriers.Arm(site, "", 0); err != nil {
			self.world.t.Fatal(err)
		}
	}
	due()
	for _, site := range []string{before, after} {
		if err := barriers.AwaitHeld(self.ctx, site, ""); err != nil {
			self.world.t.Fatalf("no renewal of the accepted share's signer came to %s: %v", site, err)
		}
		if err := barriers.Release(site); err != nil {
			self.world.t.Fatal(err)
		}
	}
	// where the first write met api's limit of one base a minute, a later pass writes it
	client := self.running.ConfigFollower().Client()
	for {
		tip := client.State().Pin().GetVersion()
		signer := self.signer()
		if isRenewed(signer) {
			return
		}
		if _, err := client.WaitPast(self.ctx, tip); err != nil {
			self.world.t.Fatalf("the signer is of generation %d and runs to %d: %v", signer.Generation, signer.NotAfterMs, err)
		}
	}
}

// A share accepted on this device has its signer renewed by the daemon itself, with nobody asking, for as long as the
// other network has it on (§17.9; owner decisions 1434, 1438, 1593).
func TestBuiltBridgeRenewsTheSignerOfAnAcceptedShare(t *testing.T) {
	share := newTestUrAcceptedShare(t)
	first := share.signer()
	share.renews(func() {
		testUrBuiltBridge(share.world, share.network, share.running)
		// a signer runs a week, and is renewed from its second day on
		share.world.net.Clock().Advance(30 * time.Hour)
	}, func(signer *sidecar.BridgeShareSignerFile) bool { return first.NotAfterMs < signer.NotAfterMs })
}

// The daemon writes an accepted share's signer anew as well once the config has a newer key, long before the old one ends:
// a device that was removed holds the old one.
func TestBuiltBridgeRenewsTheSignerAtANewerConfigKey(t *testing.T) {
	share := newTestUrAcceptedShare(t)
	share.renews(func() {
		t.Cleanup(share.running.InstallConfigKeys(&testUrConfigKeyLadder{keys: []*sidecar.EvsRepoKey{share.first, share.second}}))
		testUrBuiltBridge(share.world, share.network, share.running)
	}, func(signer *sidecar.BridgeShareSignerFile) bool {
		return signer.Generation == share.second.Generation()
	})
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
