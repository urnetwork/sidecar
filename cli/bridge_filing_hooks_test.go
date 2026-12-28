//go:build sidecar_testhooks

// What the daemon's builder gives the bridge of a standing network, each part asked of the bridge it built: a part the
// builder leaves out refuses nothing and logs nothing, and the bridge runs on without it.

package cli

import (
	"bytes"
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

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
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

// Another network's invite of its owner's device, made by hand on the fake api, and what the owner's device signs of the
// share once it is taken: that its host serves it for a day.
type testUrOtherNetworksShare struct {
	t       *testing.T
	other   *sidecartest.AdmissionNet
	shares  *sidecartest.FakeApiBridgeShares
	code    []byte
	shareId sidecar.Id
}

func newTestUrOtherNetworksShare(world *testUrFollowWorld, other *sidecartest.AdmissionNet) *testUrOtherNetworksShare {
	world.t.Helper()
	api, err := world.net.Api()
	if err != nil {
		world.t.Fatal(err)
	}
	self := &testUrOtherNetworksShare{t: world.t, other: other, shares: api.ServeBridgeShares(nil), code: bytes.Repeat([]byte{0xc5}, 32)}
	seal, err := sidecar.NewBridgeShareSeal(self.code, other.NetworkId(), nil)
	if err != nil {
		world.t.Fatal(err)
	}
	host := other.Owner()
	targetTable, err := seal.Seal(sidecar.BridgeShareLabelTargets, sidecar.Id{}, 1, &bridge.BridgeShareTargets{
		Targets: []*bridge.BridgeShareTarget{{
			Index: 0, HostSidecarId: host.SidecarId.Bytes(), HostIdentityPublicKey: host.PublicKey(),
			Prefix: &bridge.BridgeIpv4Prefix{Address: 100<<24 | 81<<16 | 1<<8 | 14, Length: 32},
		}},
		Vouchers: self.vouchers(),
	}, nil)
	if err != nil {
		world.t.Fatal(err)
	}
	codeSha256 := sha256.Sum256(self.code)
	self.shareId = self.shares.AddInvite(other.NetworkId(), "the other network", codeSha256[:], targetTable)
	return self
}

// The device whose word on the share the network that takes it believes.
func (self *testUrOtherNetworksShare) vouchers() []*bridge.BridgeShareVoucher {
	keySha256 := bridge.SigningKeyHash(self.other.Owner().PublicKey())
	return []*bridge.BridgeShareVoucher{{SidecarId: self.other.Owner().SidecarId.Bytes(), IdentityKeySha256: keySha256[:]}}
}

// The other network's admin lets the network that took the share in for a day, and says so.
func (self *testUrOtherNetworksShare) turnOn() {
	self.t.Helper()
	row, host, now := self.shares.Row(self.shareId), self.other.Owner(), self.other.Clock().Now()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.BridgeShareStatement{
		ShareId: self.shareId.Bytes(), Side: bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN,
		NetworkId: row.SharingNetworkId.Bytes(), OtherNetworkId: row.AcceptingNetworkId.Bytes(),
		Devices:           []*bridge.BridgeShareDevice{{SidecarId: host.SidecarId.Bytes(), EndsMs: now.Add(24 * time.Hour).UnixMilli()}},
		TargetTableSha256: sidecar.BridgeShareTableSha256(row.TargetTable), AliasTableSha256: sidecar.BridgeShareTableSha256(row.AliasTable),
		LogVersion: self.other.Tip().GetVersion(), IssuedMs: now.UnixMilli(), Vouchers: self.vouchers(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	key := sidecartest.SigningKeyOf(host.Key)
	statement, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
		Body: body, SignerId: host.SidecarId.Bytes(), Signature: key.Sign(bridge.SignedPurposeBridge, bridge.SignedType_SIGNED_SHARE_STATEMENT, body),
		Type: uint32(bridge.SignedType_SIGNED_SHARE_STATEMENT), PublicKey: key.PublicKey(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	if !self.shares.State(self.shareId, statement) {
		self.t.Fatal("the api holds no such share")
	}
}

// A share accepted on this device has its signer written by the daemon itself, with nobody asking: once the config has a
// newer key, and while the other network goes on giving the share (§17.9; owner decisions 1434, 1438, 1593). The first one
// is written by the person's yes.
func TestBuiltBridgeRenewsTheSignerOfAnAcceptedShare(t *testing.T) {
	world := newTestUrFollowWorld(t, 2)
	// the head reader ur daemon's follower has, whose ref takes the saves a signer is written by
	urDaemonConfigHeads = func(running *sidecar.Sidecar) sidecar.ConfigHeadReader {
		return &testUrConfirmedConfigHeads{testUrConfigHeads: &testUrConfigHeads{world: world, running: running}}
	}
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	network := world.networks[0]
	share := newTestUrOtherNetworksShare(world, world.networks[1])
	running := world.host(network, nil)
	// a follower that comes to stand puts its own config keys in place of any installed before
	testUrBuiltBridge(world, network, running)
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
	// on the device too, where its follower opens what the accept seals in the log: a renewal is refused until a base has
	// folded who took the share
	if err := errors.Join(running.KeepRepoKeyForTest(firstRotate, first), running.KeepRepoKeyForTest(secondRotate, second)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(running.InstallConfigKeys(&testUrConfigKeyLadder{keys: []*sidecar.EvsRepoKey{first}}))

	shares, err := running.NetworkShares()
	if err != nil {
		t.Fatal(err)
	}
	origin := &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActConfirmed}
	look, err := shares.LookInvite(ctx, origin, share.code)
	if err != nil {
		t.Fatal(err)
	}
	if accepted, err := shares.AcceptInvite(ctx, origin, share.code, look.Digest); err != nil || accepted.Status != sidecar.BridgeShareAcceptStatusActive {
		t.Fatalf("the share was not accepted: %+v, %v", accepted, err)
	}
	share.turnOn()
	signerNow := func() *sidecar.BridgeShareSignerFile {
		t.Helper()
		base := running.ConfigFollower().Client().State().Base()
		head, err := network.Heads().ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
		if err != nil {
			t.Fatal(err)
		}
		signer, err := sidecar.ReadBridgeShareSigner(head, share.shareId)
		if err != nil || signer == nil {
			t.Fatalf("the network's head holds the share's signer as %v: %v", signer, err)
		}
		return signer
	}
	if signer := signerNow(); signer.Generation != first.Generation() {
		t.Fatalf("the person's yes wrote a signer of generation %d, want %d", signer.Generation, first.Generation())
	}

	barriers := world.net.Barriers()
	before := sidecartest.BarrierSite("bridge_share_signer.renew.write.before", share.shareId.String())
	after := sidecartest.BarrierSite("bridge_share_signer.renew.write.after", share.shareId.String())
	for _, site := range []string{before, after} {
		if err := barriers.Arm(site, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	// the accept's own entries have the daemon look at its shares again, a few seconds of its clock after them
	t.Cleanup(running.InstallConfigKeys(&testUrConfigKeyLadder{keys: []*sidecar.EvsRepoKey{first, second}}))
	defer passTestTime(ctx, world.net)()
	for _, site := range []string{before, after} {
		if err := barriers.AwaitHeld(ctx, site, ""); err != nil {
			t.Fatalf("no renewal of the accepted share's signer came to %s: %v", site, err)
		}
		if err := barriers.Release(site); err != nil {
			t.Fatal(err)
		}
	}
	if signer := signerNow(); signer.Generation != second.Generation() {
		t.Fatalf("the daemon's renewal left a signer of generation %d, want %d", signer.Generation, second.Generation())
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
