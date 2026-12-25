//go:build !ios_extension && !sidecar_http && !js

// The bridge ledger's fold in a product follower (sidecar_config_bridge_fold.go) on the follower world, a hosted Sidecar
// in ur daemon's shape: its own writer, the one for confirmed saves, folds the bridge statements at its tip into the head
// it saves and takes its own base, and a head that folded a bridge statement and dropped it from the ledger is a fork to
// the follower that stood before it.

package sidecar_test

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A follower world of one network whose followers check spends, as ur daemon's do.
func newTestFoldingFollowWorld(t *testing.T) *configFollowWorld {
	t.Helper()
	world := newConfigFollowWorld(t, 1, func() *sidecar.SidecarConfigFollowerSettings {
		settings := sidecar.DefaultSidecarConfigFollowerSettings()
		settings.TrustFirstUse = true
		settings.ConfigClient = sidecar.DefaultConfigClientSettings()
		settings.ConfigClient.RetainFullTail = true
		settings.ConfigClient.LogSettings = sidecar.DefaultConfigLogSettings()
		settings.ConfigClient.LogSettings.AclSpendCheck = sidecar.NewSpendCheck(nil)
		return settings
	})
	world.wrapHeads = func(running *sidecar.Sidecar, heads sidecar.ConfigHeadReader) sidecar.ConfigHeadReader {
		return &testCarryConfirmedHeads{ConfigHeadReader: heads, ref: &testBlockFollowHeads{ConfigHeadReader: heads, world: world, running: running}}
	}
	return world
}

// A device's egress is filed and unfolded; the owner's hosted Sidecar saves a head through its own writer: its base
// folds the filing through the tip into the head's bridge ledger, and leaves none unfolded.
func TestAFollowersWriterFoldsTheBridgeLedger(t *testing.T) {
	world := newTestFoldingFollowWorld(t)
	network := world.networks[0]
	running := world.host(network, nil)
	owner := network.Owner()
	network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_BRIDGE_EGRESS, &bridge.BridgeEgress{
		Header: network.Header(), Subject: owner.SidecarId.Bytes(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE,
	}))
	filed := network.Tip().GetVersion()
	client := world.standing(running, network)
	testCarryConfirmedOnly(t, client)
	if left := client.State().Bridge().Len(); left != 1 {
		t.Fatalf("%d bridge statements unfolded before the save, want the egress", left)
	}

	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	pin, err := client.ConfirmedWriter().PublishBase(ctx, false)
	if err != nil {
		t.Fatalf("the hosted device's base: %v", err)
	}
	if _, err := client.WaitFor(ctx, pin.GetVersion()); err != nil {
		t.Fatal(err)
	}
	state := client.State()
	if base := state.Base(); base.GetFoldedThrough() < filed || state.Bridge().Len() != 0 {
		t.Fatalf("the base folds through %d with %d bridge statements left, want through %d and none", base.GetFoldedThrough(), state.Bridge().Len(), filed)
	}
	rows, err := sidecar.NewBridgeLedgerHeadRows(testCarryBaseHead(t, world, network, state), nil)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := sidecar.OpenBridgeLedger(rows, &sidecar.BridgeLedgerReader{State: state})
	if err != nil {
		t.Fatal(err)
	}
	if egress := ledger.Egress(); len(egress) != 1 || egress[0].Subject != owner.SidecarId {
		t.Fatalf("the head's ledger holds the egress %+v", egress)
	}
	if fork := client.Fork(); fork != nil {
		t.Fatalf("the hosted device forked on its own base: %v", fork)
	}
}

// A base whose head left the filing out of its ledger while it folded it, as a writer gone wrong saves one, is refused
// by a hosted Sidecar's follower that stood before it.
func TestAFollowerForksOnAHeadThatDropsAFoldedBridgeStatement(t *testing.T) {
	world := newTestFoldingFollowWorld(t)
	network := world.networks[0]
	running := world.host(network, nil)
	owner := network.Owner()
	network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_BRIDGE_EGRESS, &bridge.BridgeEgress{
		Header: network.Header(), Subject: owner.SidecarId.Bytes(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE,
	}))
	client := world.standing(running, network)
	wrong := testUnfoldingWriter(t, world, network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	pin, err := wrong.PublishBase(ctx, true)
	if err != nil {
		t.Fatalf("api refused the wrong writer's base, which it does not judge: %v", err)
	}
	if _, err := client.WaitFor(ctx, pin.GetVersion()); err == nil || client.Fork() == nil {
		t.Fatalf("the hosted device took a head that dropped a folded bridge statement: %v", err)
	}
}

// A writer of the owner's first device whose fold leaves every ledger file out of the head, on a reader that checks no
// ledger, so its base lands at api.
func testUnfoldingWriter(t *testing.T, world *configFollowWorld, network *sidecartest.AdmissionNet) *sidecar.ConfigWriter {
	t.Helper()
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	clientSettings := sidecar.DefaultConfigClientSettings()
	clientSettings.Log = sidecar.NewNoopLogger()
	client, err := sidecar.NewConfigClient(world.ctx, &sidecar.ConfigClientArgs{
		NetworkId: network.NetworkId(), GenesisChain: world.genesis(network), Heads: network.Heads(),
		Projection: &sidecartest.FakeApiConfigReader{Api: api, NetworkId: network.NetworkId()},
		Clock:      network.Clock(), Settings: clientSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if _, err := client.WaitFor(world.ctx, network.Tip().GetVersion()); err != nil {
		t.Fatal(err)
	}
	owner := network.Owner()
	device := testWriterDevice{sidecarId: owner.SidecarId, memberId: owner.MemberId, key: owner.Key}
	settings := sidecar.DefaultConfigWriterSettings()
	settings.Clock, settings.Log = network.Clock(), sidecar.NewNoopLogger()
	writer, err := sidecar.NewConfigWriter(world.ctx, &sidecar.ConfigWriterArgs{
		SidecarId: owner.SidecarId, Sign: device.sign(), Client: client, Heads: network.Heads().For(owner.SidecarId, owner.Key),
		Publisher: &sidecartest.FakeApiConfigPublisher{Api: api, NetworkId: network.NetworkId()}, Settings: settings,
		BridgeFold: func(previous *sidecar.ConfigHead, state *sidecar.ConfigState, foldedThrough uint64, entryTimeMs func(n uint64) (int64, bool)) (*sidecar.BridgeLedgerFold, error) {
			return &sidecar.BridgeLedgerFold{FoldedThrough: foldedThrough, Files: map[string][]byte{}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	return writer
}
