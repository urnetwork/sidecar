//go:build !sidecar_http && !js

// Which fold a config writer's plan takes, and what it leaves of a ledger it cannot extend (DESIGN-DETAILS 12.2.3), on
// T2's fake api and sidecartest's config repo: a writer with no fold still writes the ledger its head holds at the fold
// it reaches, so every full reader takes its base and the next writer folds on; and a fold given for each plan is asked
// at the plan's state before the plan holds the log, once a plan, so its read of gkm may follow the log.

package sidecar_test

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The owner files a BridgeEgress of mode none for itself.
func testPlanEgress(world *testWriterWorld) *bridge.AuthPin {
	world.t.Helper()
	pin, err := world.api.AppendStatement(world.ctx, world.networkId, world.statement(world.owner, bridge.SignedType_SIGNED_BRIDGE_EGRESS, &bridge.BridgeEgress{
		Header: world.header(), Subject: world.owner.sidecarId.Bytes(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE,
	}))
	if err != nil {
		world.t.Fatal(err)
	}
	return pin
}

// The fold the ledger manifest of state's head names, 0 for a head with none.
func testPlanManifestFold(world *testWriterWorld, state *sidecar.ConfigState) uint64 {
	world.t.Helper()
	head, err := world.heads.ReadConfigHead(world.ctx, state.Base().GetConfigVersion(), state.Base().GetConfigHeadSha256())
	if err != nil {
		world.t.Fatal(err)
	}
	manifest := &protocol.BridgeLedgerManifest{}
	if err := proto.Unmarshal(head.File(sidecar.ConfigHeadBridgeLedgerManifestPath), manifest); err != nil {
		world.t.Fatal(err)
	}
	return manifest.GetFoldedThrough()
}

// A writer that folds no bridge statement extends a head another writer folded one into: its base's ledger is the one
// before, at the fold this base reached, below the statement it left; a full reader's head check takes the base, and the
// next writer that folds takes the ledger on from there.
func TestAWriterWithNoBridgeFoldKeepsTheLedgerReadable(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client, judge := world.bridgeClient()
	testPlanEgress(world)
	world.caughtUp(client)
	folding := world.bridgeWriter(client, judge.Fold)
	if _, err := folding.PublishBase(world.ctx, false); err != nil {
		t.Fatal(err)
	}
	folding.Close()
	if _, err := world.admitMember("a member past the ledger"); err != nil {
		t.Fatal(err)
	}
	left := testPlanEgress(world)
	world.caughtUp(client)
	plain := world.bridgeWriter(client, nil)
	if _, err := plain.PublishBase(world.ctx, true); err != nil {
		t.Fatal(err)
	}
	plain.Close()
	state := world.caughtUp(client)
	if base := state.Base(); base.GetFoldedThrough() != left.GetVersion()-1 || testPlanManifestFold(world, state) != base.GetFoldedThrough() {
		t.Fatalf("the base folds through %d with a ledger at %d, want both at %d", base.GetFoldedThrough(), testPlanManifestFold(world, state), left.GetVersion()-1)
	}
	next := world.bridgeWriter(client, judge.Fold)
	if _, err := next.PublishBase(world.ctx, false); err != nil {
		t.Fatalf("the next writer's fold over that ledger: %v", err)
	}
	if state = world.caughtUp(client); state.Base().GetFoldedThrough() < left.GetVersion() || state.Bridge().Len() != 0 {
		t.Fatalf("the next base folds through %d with %d bridge statements left", state.Base().GetFoldedThrough(), state.Bridge().Len())
	}
}

// A plan asks for its own fold at the state it stands on while the log is free, so what the fold reads first may wait on
// the log, and takes that one in place of the writer's standing fold.
func TestAWriterAsksForEachPlansFoldBeforeItHoldsTheLog(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client, judge := world.bridgeClient()
	filed := testPlanEgress(world)
	world.caughtUp(client)
	asked := []uint64{}
	settings := sidecar.DefaultConfigWriterSettings()
	settings.Clock, settings.Log = world.clock, sidecar.NewNoopLogger()
	settings.Random = func() float64 { return 0 }
	settings.FoldAge, settings.PendingHeadTimeout = 10*365*24*time.Hour, 10*365*24*time.Hour
	writer, err := sidecar.NewConfigWriter(world.ctx, &sidecar.ConfigWriterArgs{
		SidecarId: world.owner.sidecarId, Sign: world.owner.sign(), Client: client, Heads: world.heads.For(world.owner.sidecarId, world.owner.key),
		Publisher: world.publisher(), Settings: settings,
		BridgeFold: func(previous *sidecar.ConfigHead, state *sidecar.ConfigState, foldedThrough uint64, entryTimeMs func(n uint64) (int64, bool)) (*sidecar.BridgeLedgerFold, error) {
			t.Error("the plan took the standing fold")
			return judge.Fold(previous, state, foldedThrough, entryTimeMs)
		},
		BridgeFoldFor: func(ctx context.Context, state *sidecar.ConfigState) sidecar.ConfigBridgeFold {
			asked = append(asked, state.Pin().GetVersion())
			followed := make(chan error, 1)
			go func() { followed <- client.CatchUp(world.ctx) }()
			select {
			case err := <-followed:
				if err != nil {
					t.Errorf("the log's follow while the plan asks for its fold: %v", err)
				}
			case <-time.After(sidecar.ScaledForTest(20 * time.Second)):
				t.Error("the log is held while the plan asks for its fold")
			}
			return judge.Fold
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	if _, err := writer.PublishBase(world.ctx, false); err != nil {
		t.Fatal(err)
	}
	if state := world.caughtUp(client); state.Base().GetFoldedThrough() != filed.GetVersion() || len(asked) == 0 || asked[0] != filed.GetVersion() {
		t.Fatalf("the base folds through %d, asked at %v, want %d", state.Base().GetFoldedThrough(), asked, filed.GetVersion())
	}
}
