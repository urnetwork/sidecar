//go:build !sidecar_http && !js

package sidecar_test

// A removal that lands while the config's writer plans a base.

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A removal that lands while a base is planned is seen before the base goes on: the writer asks again at the tip it plans
// at next, and a base held there publishes nothing. The save lands once nothing holds it.
func TestABaseIsAskedAboutAgainAtTheTipARemovalMovedItTo(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client := world.client()
	world.caughtUp(client)
	heads := world.tipMovedHeads()
	var late *bridge.AuthPin
	heads.beforeRead = func(ctx context.Context, read int) {
		if read == 1 {
			late = world.landAndApply(ctx, client, "late")
		}
	}
	asked := []uint64{}
	owed := true
	settings := sidecar.DefaultConfigWriterSettings()
	settings.Clock = world.clock
	settings.Random = func() float64 { return 0.5 }
	settings.Log = sidecar.NewNoopLogger()
	writer, err := sidecar.NewConfigWriter(world.ctx, &sidecar.ConfigWriterArgs{
		SidecarId: world.owner.sidecarId, Sign: world.owner.sign(), Client: client, Heads: heads, Publisher: world.publisher(), Settings: settings,
		BeforeBase: func(ctx context.Context, state *sidecar.ConfigState, own bool) error {
			if own {
				t.Error("a person's save is asked about as the loop's own")
			}
			asked = append(asked, state.Pin().GetVersion())
			if late != nil && owed {
				return sidecar.ErrConfigBaseMovedOwed
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	headBefore, baseBefore, start := world.heads.Version(), client.State().Base().GetVersion(), client.State().Pin().GetVersion()
	edits := 0
	if _, err := writer.SaveHead(testTipMovedSaveContext(world.ctx), testTipMovedEdit(&edits)); !errors.Is(err, sidecar.ErrConfigBaseMovedOwed) {
		t.Fatalf("the save over what is owed: %v", err)
	}
	if late == nil || !slices.Equal(asked, []uint64{start, late.GetVersion()}) {
		t.Fatalf("asked at %v, the removal at %v", asked, late)
	}
	if state := world.caughtUp(client); world.heads.Version() != headBefore || state.Base().GetVersion() != baseBefore {
		t.Fatalf("a held base left the head at %d and the base at %d", world.heads.Version(), state.Base().GetVersion())
	}
	owed = false
	pin, err := writer.SaveHead(testTipMovedSaveContext(world.ctx), testTipMovedEdit(&edits))
	if err != nil || pin.GetVersion() != late.GetVersion()+1 {
		t.Fatalf("the save once nothing is owed: %v at %d", err, pin.GetVersion())
	}
}
