//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A misrouted store never costs a core its verified tip (api's rule, which the shared core keeps for api's wrapper
// since storage-log-server): another network's entry stored at the next position answers ErrConfigEntryMalformed
// with the verified state kept, the same state standing once the store holds the right entry again; and a cold load
// of another network's signed run is refused whole, as a run.
func TestConfigSequencerKeepsItsTipPastAMisroutedEntry(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	newCluster := func() sidecar.BlobCluster {
		cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
		if err != nil {
			t.Fatal(err)
		}
		return cluster
	}
	cluster := newCluster()
	requested, err := sidecartest.NewConfigLogAdoptFixture(ctx, cluster, sidecartest.NewConfigLogFixtureSequencer)
	if err != nil {
		t.Fatal(err)
	}
	other, err := sidecartest.NewConfigLogAdoptFixture(ctx, newCluster(), sidecartest.NewConfigLogFixtureSequencer)
	if err != nil {
		t.Fatal(err)
	}
	id := requested.World.NetworkId()
	core := sidecartest.NewConfigLogFixtureSequencer(requested.World.Clock(), cluster, nil, nil)
	held, err := core.State(ctx, id)
	if err != nil || held == nil {
		t.Fatalf("the requested network's state: %v", err)
	}

	tail := sidecar.ConfigEntryKey(id, held.Pin().GetVersion()+1)
	if _, err := cluster.PutIfNoneMatch(ctx, tail, other.Projection.Entries[0], nil); err != nil {
		t.Fatal(err)
	}
	if state, err := core.State(ctx, id); state != nil || !errors.Is(err, sidecar.ErrConfigEntryMalformed) {
		t.Fatalf("reading a misrouted next entry: %v", err)
	}
	if err := cluster.Delete(ctx, tail); err != nil {
		t.Fatal(err)
	}
	if state, err := core.State(ctx, id); err != nil || state != held {
		t.Fatalf("lost the verified state: %v", err)
	}

	genesis := sidecar.ConfigEntryKey(id, 0)
	info, err := cluster.Head(ctx, genesis)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfMatch(ctx, genesis, info.Etag, other.Projection.SignedGenesis, nil); err != nil {
		t.Fatal(err)
	}
	cold := sidecartest.NewConfigLogFixtureSequencer(requested.World.Clock(), cluster, nil, nil)
	if state, err := cold.State(ctx, id); state != nil || !errors.Is(err, sidecar.ErrConfigRunRefused) {
		t.Fatalf("a cold load of another network's signed run: %v", err)
	}
}
