//go:build !sidecar_http

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A device updated from a build before 2026-12-27 goes on with the keys that it holds: it writes at once, and rotates,
// on the records that the earlier build left in its keychain; and a stop at a fork that they tell of stands (LIFE-6).
func TestGkmDeviceUpdatedFromAnEarlierBuildWrites(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	a := world.flows[world.a]
	if err := a.client.TestKeepRecordsAsEarlier(world.repoId, 0); err != nil {
		t.Fatal(err)
	}
	if key, err := a.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
		t.Fatalf("the updated device's first write: %v", err)
	}
	if key, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Fatalf("the updated device's rotation: %v", err)
	}
	if err := a.client.TestKeepRecordsAsEarlier(world.repoId, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := a.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmForked) {
		t.Errorf("the updated device at a forked generation: %v", err)
	}
}
