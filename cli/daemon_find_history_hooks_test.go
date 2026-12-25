//go:build sidecar_testhooks

// A person's find beside a sync of their record, which each push of a working device has read again. The sync is held
// where it has just begun and has marked the record as one not read whole.

package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The find waits the sync out, and so looks in what the person said: an answer given beside a sync would leave that out
// and say that the history was unavailable.
func TestDaemonFindWaitsOutAVaultSync(t *testing.T) {
	world, running, _, record, vault, _ := hostedRecordNote(t, false)
	if err := record.Reader().Sync(world.ctx, vault); err != nil {
		t.Fatal(err)
	}
	barriers := world.net.Barriers()
	key := fmt.Sprintf("%x", vault.Bytes())
	begun := sidecartest.BarrierSite("record.sync.before", key)
	wait := sidecartest.BarrierSite("record.view.wait", key)
	armHostedSearchBarriers(t, barriers, begun, wait)
	synced := make(chan error, 1)
	go func() { synced <- record.Reader().Sync(world.ctx, vault) }()
	if err := barriers.AwaitHeld(world.ctx, begun, ""); err != nil {
		t.Fatal(err)
	}
	type found struct {
		result *sidecar.FileFindResult
		err    error
	}
	finds := make(chan found, 1)
	go func() {
		result, err := running.FindFiles(world.ctx, sidecar.FileFindArgs{Query: "orchard"}, nil)
		finds <- found{result: result, err: err}
	}()
	if err := barriers.AwaitHeld(world.ctx, wait, ""); err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{wait, begun} {
		if err := barriers.Release(site); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case got := <-finds:
		if got.err != nil {
			t.Fatalf("the find beside a sync: %v", got.err)
		}
		if said := strings.Join(got.result.Coverage, "\n"); strings.Contains(said, "history") {
			t.Fatalf("the find beside a sync said %q", said)
		}
	case <-world.ctx.Done():
		t.Fatalf("the find beside a sync: %v", world.ctx.Err())
	}
	select {
	case err := <-synced:
		if err != nil {
			t.Fatal(err)
		}
	case <-world.ctx.Done():
		t.Fatalf("the sync beside the find: %v", world.ctx.Err())
	}
}
