//go:build sidecar_testhooks

// A record search beside a sync of its vault that holds the signed reader mid-read, as daemon_search_host_test.go's
// hostedRecordSearchPage meets one: the vault's read held at record.read.before stands for startup ingestion on a loaded
// host, which ran past the eight yields the helper gave it before (tip-check at sidecar 3b682dd2).

package main

import (
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The try beside the held read finds the vault unbuilt, with neither an index nor a scan, and the search waits for the
// read to end rather than giving up after a count of tries, then finds the note on the settled reader.
func TestDaemonSearchWaitsOutAVaultSyncHeldMidRead(t *testing.T) {
	world, running, _, record, vault, _ := hostedRecordNote(t, false)
	if err := record.Reader().Sync(world.ctx, vault); err != nil {
		t.Fatal(err)
	}
	barriers := world.net.Barriers()
	site := sidecartest.BarrierSite("record.read.before", fmt.Sprintf("%x", vault.Bytes()))
	if err := barriers.Arm(site, "", 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// a failure before the release leaves no read held for the world's close to wait on
		if slices.Contains(barriers.HeldSites(), site) {
			if err := barriers.Release(site); err != nil {
				t.Error(err)
			}
		}
	})
	refs, err := record.Writer().Append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindNote, Source: sidecar.RecordSourceAgent, NoSession: true, Body: &protocol.CoordinationBody{Text: "a later orchard entry"},
	})
	if err != nil || len(refs) != 1 || refs[0].Spooled || refs[0].LogId != vault {
		t.Fatalf("second vault capture: %v, %v", refs, err)
	}
	if err := record.Land(world.ctx, refs); err != nil {
		t.Fatal(err)
	}
	// the ingest the commit cues, or this sync, whichever reads the new push first, stops at the read with the log
	// incomplete, and the other waits behind it for the log
	synced := make(chan error, 1)
	go func() { synced <- record.Reader().Sync(world.ctx, vault) }()
	if err := barriers.AwaitHeld(world.ctx, site, ""); err != nil {
		t.Fatal(err)
	}
	request := &sidecar.SearchRequest{Text: "first vault note", Repos: []sidecar.Id{vault}, Ref: string(sidecar.RecordStreamRefName(running.Identity().SidecarId))}
	interruptedCount := 0
	hits, progress := hostedRecordSearchPageAcrossSyncs(t, world.ctx, running, request, func(err error, progress sidecar.SearchProgress) {
		interruptedCount += 1
		if interruptedCount != 1 {
			// a try beside the sync that waited behind the held one
			return
		}
		unbuilt := slices.ContainsFunc(progress.Excluded, func(row sidecar.SearchExclusion) bool {
			return row.RepoId == vault && row.Reason == sidecar.SearchExcludedUnbuilt
		})
		if err != nil || len(progress.Coverage) != 0 || !unbuilt {
			t.Fatalf("the try beside the held read: %v; coverage %+v, excluded %+v", err, progress.Coverage, progress.Excluded)
		}
		// the eight tries of before all met the held read here, which nothing released
		if err := barriers.Release(site); err != nil {
			t.Fatal(err)
		}
	})
	if interruptedCount == 0 {
		t.Fatal("no try met the held read")
	}
	if len(hits) != 1 || hits[0].Repo != vault || hits[0].Signer != running.Identity().SidecarId {
		t.Fatalf("the vault note once the held read ended: %+v; progress %+v", hits, progress)
	}
	select {
	case err := <-synced:
		if err != nil {
			t.Fatal(err)
		}
	case <-world.ctx.Done():
		t.Fatalf("the sync beside the search: %v", world.ctx.Err())
	}
}
