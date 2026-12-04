//go:build sidecar_testhooks

// A record search beside a sync of its vault, as daemon_search_host_test.go's hostedRecordSearchPage meets one: the
// vault's read held at record.read.before stands for startup ingestion on a loaded host (tip-check at sidecar
// 3b682dd2), and a sync that reads nothing new held at record.sync.before for the ingest each commit cues (tip-check at
// sidecar 777f3daa). A search opening beside a read waits it out, and one already open pages on through a sync that
// changes nothing it reads (record_reader.go's search row; QD-1718; D-MCP-25).

package main

import (
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Arms sites, each released at the test's end where a failure left it held, so the world's close waits on nothing.
func armHostedSearchBarriers(t *testing.T, barriers *sidecartest.BarrierDriver, sites ...string) {
	t.Helper()
	for _, site := range sites {
		if err := barriers.Arm(site, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, site := range slices.Backward(sites) {
			if slices.Contains(barriers.HeldSites(), site) {
				if err := barriers.Release(site); err != nil {
					t.Error(err)
				}
			}
		}
	})
}

// The search opening beside the held read finds the vault being read and waits at record.view.wait while the read is
// still held, rather than finding the vault unbuilt, with neither an index nor a scan; once the read ends it scans the
// settled reader and finds the note on its one try.
func TestDaemonSearchWaitsOutAVaultSyncHeldMidRead(t *testing.T) {
	world, running, _, record, vault, _ := hostedRecordNote(t, false)
	if err := record.Reader().Sync(world.ctx, vault); err != nil {
		t.Fatal(err)
	}
	barriers := world.net.Barriers()
	key := fmt.Sprintf("%x", vault.Bytes())
	read := sidecartest.BarrierSite("record.read.before", key)
	wait := sidecartest.BarrierSite("record.view.wait", key)
	armHostedSearchBarriers(t, barriers, read, wait)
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
	if err := barriers.AwaitHeld(world.ctx, read, ""); err != nil {
		t.Fatal(err)
	}
	request := &sidecar.SearchRequest{Text: "first vault note", Repos: []sidecar.Id{vault}, Ref: string(sidecar.RecordStreamRefName(running.Identity().SidecarId))}
	type paged struct {
		hits     []sidecar.SearchHit
		progress sidecar.SearchProgress
		err      error
	}
	pages := make(chan paged, 1)
	go func() {
		hits, progress, err := readHostedSearchPage(world.ctx, running, request)
		pages <- paged{hits: hits, progress: progress, err: err}
	}()
	// the search found the vault being read, the read still held
	if err := barriers.AwaitHeld(world.ctx, wait, ""); err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{wait, read} {
		if err := barriers.Release(site); err != nil {
			t.Fatal(err)
		}
	}
	var got paged
	select {
	case got = <-pages:
	case <-world.ctx.Done():
		t.Fatalf("the search beside the held read: %v", world.ctx.Err())
	}
	scanned := len(got.progress.Coverage) == 1 && len(got.progress.Excluded) == 0
	if got.err != nil || !scanned || len(got.hits) != 1 || got.hits[0].Repo != vault || got.hits[0].Signer != running.Identity().SidecarId {
		t.Fatalf("the vault note once the held read ended: %+v, %v; coverage %+v, excluded %+v", got.hits, got.err, got.progress.Coverage, got.progress.Excluded)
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

// A search whose scan opened on the settled vault pages on while a sync that reads nothing new runs, held at
// record.sync.before with the log marked incomplete, and still stands once that sync has ended: such a sync changes
// nothing the scan reads, so it ends nothing.
func TestDaemonSearchPagesThroughAVaultSyncThatReadsNothing(t *testing.T) {
	world, running, _, record, vault, _ := hostedRecordNote(t, false)
	if err := record.Reader().Sync(world.ctx, vault); err != nil {
		t.Fatal(err)
	}
	request := &sidecar.SearchRequest{Text: "first vault note", Repos: []sidecar.Id{vault}, Ref: string(sidecar.RecordStreamRefName(running.Identity().SidecarId))}
	stream, err := running.Search(world.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	barriers := world.net.Barriers()
	site := sidecartest.BarrierSite("record.sync.before", fmt.Sprintf("%x", vault.Bytes()))
	armHostedSearchBarriers(t, barriers, site)
	// this sync, or an ingest the loop runs meanwhile, holds there; the other waits behind it for the log
	synced := make(chan error, 1)
	go func() { synced <- record.Reader().Sync(world.ctx, vault) }()
	if err := barriers.AwaitHeld(world.ctx, site, ""); err != nil {
		t.Fatal(err)
	}
	hits, progress, _, err := stream.Next()
	if err != nil || len(hits) != 1 || hits[0].Repo != vault || hits[0].Signer != running.Identity().SidecarId {
		t.Fatalf("the page beside the sync that reads nothing: %+v, %v; coverage %+v, excluded %+v", hits, err, progress.Coverage, progress.Excluded)
	}
	if err := barriers.Release(site); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-synced:
		if err != nil {
			t.Fatal(err)
		}
	case <-world.ctx.Done():
		t.Fatalf("the sync beside the search: %v", world.ctx.Err())
	}
	if _, _, done, err := stream.Next(); err != nil || !done {
		t.Fatalf("the search once the sync that read nothing ended: done %t, %v", done, err)
	}
}
