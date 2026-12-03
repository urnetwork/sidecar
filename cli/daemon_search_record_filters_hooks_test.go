//go:build sidecar_testhooks

// ur search's filters beside a sync of the vault that holds the signed reader mid-read, as
// daemon_search_record_filters_test.go's searchAcrossSyncs meets one: the vault's read held at record.read.before stands
// for an ingest a commit cues, which ran beside the shared query at tip-check's sidecar 777f3daa, where the search found
// the log mid-read, scanned nothing and answered no hits.

package main

import (
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The try beside the held read scans nothing and leaves the stream out as unbuilt, and the search waits for the read to
// end rather than answering that try, then scans the settled reader: the shared query's documents and the new note.
func TestUrSearchFiltersWaitOutAVaultSyncHeldMidRead(t *testing.T) {
	fixture := newSignedVaultSearchFixture(t, false)
	barriers := fixture.world.net.Barriers()
	site := sidecartest.BarrierSite("record.read.before", fmt.Sprintf("%x", fixture.vault.Bytes()))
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
	title := recordFilterQuery + " later note"
	refs, err := fixture.record.Writer().Append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindNote, Source: sidecar.RecordSourceAgent, NoSession: true, Body: &protocol.CoordinationBody{Text: title},
	})
	if err != nil || len(refs) != 1 || refs[0].Spooled || refs[0].LogId != fixture.vault {
		t.Fatalf("a later vault capture: %v, %v", refs, err)
	}
	if err := fixture.record.Land(fixture.world.ctx, refs); err != nil {
		t.Fatal(err)
	}
	// the ingest the commit cues, or this sync, whichever reads the new push first, stops at the read with the log
	// incomplete, and the other waits behind it for the log
	synced := make(chan error, 1)
	go func() { synced <- fixture.record.Reader().Sync(fixture.world.ctx, fixture.vault) }()
	if err := barriers.AwaitHeld(fixture.world.ctx, site, ""); err != nil {
		t.Fatal(err)
	}
	scopeFlags := []string{"--scope=repo", "--repo=" + fixture.vault.String(), "--ref=" + string(sidecar.RecordStreamRefName(fixture.writer))}
	interruptedCount := 0
	result, exit, stderr := fixture.searchAcrossSyncs(t, func(result *sidecar.SearchToolResult, exit int, stderr string) {
		interruptedCount += 1
		if interruptedCount != 1 {
			// a try beside the sync that waited behind the held one
			return
		}
		if result == nil || exit != urSearchExitPartial || len(result.Hits) != 0 || result.Counts.Repos != 0 || result.Counts.Excluded != 1 {
			t.Fatalf("the try beside the held read: exit=%d, stderr=%q, result=%+v", exit, stderr, result)
		}
		if err := barriers.Release(site); err != nil {
			t.Fatal(err)
		}
	}, scopeFlags...)
	if interruptedCount == 0 {
		t.Fatal("no try met the held read")
	}
	titles := []string{}
	for _, hit := range result.Hits {
		titles = append(titles, hit.Fields["title"])
	}
	want := []string{title}
	for _, doc := range fixture.documents {
		want = append(want, doc.title)
	}
	slices.Sort(titles)
	slices.Sort(want)
	if exit != urSearchExitPartial || !result.Status.Complete || result.Counts.Repos != 1 || result.Counts.Excluded != 0 || !slices.Equal(titles, want) {
		t.Fatalf("the scan once the held read ended: exit=%d, stderr=%q, titles %q, want %q, result=%+v", exit, stderr, titles, want, result)
	}
	select {
	case err := <-synced:
		if err != nil {
			t.Fatal(err)
		}
	case <-fixture.world.ctx.Done():
		t.Fatalf("the sync beside the search: %v", fixture.world.ctx.Err())
	}
}
