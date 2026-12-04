//go:build sidecar_testhooks

// ur search's filters beside a sync of the vault that holds the signed reader mid-read: the vault's read held at
// record.read.before stands for an ingest a commit cues, which ran beside the shared query at tip-check's sidecar
// 777f3daa, where the search found the log mid-read, scanned nothing and answered no hits. The search now waits the
// read out (record_reader.go's search row; QD-1718).

package main

import (
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The search beside the held read finds the vault being read and waits at record.view.wait while the read is still
// held, rather than leaving the stream out as unbuilt; once the read ends it scans the settled reader and answers whole
// on its first try: the shared query's documents and the note the held read brought.
func TestUrSearchFiltersWaitOutAVaultSyncHeldMidRead(t *testing.T) {
	fixture := newSignedVaultSearchFixture(t, false)
	barriers := fixture.world.net.Barriers()
	key := fmt.Sprintf("%x", fixture.vault.Bytes())
	read := sidecartest.BarrierSite("record.read.before", key)
	wait := sidecartest.BarrierSite("record.view.wait", key)
	for _, site := range []string{read, wait} {
		if err := barriers.Arm(site, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		// a failure before a release leaves nothing held for the world's close to wait on
		for _, site := range []string{wait, read} {
			if slices.Contains(barriers.HeldSites(), site) {
				if err := barriers.Release(site); err != nil {
					t.Error(err)
				}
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
	if err := barriers.AwaitHeld(fixture.world.ctx, read, ""); err != nil {
		t.Fatal(err)
	}
	type ran struct {
		stdout []byte
		stderr string
		exit   int
	}
	runs := make(chan ran, 1)
	go func() {
		stdout, stderr, exit := fixture.run("--scope=repo", "--repo="+fixture.vault.String(), "--ref="+string(sidecar.RecordStreamRefName(fixture.writer)))
		runs <- ran{stdout: stdout, stderr: stderr, exit: exit}
	}()
	// the search found the vault being read, the read still held
	if err := barriers.AwaitHeld(fixture.world.ctx, wait, ""); err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{wait, read} {
		if err := barriers.Release(site); err != nil {
			t.Fatal(err)
		}
	}
	var got ran
	select {
	case got = <-runs:
	case <-fixture.world.ctx.Done():
		t.Fatalf("the search beside the held read: %v", fixture.world.ctx.Err())
	}
	result := fixture.decode(t, got.stdout, got.stderr, got.exit)
	if result == nil {
		t.Fatalf("the search beside the held read failed: exit=%d, stderr=%q", got.exit, got.stderr)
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
	if got.exit != urSearchExitPartial || !result.Status.Complete || result.Counts.Repos != 1 || result.Counts.Excluded != 0 || !slices.Equal(titles, want) {
		t.Fatalf("the first try once the held read ended: exit=%d, stderr=%q, titles %q, want %q, result=%+v", got.exit, got.stderr, titles, want, result)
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
