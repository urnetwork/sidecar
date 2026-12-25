//go:build !ios_extension

package sidecar

// What a search says of a push its writer left unindexed (search_unindexed.go).

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A sync source whose index lacks pushes behind its pin.
type testUnindexedSource struct {
	*testSyncSource
	pushes []*SearchManifestUnindexed
}

// See searchUnindexedSource.
func (self *testUnindexedSource) unindexed(ctx context.Context, previous *SearchManifest, manifest *SearchManifest, rows []*SearchManifestCoverage) ([]*SearchManifestUnindexed, error) {
	return searchUnindexedPast(self.pushes, rows, manifest.Pin.Version), nil
}

// A push its writer left unindexed is told by its own statement, which every read of the ref brings, on a device that
// wrote none of it: counted behind an indexed push, through a restart, and until a horizon or its signer's row reaches
// it. A push that writes an index file is not counted, and neither is one the listing shows an index file of.
func TestSearchTellsAnUnindexedPushByItsStatement(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.server.format2 = true
	reader := writer.otherWriter(t, "a phone")
	for _, each := range []*evsTestWriter{writer, reader} {
		each.test.client.SetFormat2Source(func() bool { return true })
		each.test.client.EnableFormat2Reader()
	}
	writer.seed(t)
	reader.test.client.setSearchHint(func(repoId Id) {})
	// one of a writer's slots
	indexPath := indexFileModePrefix + "i1/b/20340/w/aa/" + strings.Repeat("aa", 16) + "/0"
	writer.server.know(indexPath)
	indexed := false
	writer.test.client.SetWritePlanHook(func(ctx context.Context, plan *EvsWritePlan) error {
		if indexed {
			plan.addIndexWrites(&EvsPathWrite{Path: indexPath, Content: strings.NewReader("an index"), Options: &EvsWriteOptions{Reserved: EvsReservedIndex}})
		}
		return nil
	})
	refId := writer.world.refId
	push := func(path string, content string, takes bool) uint64 {
		t.Helper()
		indexed = takes
		writer.server.know(path)
		write := &EvsPathWrite{Path: path, Remove: content == ""}
		if content != "" {
			write.Content = strings.NewReader(content)
		}
		result, err := writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{write}})
		if err != nil {
			t.Fatal(err)
		}
		return result.Version
	}
	member := &memberSearchSource{evs: reader.test.client}
	source := &memberIndexSource{member: member, store: newIndexEvsStore(reader.repo, nil, false), kind: protocol.RepoKind_REPO_KIND_GENERAL}
	var manifest *SearchManifest
	// one round of the index at the head, whose newest index file is of commit indexedAt
	round := func(indexedAt uint64, rows ...*SearchManifestCoverage) []uint64 {
		t.Helper()
		head, err := reader.repo.readHeadAlone(t.Context(), refId, true)
		if err != nil {
			t.Fatal(err)
		}
		next := &SearchManifest{Pin: SearchSyncPin{Version: head.Version, Chain: head.Chain}, Listing: []*SearchSyncWanted{{Path: indexPath, CommitVersion: indexedAt}}}
		pushes, err := source.unindexed(t.Context(), manifest, next, rows)
		if err != nil {
			t.Fatal(err)
		}
		next.Content = []*SearchManifestContent{{RefId: refId, Rows: rows, Unindexed: pushes}}
		manifest = next
		versions := []uint64{}
		for _, push := range pushes {
			if push.Signer != writer.world.signer.sidecarId {
				t.Fatalf("version %d is of %s", push.Version, push.Signer)
			}
			versions = append(versions, push.Version)
		}
		return versions
	}
	first := push("notes/a.txt", "the first note", true)
	// the seed, which no index file rode, is older than the index
	seeded := &SearchManifestCoverage{Version: first - 1, Horizon: true}
	if left := round(first, seeded); len(left) != 0 {
		t.Fatalf("an indexed push counted: %v", left)
	}
	missed := push("notes/b.txt", "the missed note", false)
	if left := round(first, seeded); !slices.Equal(left, []uint64{missed}) {
		t.Fatalf("the unindexed push %d: %v", missed, left)
	}
	third := push("notes/c.txt", "the third note", true)
	// the process starts again: the pushes behind the pin pass no read
	func() {
		reader.test.client.stateLock.Lock()
		defer reader.test.client.stateLock.Unlock()
		clear(reader.test.client.searchNotes)
	}()
	if left := round(third, seeded); !slices.Equal(left, []uint64{missed}) {
		t.Fatalf("behind an indexed push: %v", left)
	}
	removed := push("notes/a.txt", "", false)
	other := evsTestId("another writer")
	if left := round(third, seeded, &SearchManifestCoverage{Writer: other, Version: removed}); !slices.Equal(left, []uint64{missed, removed}) {
		t.Fatalf("an unindexed removal, and another writer's row: %v", left)
	}
	if left := round(third, &SearchManifestCoverage{Writer: other, Version: missed, Horizon: true}); !slices.Equal(left, []uint64{removed}) {
		t.Fatalf("past a horizon: %v", left)
	}
	if left := round(third, seeded, &SearchManifestCoverage{Writer: writer.world.signer.sidecarId, Version: removed}); len(left) != 0 {
		t.Fatalf("past the writer's own row: %v", left)
	}
}

// What the index lacks behind its pin is said with each search and the status, as a change past the pin is, and the
// manifest keeps it for the next process.
func TestSearchSaysAPushLeftUnindexed(t *testing.T) {
	world := newTestSyncWorld(t, true)
	world.head.push(t, evsTestId("writer"), testEngineDocument(t, "doc", 1, 1, "notes/plan.md", "Plan\nthe rollout window"))
	world.sync.refs[[2]Id{world.repoId, world.refId}].args.source = &testUnindexedSource{
		testSyncSource: world.source, pushes: []*SearchManifestUnindexed{{Version: 1, Signer: evsTestId("another writer")}},
	}
	world.round(t)
	said := func(when string) {
		t.Helper()
		engine := newTestEngineWorldOver(t, world)
		engine.engine.args.Uncovered = func(repoId Id, refId Id, heldVersion uint64) int { return 0 }
		if hits, progress := engine.all(t, &SearchRequest{Text: "rollout"}); len(hits) != 1 || progress.Uncovered != 1 {
			t.Fatalf("%s: %d hits, %d not yet searchable", when, len(hits), progress.Uncovered)
		}
		if status, err := engine.engine.Status(&world.repoId); err != nil || status == nil || status.Uncovered != 1 {
			t.Fatalf("%s: the status %+v, %v", when, status, err)
		}
	}
	said("after the round")
	world.restart(t)
	said("after a restart")
}
