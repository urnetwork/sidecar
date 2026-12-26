//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

// ur rg's use of a ref's index (rg_evs_index.go): which ref's index a search reads, and that a head's is read once.

import (
	"io/fs"
	"testing"
)

// The query a search for text asks an index.
func testRgIndexQuery(t *testing.T, text string) *SearchQuery {
	t.Helper()
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	query, err := searchRequestQuery(t.Context(), &SearchRequest{Regex: true, Text: text}, normalizer)
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// FIND-3. The first search at a head reads its index, and the next ones there take the same one and ask evs for nothing.
// A push moves the head, and the search after it reads the index again.
func TestRgEvsReadsAHeadsIndexOnce(t *testing.T) {
	writer, server, _, _ := testIndexDropEvsWorld(t)
	counted := &rgCountingHandler{handler: writer.server}
	writer.test.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: counted})
	query := testRgIndexQuery(t, "omega")
	search := func(version uint64) (*rgIndexCandidates, int) {
		t.Helper()
		before := counted.count
		candidates := writer.repo.rgIndexAt(t.Context(), nil, writer.world.refId, version, query, false, false)
		if candidates == nil || len(candidates.winners.documents) != 2 {
			t.Fatalf("a search at version %d has no index of the two files: %+v", version, candidates)
		}
		return candidates, counted.count - before
	}
	head := func() uint64 {
		t.Helper()
		listing, err := writer.repo.List(t.Context(), &EvsReadArgs{Fresh: true})
		if err != nil {
			t.Fatal(err)
		}
		return listing.HeadVersion
	}
	at := head()
	first, _ := search(at)
	if second, requestCount := search(at); second.winners != first.winners || requestCount != 0 {
		t.Errorf("the second search at a head read its index again, with %d requests", requestCount)
	}
	evsTestDropHistory(t, writer, server, "c.txt", 500, 1)
	moved := head()
	if moved <= at {
		t.Fatalf("the push left the head at %d", moved)
	}
	if next, _ := search(moved); next.winners == first.winners {
		t.Error("a search after a push took the index of the head before it")
	}
}

// FIND-3. Whether a search reads the ref's own index or the one a git ref has beside it is what the head read for this
// search says. What the remote said is what the device knew before, which is nothing at its first search of a repo.
func TestRgEvsTakesTheRefsModeFromItsHead(t *testing.T) {
	writer, _, _, _ := testIndexDropEvsWorld(t)
	for _, said := range []string{"", "git", "file"} {
		repo := &RgRepo{Remote: EvsRepoRemote{Url: "ur://fixture/repo", RefMode: said}, Reader: writer.repo, Allow: func(ref, name string) bool { return ref == "" }}
		ref := &rgEvsRef{repo: repo, access: &RgAccess{Repos: []*RgRepo{repo}}, listed: map[string][]rgWalkEntry{}, names: map[string]rgEvsName{}}
		if err := ref.open(t.Context(), &rgArgs{}, testRgIndexQuery(t, "omega")); err != nil {
			t.Fatal(err)
		}
		if entry, ok := ref.names["a.txt"]; !ok || entry.entry.mode&fs.ModeDir != 0 {
			t.Fatalf("the search lists %v", ref.names)
		}
		if ref.candidates == nil || len(ref.candidates.winners.documents) != 2 {
			t.Errorf("with a remote that says %q the search has no index: %+v", said, ref.candidates)
		}
	}
}
