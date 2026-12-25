//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

// Reads and searches that share what another has under way (evs_shared_read.go).

import (
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Of several callers each read is begun by the first that wants it. A caller whose first read is under way waits for
// it, and one whose first is free begins only what nobody reads.
func TestEvsSharedReadsBeginEachReadOnce(t *testing.T) {
	reads := newEvsSharedReads()
	mine, end, other := reads.begin([]any{"a", "b"})
	if !slices.Equal(mine, []bool{true, true}) || other != nil {
		t.Fatalf("the first caller is to read %v and to wait: %t", mine, other != nil)
	}
	if mine, _, other := reads.begin([]any{"b", "c"}); mine != nil || other == nil {
		t.Fatal("a caller whose first read is under way does not wait for it")
	}
	later, endLater, other := reads.begin([]any{"c", "a", "d"})
	if !slices.Equal(later, []bool{true, false, true}) || other != nil {
		t.Fatalf("beside the first caller another is to read %v", later)
	}
	_, _, first := reads.begin([]any{"a"})
	_, _, second := reads.begin([]any{"d"})
	end()
	select {
	case <-first:
	default:
		t.Fatal("the end of a read ends no wait")
	}
	select {
	case <-second:
		t.Fatal("the end of a read ends the wait for another's")
	default:
	}
	endLater()
	if len(reads.reads) != 0 {
		t.Fatalf("%d reads are still under way", len(reads.reads))
	}
	if mine, _, _ := reads.begin([]any{"a"}); !slices.Equal(mine, []bool{true}) {
		t.Fatal("a read that ended is never made again")
	}
}

// A search waits for the listing and the versions that another reads, and asks evs for neither. One whose wait ended
// with nothing kept reads for itself.
func TestRgEvsSearchesShareWhatTheyReadAtOnce(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	names := []string{"dir/a.txt", "dir/b.txt"}
	for _, name := range names {
		world.write(t, name, "omega\n", false)
	}
	root, err := world.repo.List(t.Context(), &EvsReadArgs{})
	if err != nil {
		t.Fatal(err)
	}
	pin, found, err := world.reader.client.pins.Pin(world.repo.repoId, root.RefId)
	if err != nil || !found {
		t.Fatalf("no pin: %v", err)
	}
	head := &evsFileVersionHead{repoId: world.repo.repoId, refId: root.RefId, version: root.HeadVersion, chain: pin.Chain}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	query, err := searchRequestQuery(t.Context(), &SearchRequest{Regex: true, Text: "alpha"}, normalizer)
	if err != nil {
		t.Fatal(err)
	}
	candidates := func() *rgIndexCandidates {
		content := newIndexEvsStore(world.repo, nil, false)
		content.searchMetadata = true
		return &rgIndexCandidates{
			content: content, refKey: make([]byte, 32), refId: root.RefId, version: root.HeadVersion, query: query, chunkBytes: 65536,
			winners: indexNewMergeWinners(), head: head, verdicts: map[string]rgIndexVerdict{},
			ahead: func(name string, count int) []string { return names[slices.Index(names, name)+1:] },
		}
	}
	requestCount := atomic.Int64{}
	world.reader.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestCount.Add(1)
		world.writer.server.ServeHTTP(writer, request)
	})})
	search := func() bool {
		listing, err := world.repo.listAt(t.Context(), root.RefId, root.HeadVersion, &EvsReadArgs{Path: "dir"})
		if err != nil || len(listing.Entries) != len(names) {
			t.Errorf("the listing is %+v: %v", listing, err)
			return false
		}
		own := candidates()
		for _, name := range names {
			own.excludes(t.Context(), name, false)
		}
		return true
	}
	// this test makes the reads that both searches need, which end once it has kept what they show
	keys := []any{evsSharedListing{repoId: world.repo.repoId, refId: root.RefId, version: root.HeadVersion, directory: "dir"}}
	for _, name := range names {
		keys = append(keys, evsSharedVersion{head: *head, path: name})
	}
	_, end, _ := world.reader.client.sharedReads.begin(keys)
	searched := make(chan bool, 2)
	for range cap(searched) {
		go func() { searched <- search() }()
	}
	if _, err := world.repo.List(t.Context(), &EvsReadArgs{Path: "dir"}); err != nil {
		t.Fatal(err)
	}
	if !candidates().judge(t.Context(), names, false) {
		t.Fatal("the versions were not read")
	}
	own := requestCount.Load()
	end()
	for range cap(searched) {
		if !<-searched {
			t.FailNow()
		}
	}
	if own == 0 || requestCount.Load() != own {
		t.Errorf("beside %d requests of the first read the searches made %d", own, requestCount.Load()-own)
	}

	// a read that ended with nothing kept
	world.reader.client.fileVersions = newEvsFileVersionCache()
	_, end, _ = world.reader.client.sharedReads.begin(keys[1:])
	go func() { searched <- search() }()
	end()
	if !<-searched || requestCount.Load() == own {
		t.Error("a search whose wait showed it nothing did not read for itself")
	}
}
