//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

// Reads and searches that share what another has under way (evs_shared_read.go).

import (
	"context"
	"net/http"
	"slices"
	"sync"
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
	// a request that a search makes, rather than this test, is told by the search's context
	type searchKey struct{}
	searchRequestCount := atomic.Int64{}
	world.reader.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Context().Value(searchKey{}) != nil {
			searchRequestCount.Add(1)
		}
		world.writer.server.ServeHTTP(writer, request)
	})})
	list := func(ctx context.Context) bool {
		listing, err := world.repo.listAt(ctx, root.RefId, root.HeadVersion, &EvsReadArgs{Path: "dir"})
		if err != nil || len(listing.Entries) != len(names) {
			t.Errorf("the listing is %+v: %v", listing, err)
			return false
		}
		return true
	}
	judge := func(ctx context.Context) bool {
		own := candidates()
		for _, name := range names {
			own.excludes(ctx, name, false)
		}
		return true
	}
	versions := []any{}
	for _, name := range names {
		versions = append(versions, evsSharedVersion{head: *head, path: name})
	}
	// this test makes the reads that both searches need: they wait for it before it makes any, and it ends the reads once
	// it has kept what they show
	share := func(keys []any, search func(ctx context.Context) bool, read func()) {
		_, end, _ := world.reader.client.sharedReads.begin(keys)
		waiting, searched := make(chan struct{}, 2), make(chan bool, 2)
		for range cap(searched) {
			ctx := &rgEvsSearchTestContext{Context: context.WithValue(t.Context(), searchKey{}, true), waits: sync.OnceFunc(func() { waiting <- struct{}{} })}
			go func() { searched <- search(ctx) }()
		}
		for range cap(searched) {
			<-waiting
		}
		read()
		end()
		for range cap(searched) {
			if !<-searched {
				t.FailNow()
			}
		}
	}
	share([]any{evsSharedListing{repoId: world.repo.repoId, refId: root.RefId, version: root.HeadVersion, directory: "dir"}}, list, func() {
		if _, err := world.repo.List(t.Context(), &EvsReadArgs{Path: "dir"}); err != nil {
			t.Fatal(err)
		}
	})
	if made := searchRequestCount.Load(); made != 0 {
		t.Errorf("beside the first listing the searches made %d requests", made)
	}
	searchRequestCount.Store(0)
	share(versions, judge, func() {
		if !candidates().judge(t.Context(), names, false) {
			t.Fatal("the versions were not read")
		}
	})
	if made := searchRequestCount.Load(); made != 0 {
		t.Errorf("beside the first read of the versions the searches made %d requests", made)
	}

	// a read that ended with nothing kept
	searchRequestCount.Store(0)
	world.reader.client.fileVersions = newEvsFileVersionCache()
	share(versions, judge, func() {})
	if searchRequestCount.Load() == 0 {
		t.Error("a search whose wait showed it nothing did not read for itself")
	}
}

// A search's context, which tells the test that the search has come to wait for another's read: that is the first time
// it asks for the context's end.
type rgEvsSearchTestContext struct {
	context.Context
	waits func()
}

func (self *rgEvsSearchTestContext) Done() <-chan struct{} {
	self.waits()
	return self.Context.Done()
}
