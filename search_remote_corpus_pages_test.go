//go:build !sidecar_http && !ios_extension

package sidecar

// A page of a remote search costs no more for how far down its person has paged (DESIGN-DETAILS 7.2.5's step 7): all's
// shards are read a step at a time within the page's budget, and what a search finds and its order are those of a search
// that reads all of them in one page.

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A CPU meter that moves with each reading: this system's clock may stand for milliseconds.
type testMeterClock struct {
	RealClock
	nanos atomic.Int64
}

func (self *testMeterClock) Now() time.Time {
	return time.Unix(0, self.nanos.Add(1))
}

// Opens a view of a repo with one new document and shardCount shards of all, each with one document that matches, served
// from text or from the index, and gives pages whose budget is spent by their first step.
func newTestRemoteArchiveView(t *testing.T, shardCount int, text bool) (view *searchEngineRemoteView, tight func() *SidecarRemotePage) {
	t.Helper()
	world := newTestSyncWorld(t, false)
	world.head.push(t, evsTestId("writer"), testEngineDocument(t, "doc", 1, 1, "notes/new.md", "harbor today"))
	testWriteTextAll(t, world, shardCount, func(n int, index int) string {
		if index == 0 {
			return fmt.Sprintf("harbor of shard %d", n)
		}
		return fmt.Sprintf("garden of shard %d", n)
	})
	world.round(t)
	engineWorld := newTestEngineWorldOver(t, world)
	// the indexer holds all, as a search of its own that reads more leaves it
	if held, _ := engineWorld.all(t, &SearchRequest{Text: "harbor", Scope: SearchAll}); len(held) != 1+shardCount {
		t.Fatalf("the indexer's own search found %v", testHitPaths(held))
	}
	var textPin func(repoId Id, refId Id) (SearchSyncPin, uint32, bool)
	want := protocol.SearchServed_SERVED_INDEX
	if text {
		textPin = func(repoId Id, refId Id) (SearchSyncPin, uint32, bool) { return SearchSyncPin{Version: 1}, 0, true }
		want = protocol.SearchServed_SERVED_TEXT
	}
	corpus := newSearchEngineRemoteCorpus(engineWorld.engine, textPin)
	opened, rows, err := corpus.Open(t.Context(), &searchRemoteQuery{text: "harbor", scopeAll: true}, []searchRemoteRefAsk{{repoId: world.repoId}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(opened.Close)
	if len(rows) != 1 || rows[0].served != want {
		t.Fatalf("the repo's row: %+v", rows)
	}
	settings := DefaultSidecarSettings().Search
	settings.PageCpu = time.Nanosecond
	budget, err := newSidecarRemoteBudget(settings, nil, &testMeterClock{})
	if err != nil {
		t.Fatal(err)
	}
	return opened.(*searchEngineRemoteView), func() *SidecarRemotePage {
		admission, err := budget.Admit(t.Context(), NewId())
		if err != nil {
			t.Fatal(err)
		}
		defer admission.Release()
		return admission.Page()
	}
}

// Repos served from the index: a page without room for the next shard ends there, and the next one goes on.
func TestSearchRemoteTailReadsItsArchiveOverPages(t *testing.T) {
	const shardCount = 3
	read := func(tight bool) (locators []string, pageCount int) {
		view, page := newTestRemoteArchiveView(t, shardCount, false)
		for range 10 * shardCount {
			var meter *SidecarRemotePage
			if tight {
				meter = page()
			}
			left := len(view.tailShards)
			hits, done, err := view.Tail(t.Context(), 20, meter)
			if err != nil {
				t.Fatal(err)
			}
			if tight && 0 < left && len(view.tailShards) < left-1 {
				t.Fatalf("a page read %d shards", left-len(view.tailShards))
			}
			pageCount += 1
			for _, hit := range hits {
				locators = append(locators, hit.GetLocator())
			}
			if done {
				return locators, pageCount
			}
		}
		t.Fatal("the view's tail never ended")
		return nil, 0
	}
	whole, pageCount := read(false)
	if want := []string{"notes/new.md", "old/2/0.md", "old/1/0.md", "old/0/0.md"}; pageCount != 1 || !slices.Equal(whole, want) {
		t.Fatalf("one page read %v in %d", whole, pageCount)
	}
	if paged, count := read(true); count < shardCount || !slices.Equal(paged, whole) {
		t.Fatalf("%d pages read %v, want %v", count, paged, whole)
	}
}

// Repos served from text: a page without room for the next shard gives the candidates newer than any row of it, and
// claims no older span.
func TestSearchRemoteCandidatesStopBeforeAnUnreadShard(t *testing.T) {
	const shardCount = 3
	read := func(tight bool) (places []searchWatermark, pageCount int) {
		view, page := newTestRemoteArchiveView(t, shardCount, true)
		watermark := searchWatermark{}
		claimedMs := int64(0)
		for range 10 * shardCount {
			var meter *SidecarRemotePage
			if tight {
				meter = page()
			}
			candidates, after, tooBroad, err := view.CandidatesAfter(t.Context(), watermark, 20, meter)
			if err != nil || tooBroad {
				t.Fatalf("too broad %v, %v", tooBroad, err)
			}
			pageCount += 1
			for _, candidate := range candidates {
				if claimedMs != 0 && claimedMs < candidate.place.timeMs {
					t.Fatalf("a candidate of %d came after the page that claimed all newer than %d", candidate.place.timeMs, claimedMs)
				}
				places = append(places, candidate.place)
				watermark = candidate.place
			}
			if after == nil {
				return places, pageCount
			}
			if !after.unread || after.handle != nil {
				t.Fatalf("the page stopped at %+v", after)
			}
			claimedMs = after.place.timeMs
		}
		t.Fatal("the view's candidates never ended")
		return nil, 0
	}
	whole, pageCount := read(false)
	if pageCount != 1 || len(whole) != 1+shardCount || !slices.IsSortedFunc(whole, func(a searchWatermark, b searchWatermark) int {
		if searchWatermarkBefore(a, b) {
			return -1
		}
		return 1
	}) {
		t.Fatalf("one page read %v in %d", whole, pageCount)
	}
	if paged, count := read(true); count < shardCount || !slices.Equal(paged, whole) {
		t.Fatalf("%d pages read %v, want %v", count, paged, whole)
	}
}
