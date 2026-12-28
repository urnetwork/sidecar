//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// search_admission.go's tests: what a call may not name is in no count it reads, so a query tells it nothing of a
// document it may not see (QD-673, QD-1696): mail while the person's switch is off, a path the guard refuses, indexed or
// scanned, and a version a held view leaves out, of search and of search_agents.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The hits a result counts and withholds.
func testCountedHits(counts SearchToolCounts) int {
	return counts.Confirmed + counts.Possible + counts.Near + counts.Masked + counts.UntrustedWithheld
}

// Mail's hits are in no count while the switch is off, at any page size, and are counted while it is on.
func TestSearchCountsNoMailWhileMailIsOff(t *testing.T) {
	search := newTestSignInSearch(t, false)
	for _, limit := range []int{0, 1} {
		on, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: NewId()}, &SearchToolArgs{Query: "lisbon", Limit: limit})
		if err != nil || len(on.Hits) == 0 || testCountedHits(on.Counts) == 0 {
			t.Fatalf("limit %d with mail on: %+v %v", limit, on, err)
		}
		off, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: NewId(), ExcludeMail: true}, &SearchToolArgs{Query: "lisbon", Limit: limit})
		if err != nil {
			t.Fatal(err)
		}
		absent, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: NewId(), ExcludeMail: true}, &SearchToolArgs{Query: "reykjavik", Limit: limit})
		if err != nil {
			t.Fatal(err)
		}
		if len(off.Hits) != 0 || off.Counts != absent.Counts || off.Status.Complete != absent.Status.Complete || testCountedHits(off.Counts) != 0 {
			t.Fatalf("limit %d with mail off: %+v %+v, and for a word no message holds %+v %+v", limit, off.Counts, off.Status, absent.Counts, absent.Status)
		}
	}
}

// A path the guard refuses and a version a held view leaves out are in no count, whether the index or a scan of what
// this host holds found them, and the hit beside them is as before.
func TestSearchCountsNothingTheGuardRefuses(t *testing.T) {
	indexed := newTestEngineWorld(t, nil,
		testEngineDocument(t, "doc", 1, 1, "notes/harbor-a.md", "harbor lights"),
		testEngineDocument(t, "doc", 2, 1, "vault/harbor-b.md", "harbor plans"),
	)
	scanned, _ := newTestNamedRefScan(t)
	for _, test := range []struct {
		name  string
		world *testEngineWorld
		args  *SearchToolArgs
	}{
		{name: "index", world: indexed, args: &SearchToolArgs{Query: "harbor"}},
		{name: "scan", world: scanned, args: &SearchToolArgs{Query: "harbor", Repos: []string{"id:" + scanned.sync.repoId.String()}, Ref: "draft"}},
	} {
		tools := testSearchTools(t, test.world)
		refused := func(path string) bool { return strings.HasSuffix(path, "harbor-b.md") }
		for _, env := range []*SearchToolEnv{
			{Session: NewId()},
			{Session: NewId(), Admit: func(repoId Id, path string) bool { return !refused(path) }},
			{Session: NewId(), Visible: func(ctx context.Context, hit *SearchHitRef) bool {
				return hit.Version == 1 && hit.DocKey != ([indexIdByteCount]byte{}) && !refused(hit.Path)
			}},
		} {
			want := 2
			if env.Admit != nil || env.Visible != nil {
				want = 1
			}
			result, err := tools.Search(t.Context(), env, test.args)
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			if len(result.Hits) != want || result.Counts.Confirmed+result.Counts.Possible != want || testCountedHits(result.Counts) != want {
				t.Fatalf("%s, %d wanted: %d hits, counts %+v", test.name, want, len(result.Hits), result.Counts)
			}
		}
	}
}

// search_agents leaves out what a held view leaves out, as search does: no group, no hit to open and no count.
func TestSearchAgentsShowNothingAHeldViewLeavesOut(t *testing.T) {
	world := newTestAgentsWorld(t)
	tools := testSearchTools(t, world)
	args := &SearchAgentsToolArgs{Task: "limiter", Since: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)}
	open, err := tools.Agents(t.Context(), &SearchToolEnv{Session: NewId()}, args)
	if err != nil || len(open.Groups) == 0 || testCountedHits(open.Counts) == 0 {
		t.Fatalf("with nothing held: %+v %v", open, err)
	}
	held, err := tools.Agents(t.Context(), &SearchToolEnv{
		Session: NewId(), Visible: func(ctx context.Context, hit *SearchHitRef) bool { return hit.DocKind == int(IndexDocFile) },
	}, args)
	if err != nil || len(held.Groups) != 0 || testCountedHits(held.Counts) != 0 {
		t.Fatalf("under a held view: %+v %v", held, err)
	}
}

// A held view that has not answered of a hit when a page's time, or its call, ends has refused nothing: the search gives
// the hit on that page or a later one, and counts it, whether the index or a scan found it. A host that holds hits back
// counts on each page the hits it shows there, and calls a search whole only where an index held all of its breadth
// (searchVisible), so a scan's pages end with no cursor and are not complete.
func TestSearchGivesAHitItsPageEndedAskingAbout(t *testing.T) {
	indexed := newTestEngineWorld(t, nil,
		testEngineDocument(t, "doc", 1, 1, "notes/harbor-a.md", "harbor lights"),
		testEngineDocument(t, "doc", 2, 1, "notes/harbor-b.md", "harbor plans"),
	)
	scanned, _ := newTestNamedRefScan(t)
	for _, test := range []struct {
		name     string
		world    *testEngineWorld
		args     SearchToolArgs
		endsCall bool
		whole    bool
	}{
		{name: "index, the page ends", world: indexed, args: SearchToolArgs{Query: "harbor"}, whole: true},
		{name: "index, the call ends", world: indexed, args: SearchToolArgs{Query: "harbor"}, endsCall: true, whole: true},
		{name: "scan, the page ends", world: scanned, args: SearchToolArgs{Query: "harbor", Repos: []string{"id:" + scanned.sync.repoId.String()}, Ref: "draft"}},
		{name: "scan, the call ends", world: scanned, args: SearchToolArgs{Query: "harbor", Repos: []string{"id:" + scanned.sync.repoId.String()}, Ref: "draft"}, endsCall: true},
	} {
		tools := testSearchTools(t, test.world)
		callCtx, endCall := context.WithCancel(t.Context())
		defer endCall()
		asked := 0
		env := &SearchToolEnv{Session: NewId(), Visible: func(ctx context.Context, hit *SearchHitRef) bool {
			asked += 1
			switch {
			case asked == 1 && test.endsCall:
				endCall()
			case asked == 1:
				test.world.sync.cache.clock.advance(test.world.engine.args.Settings.PageCpu)
			}
			// a view that is read answers nothing once its time is over
			return ctx.Err() == nil
		}}
		documents := map[string]bool{}
		args, ctx := test.args, callCtx
		var last *SearchToolResult
		counted := 0
		for range 8 {
			result, err := tools.Search(ctx, env, &args)
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			for _, hit := range result.Hits {
				documents[hit.Doc.Key] = true
			}
			counted += result.Counts.Confirmed + result.Counts.Possible
			if last = result; result.Status.NextCursor == "" {
				break
			}
			args, ctx = SearchToolArgs{Cursor: result.Status.NextCursor}, t.Context()
		}
		if len(documents) != 2 || last.Status.NextCursor != "" || last.Status.Complete != test.whole || counted != 2 {
			t.Errorf("%s: the hits %v, %d counted, the last page %+v, %+v", test.name, documents, counted, last.Counts, last.Status)
		}
	}
}

// A version past what the scope may search is counted masked, and one that a held view leaves out is in that count no
// more than in any other: it would tell the caller that a document it may not see holds the query.
func TestSearchCountsNoMaskedVersionAHeldViewLeavesOut(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/older.md", "Harbor survey\nthe older pass"))
	world.sync.head.at = world.sync.head.at.Add(10 * 24 * time.Hour)
	world.sync.head.push(t, evsTestId("writer"), testEngineDocument(t, "doc", 2, 1, "notes/newer.md", "Harbor survey\nthe newer pass"))
	world.sync.round(t)
	times := map[string]time.Time{}
	hits, _ := world.all(t, &SearchRequest{Text: "survey"})
	for _, hit := range hits {
		times[hit.Path] = hit.Time
	}
	world.scope.repos[0].SearchableAge = testSearchableAgeBetween(world.sync.cache.clock.Now(), times["notes/older.md"], times["notes/newer.md"])
	tools := testSearchTools(t, world)
	for _, test := range []struct {
		visible func(ctx context.Context, hit *SearchHitRef) bool
		masked  int
	}{
		{masked: 1},
		{visible: func(ctx context.Context, hit *SearchHitRef) bool { return hit.Path != "notes/older.md" }},
	} {
		result, err := tools.Search(t.Context(), &SearchToolEnv{Session: NewId(), Visible: test.visible}, &SearchToolArgs{Query: "survey"})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Hits) != 1 || result.Counts.Masked != test.masked {
			t.Fatalf("%d hits, counts %+v, want %d masked", len(result.Hits), result.Counts, test.masked)
		}
	}
}

// "search more" matches each shard as it lands, past what the search opened with, and counts no document there either
// that the caller may not learn of.
func TestSearchMoreCountsNothingTheGuardRefuses(t *testing.T) {
	world := newTestSyncWorld(t, false)
	world.head.push(t, evsTestId("writer"), testEngineDocument(t, "doc", 1, 1, "notes/new.md", "harbor today"))
	testWriteTextAll(t, world, 3, func(n int, index int) string { return fmt.Sprintf("harbor %d of shard %d", index, n) })
	world.round(t)
	scope := &testSearchScope{repos: []*SearchScopeRepo{{RepoId: world.repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Readable: true,
		Refs: []*SearchScopeRef{{RefId: world.refId, Default: true}}}}}
	policy := testNewSearchPolicy(t, world.cache.settings, nil, world.cache.clock, &SearchConditions{DaemonHost: true})
	engine, err := NewSearchEngine(&SearchEngineArgs{Settings: world.cache.settings, Cache: world.cache.cache, Sync: world.sync, Policy: policy,
		Scope: scope, Gkm: &evsTestReadGkm{newest: 1}, Clock: world.cache.clock})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	stream, _, err := engine.open(t.Context(), NewId(), &SearchRequest{Text: "harbor", Scope: SearchAll})
	if err != nil {
		t.Fatal(err)
	}
	stream.setAdmission(newSearchView(false, func(repoId Id, path string) bool { return !strings.HasPrefix(path, "old/") }, nil))
	paths := []string{}
	var progress SearchProgress
	for done, pages := false, 0; !done; pages += 1 {
		var page []SearchHit
		if page, progress, done, err = stream.nextReporting(t.Context(), nil); err != nil || pages == 1000 {
			t.Fatalf("page %d: %v", pages, err)
		}
		for _, hit := range page {
			paths = append(paths, hit.Path)
		}
	}
	counts := progress.Counts
	if !slices.Equal(paths, []string{"notes/new.md"}) || progress.FetchedBytes == 0 || counts.Confirmed+counts.Possible+counts.Near+counts.Masked != 1 {
		t.Fatalf("the search finds %q, counts %+v, %d bytes fetched", paths, counts, progress.FetchedBytes)
	}
}

// A host is asked about a hit, before it counts, by the ref that the session's cursor keeps of it once it is returned:
// one that lacked a field, as whether the path is cut, could be let in as another document than the one given.
func TestSearchAsksOfAHitByTheRefItsCursorKeeps(t *testing.T) {
	repoId, refId := NewId(), NewId()
	asked := []SearchHitRef{}
	stream := &searchEngineStream{callCtx: t.Context(), refNames: map[[2]Id]string{{repoId, refId}: "draft"}}
	stream.setAdmission(newSearchView(false, nil, func(ctx context.Context, ref *SearchHitRef) bool {
		asked = append(asked, *ref)
		return true
	}))
	want := []SearchHitRef{}
	for _, flags := range []uint64{0, indexRowInexact} {
		hit := &searchRankedHit{repoId: repoId, refId: refId, key: versionTestKey("doc", 1), version: 7,
			row: &indexRow{docKind: indexDocFile, flags: flags, locator: "notes/harbor.md"}}
		if admitted, err := stream.admitsHit(hit); err != nil || !admitted {
			t.Fatalf("flags %d: %t, %v", flags, admitted, err)
		}
		// as a page gives it (searchEngineStream.nextReporting)
		given := searchHitOf(hit)
		given.refName = "draft"
		want = append(want, searchHitRefOf(&given))
	}
	if !slices.Equal(asked, want) || want[0].inexact || !want[1].inexact || want[0].Path != "notes/harbor.md" || want[0].DocKind != int(IndexDocFile) {
		t.Fatalf("asked of %+v, want %+v", asked, want)
	}
}
