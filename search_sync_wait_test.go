//go:build !ios_extension

// search_sync_wait.go: the wait a search carries in its context, its one limit across every wait, and the engine giving
// each new search one.

package sidecar

import (
	"context"
	"testing"
	"time"
)

// Waits for the clock to arm a wait, and answers how long it is. Fails the test where answered comes first, so nothing
// waited.
func testSyncWaitArms[T any](t *testing.T, clock *testConfigClock, answered <-chan T) time.Duration {
	t.Helper()
	select {
	case armed := <-clock.armed:
		return armed
	case <-answered:
		t.Fatal("answered without waiting for the sync")
		return 0
	}
}

// What answered gives. Real time bounds only the failure, where it gives nothing.
func testSyncWaitAnswer[T any](t *testing.T, answered <-chan T) T {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(time.Minute))
	defer cancel()
	select {
	case answer := <-answered:
		return answer
	case <-ctx.Done():
		t.Fatal("no answer")
		panic("t.Fatal returned")
	}
}

// The wait the test clock armed, failing the test where it armed none.
func testSyncWaitArmed(t *testing.T, clock *testConfigClock) time.Duration {
	t.Helper()
	select {
	case armed := <-clock.armed:
		return armed
	default:
		t.Fatal("no wait was armed")
		return 0
	}
}

// A scope source that shows each context it is asked in, before it answers.
type testSyncWaitScope struct {
	SearchScopeSource
	asked func(ctx context.Context)
}

func (self *testSyncWaitScope) Repos(ctx context.Context) ([]*SearchScopeRepo, error) {
	self.asked(ctx)
	return self.SearchScopeSource.Repos(ctx)
}

// Keeps the wait each context the world's scope is asked in carries, nil for none.
func testSyncWaits(world *testEngineWorld) *[]*searchSyncWait {
	waits := []*searchSyncWait{}
	world.engine.args.Scope = &testSyncWaitScope{SearchScopeSource: world.scope, asked: func(ctx context.Context) {
		waits = append(waits, searchSyncWaitOf(ctx))
	}}
	return &waits
}

// A context carries one search's wait: the first given stays, another search's is another, and a shared one is the same
// one. A context given none carries none.
func TestSearchSyncWaitIsCarriedInTheContext(t *testing.T) {
	clock := newTestConfigClock()
	if searchSyncWaitOf(t.Context()) != nil || searchSyncWaitOf(shareSearchSyncWait(context.Background(), t.Context())) != nil {
		t.Fatal("a context given no wait carries one")
	}
	ctx := withSearchSyncWait(t.Context(), clock, 2*time.Second)
	wait := searchSyncWaitOf(ctx)
	if wait == nil || wait.remaining() != 2*time.Second {
		t.Fatalf("the wait given: %+v", wait)
	}
	if again := searchSyncWaitOf(withSearchSyncWait(ctx, clock, time.Second)); again != wait {
		t.Fatal("a search that carried a wait was given another")
	}
	if other := searchSyncWaitOf(withSearchSyncWait(t.Context(), clock, 2*time.Second)); other == wait {
		t.Fatal("two searches share one wait")
	}
	if shared := searchSyncWaitOf(shareSearchSyncWait(context.Background(), ctx)); shared != wait {
		t.Fatal("a shared wait is another")
	}
}

// One limit covers all of a search's waits: each takes what it used, and the last ends once nothing is left. After that
// a wait ends at once, with no timer.
func TestSearchSyncWaitLimitsTheWholeSearch(t *testing.T) {
	clock := newTestConfigClock()
	ctx := withSearchSyncWait(t.Context(), clock, 2*time.Second)
	wait := searchSyncWaitOf(ctx)
	first, release := wait.bound(ctx)
	if armed := testSyncWaitArmed(t, clock); armed != 2*time.Second {
		t.Fatalf("the first wait is bounded by %s", armed)
	}
	clock.Advance(500 * time.Millisecond)
	release()
	if first.Err() == nil || wait.remaining() != 1500*time.Millisecond {
		t.Fatalf("after a wait of 500 ms: ended %v, left %s", first.Err(), wait.remaining())
	}
	second, release := wait.bound(ctx)
	if armed := testSyncWaitArmed(t, clock); armed != 1500*time.Millisecond {
		t.Fatalf("the second wait is bounded by %s", armed)
	}
	clock.Advance(1500 * time.Millisecond)
	testSyncWaitAnswer(t, second.Done())
	if ctx.Err() != nil {
		t.Fatal("a spent wait ended the search's own context")
	}
	release()
	if wait.remaining() != 0 {
		t.Fatalf("a spent wait leaves %s", wait.remaining())
	}
	third, release := wait.bound(ctx)
	defer release()
	if third.Err() == nil || len(clock.armed) != 0 {
		t.Fatalf("a wait of nothing left: ended %v, %d armed", third.Err(), len(clock.armed))
	}
}

// A limit that is not positive waits for no sync, and the search's own context ends a wait with time left.
func TestSearchSyncWaitOfNothingAndOfAnEndedSearch(t *testing.T) {
	clock := newTestConfigClock()
	for _, limit := range []time.Duration{0, -time.Second} {
		ctx := withSearchSyncWait(t.Context(), clock, limit)
		ended, release := searchSyncWaitOf(ctx).bound(ctx)
		release()
		if ended.Err() == nil || len(clock.armed) != 0 {
			t.Fatalf("a limit of %s: ended %v, %d armed", limit, ended.Err(), len(clock.armed))
		}
	}
	ctx, end := context.WithCancel(t.Context())
	ctx = withSearchSyncWait(ctx, clock, 2*time.Second)
	waiting, release := searchSyncWaitOf(ctx).bound(ctx)
	defer release()
	end()
	testSyncWaitAnswer(t, waiting.Done())
}

// The engine gives each new search a wait of its own, as long as its setting says, and keeps the one its caller gave. A
// status carries none, nor does a background window's refresh of the scope.
func TestSearchEngineGivesEachSearchOneSyncWait(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/harbor.md", "harbor lights"))
	waits := testSyncWaits(world)
	for range 2 {
		world.all(t, &SearchRequest{Text: "harbor"})
	}
	limit := DefaultSidecarSettings().Search.RecordSyncWaitTimeout
	if len(*waits) != 2 || (*waits)[0] == nil || (*waits)[1] == nil || (*waits)[0] == (*waits)[1] || (*waits)[0].remaining() != limit {
		t.Fatalf("the waits of two searches: %+v, want two of %s", *waits, limit)
	}
	given := withSearchSyncWait(t.Context(), world.sync.cache.clock, time.Millisecond)
	stream, err := world.engine.Search(given, &SearchRequest{Text: "harbor"})
	if err != nil {
		t.Fatal(err)
	}
	stream.Close()
	if (*waits)[2] != searchSyncWaitOf(given) {
		t.Fatal("a search replaced the wait its caller gave")
	}
	if _, err := world.engine.Status(nil); err != nil {
		t.Fatal(err)
	}
	if err := world.engine.refreshScope(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if len(*waits) != 5 || (*waits)[3] != nil || (*waits)[4] != nil {
		t.Fatalf("a status and a refresh carried waits %+v", (*waits)[3:])
	}
}
