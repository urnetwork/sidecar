//go:build !ios_extension

// The slots a search holds (search_limits.go; DESIGN-THIRD-PASS §53.6, finding D4): a call gives its daemon slot up while
// it waits for the network and takes one again, in turn, before it works on. The slots are counted, and every wait on
// another goroutine is for a state of the engine's.

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"testing"
	"time"
)

// Takes every free daemon slot, and answers how many, with what gives them back one at a time.
func testTakeSearchSlots(limits *searchLimits) (int, func()) {
	count := 0
	for {
		select {
		case limits.daemon <- struct{}{}:
			count += 1
		default:
			return count, func() { <-limits.daemon }
		}
	}
}

// Waits until reached answers true.
func awaitSearchState(t *testing.T, what string, reached func() bool) {
	t.Helper()
	deadline := time.After(ScaledForTest(10 * time.Second))
	for !reached() {
		select {
		case <-deadline:
			t.Fatal(what)
		default:
			runtime.Gosched()
		}
	}
}

// A page that waits for "search more"'s download holds no daemon slot, so as many local searches run as without it. The
// shard that lands is searched once a slot is free, and its hit given then.
func TestSearchPageWaitingOnDownloadHoldsNoSlot(t *testing.T) {
	world := newTestEngineMoreWorld(t, 6, testLanternText)
	world.source.hold(0)
	stream, err := world.engine.Search(t.Context(), &SearchRequest{Text: "lantern", Scope: SearchAll})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	answered := make(chan []SearchHit, 1)
	go func() {
		page, _, _, err := stream.Next()
		if err != nil {
			t.Error(err)
		}
		answered <- page
	}()
	more := world.engine.openStreams()[0].more
	awaitSearchState(t, "the page never waited on the download", func() bool {
		idle, _ := more.idle()
		return idle
	})
	limits := world.engine.limits
	count, give := testTakeSearchSlots(limits)
	if count != cap(limits.daemon) {
		t.Fatalf("%d of %d slots free while a page waits on the network", count, cap(limits.daemon))
	}
	world.source.free()
	awaitSearchState(t, "the download never ended", func() bool {
		state, _ := more.state()
		return !state.running
	})
	select {
	case page := <-answered:
		t.Fatalf("a page searched %v with every slot taken", testHitPathsInOrder(page))
	default:
	}
	give()
	if page := <-answered; !slices.Equal(testHitPathsInOrder(page), []string{"old/5/0.md", "old/2/0.md", "old/0/0.md"}) {
		t.Fatalf("the page gave %v", testHitPathsInOrder(page))
	}
	awaitSearchState(t, "the page kept its slot", func() bool { return len(limits.daemon) == count-1 })
}

// A search that waits for the sync of a log it opens holds no daemon slot as it waits, and has one again once the wait
// ends.
func TestSearchWaitingForSyncHoldsNoSlot(t *testing.T) {
	world := newTestEngineWorld(t, func(settings *SidecarSearchSettings) { settings.DaemonSearchCount = 1 },
		testEngineDocument(t, "doc", 1, 1, "notes/a.md", "harbor a"))
	limits := world.engine.limits
	held := []int{}
	world.engine.args.Scope = &testSyncWaitScope{SearchScopeSource: world.scope, asked: func(ctx context.Context) {
		held = append(held, len(limits.daemon))
		_, release := searchSyncWaitOf(ctx).bound(ctx)
		held = append(held, len(limits.daemon))
		release()
		held = append(held, len(limits.daemon))
	}}
	if _, _, err := world.engine.SearchIn(t.Context(), evsTestId("session"), &SearchRequest{Text: "harbor"}); err != nil {
		t.Fatal(err)
	}
	if held = append(held, len(limits.daemon)); !slices.Equal(held, []int{1, 0, 1, 0}) {
		t.Fatalf("slots held at work, waiting, back at work and after: %v", held)
	}
}

// A search whose time ends as it waits to work on answers busy, and gives back what it holds and no more.
func TestSearchEndsWaitingToWorkOn(t *testing.T) {
	world := newTestEngineWorld(t, func(settings *SidecarSearchSettings) { settings.DaemonSearchCount = 1 },
		testEngineDocument(t, "doc", 1, 1, "notes/a.md", "harbor a"))
	limits := world.engine.limits
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	session := evsTestId("session")
	world.engine.args.Scope = &testSyncWaitScope{SearchScopeSource: world.scope, asked: func(searchCtx context.Context) {
		_, release := searchSyncWaitOf(searchCtx).bound(searchCtx)
		limits.daemon <- struct{}{}
		cancel()
		release()
	}}
	if _, _, err := world.engine.SearchIn(ctx, session, &SearchRequest{Text: "harbor"}); !errors.Is(err, ErrSearchBusy) {
		t.Fatalf("a search that got no slot back: %v", err)
	}
	if len(limits.daemon) != 1 || len(limits.sessionOf(session).slots) != 0 {
		t.Fatalf("%d daemon slots and %d of the session's held", len(limits.daemon), len(limits.sessionOf(session).slots))
	}
	<-limits.daemon
}

// A call in the middle of a wait works on in the order the calls asked for a slot.
func TestSearchAdmissionTakesTurns(t *testing.T) {
	limits := newSearchLimits(&SidecarSearchSettings{DaemonSearchCount: 1, SessionSearchCount: 1}, newTestConfigClock())
	first, err := limits.admit(t.Context(), NewId(), false)
	if err != nil {
		t.Fatal(err)
	}
	first.yield()
	second, err := limits.admit(t.Context(), NewId(), false)
	if err != nil {
		t.Fatalf("another search beside one that waits: %v", err)
	}
	held := make(chan error, 1)
	go func() { held <- first.hold(t.Context()) }()
	select {
	case err := <-held:
		t.Fatalf("two searches work in one slot: %v", err)
	default:
	}
	second.release()
	if err := <-held; err != nil || !first.held {
		t.Fatalf("back at work: %v", err)
	}
	first.release()
	if len(limits.daemon) != 0 {
		t.Errorf("%d slots held after both ended", len(limits.daemon))
	}
}
