//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// web_search at the device's limits (websearch_tool.go's limits row; DESIGN-THIRD-PASS §53.6, R-MANY-4): what a search
// refused there leaves of its run's and its agent's counts, and what a run tainted as its search waited is held to.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The world's searcher behind a pace of one search an hour, and windows, one place each search takes.
type testWebSearchPacedSearcher struct {
	*testWebSearchSearcher
	clock   *harnessTestClock
	pace    *DeviceLimit
	windows *DeviceLimit
}

// See webSearchTurns.
func (self *testWebSearchPacedSearcher) Turn(ctx context.Context) error {
	call, _ := deviceCallOf(ctx, &DeviceCallArgs{Clock: self.clock})
	place, err := self.pace.Take(ctx, call)
	if err != nil {
		return webSearchLimitRefusal(err)
	}
	call.tookTurn(place)
	return nil
}

func (self *testWebSearchPacedSearcher) Search(ctx context.Context, query *WebSearchQuery) (*WebSearchAnswer, error) {
	call, _ := deviceCallOf(ctx, &DeviceCallArgs{Clock: self.clock})
	place, err := self.windows.takeWindow(ctx, call)
	if err != nil {
		return nil, webSearchLimitRefusal(err)
	}
	defer place.GiveBack()
	return self.testWebSearchSearcher.Search(ctx, query)
}

func newTestWebSearchPacedWorld(t *testing.T) (*testWebSearchToolWorld, *testWebSearchPacedSearcher) {
	t.Helper()
	world := newTestWebSearchToolWorld(t)
	clock := newHarnessTestClock()
	paced := &testWebSearchPacedSearcher{testWebSearchSearcher: world.searcher, clock: clock,
		pace:    NewDeviceLimit(&DeviceLimitArgs{On: "test searches", MaxCount: 1, Window: time.Hour, Clock: clock}),
		windows: NewDeviceLimit(&DeviceLimitArgs{On: "test windows", MaxCount: 1, Clock: clock})}
	tool, err := NewWebSearchTool(&WebSearchToolArgs{Searcher: paced, Policy: world.policy, Network: world.network,
		Disclosures: world.disclosures, RunUrls: world.runUrls, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	world.tool = tool
	return world, paced
}

// The searches counted for the world's run, and the turns taken at the pace.
func (self *testWebSearchPacedSearcher) counts(world *testWebSearchToolWorld) (int, int) {
	runCount := func() int {
		world.tool.stateLock.Lock()
		defer world.tool.stateLock.Unlock()
		if count := world.tool.runCounts[world.run.Id()]; count != nil {
			return count.count
		}
		return 0
	}()
	self.pace.stateLock.Lock()
	defer self.pace.stateLock.Unlock()
	return runCount, len(self.pace.places)
}

// Starts one search, waiting until it waits at limit.
func (self *testWebSearchToolWorld) startAt(limit *DeviceLimit, args string) chan error {
	answered := make(chan error, 1)
	go func() {
		_, err := self.execute(args)
		answered <- err
	}()
	awaitDeviceWaiters(self.t, limit, 1)
	return answered
}

// A search refused at the device's pace, or for want of a window, counts against neither its run nor its agent, and
// leaves the pace its place.
func TestWebSearchRefusedAtTheDeviceCountsNothing(t *testing.T) {
	world, paced := newTestWebSearchPacedWorld(t)
	half := world.tool.settings.AnswerTimeout / 2
	held, err := paced.windows.Take(t.Context(), &DeviceCall{Until: paced.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	answered := world.startAt(paced.windows, testWebSearchToolArgs)
	if runCount, turnCount := paced.counts(world); runCount != 1 || turnCount != 1 {
		t.Fatalf("on its way: %d for the run, %d at the pace", runCount, turnCount)
	}
	paced.clock.Advance(half)
	refused := func(answered chan error, what string) {
		t.Helper()
		refusal := (*WebSearchError)(nil)
		if err := <-answered; !errors.As(err, &refusal) || refusal.Code != WebSearchCodeRateLimited || refusal.RetryAfter <= 0 {
			t.Fatalf("a search with no %s: %v", what, err)
		}
	}
	refused(answered, "window")
	if runCount, turnCount := paced.counts(world); runCount != 0 || turnCount != 0 {
		t.Errorf("with no window: %d for the run, %d at the pace", runCount, turnCount)
	}
	held.GiveBack()
	if _, err := world.execute(testWebSearchToolArgs); err != nil {
		t.Fatal(err)
	}
	answered = world.startAt(paced.pace, testWebSearchToolArgs)
	paced.clock.Advance(half)
	refused(answered, "place in the pace")
	if runCount, turnCount := paced.counts(world); runCount != 1 || turnCount != 1 {
		t.Errorf("past the pace: %d for the run, %d at the pace, not the one that went", runCount, turnCount)
	}
}

// A run tainted while its search waited is held to the tainted rule as it goes: a query that names a host the run may
// not fetch is refused, nothing leaves, and nothing counts.
func TestWebSearchTaintedAsItWaits(t *testing.T) {
	world, paced := newTestWebSearchPacedWorld(t)
	held, err := paced.pace.Take(t.Context(), &DeviceCall{Until: paced.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	answered := world.startAt(paced.pace, `{"objective":"synthetic objective","queries":["https://unlisted.example/a"]}`)
	if err := world.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	held.GiveBack()
	if err := <-answered; WebSearchErrorCode(err) != WebSearchCodeUnlistedUrl {
		t.Fatalf("a tainted run's search for a host it may not fetch: %v", err)
	}
	if runCount, turnCount := paced.counts(world); runCount != 0 || turnCount != 0 || paced.count() != 0 {
		t.Errorf("%d for the run, %d at the pace, %d searches left", runCount, turnCount, paced.count())
	}
}
