//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// search_sync_wait.go's callers: a tool call's wait for syncs is no longer than its own wait_ms, and comes out of it; the
// networks of a search across networks open under one wait; a remote search and the search of the cache it opens draw on
// one; and a search served for another device carries none.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// The waits the clock has armed since this was last asked.
func testSyncWaitTimers(clock *testConfigClock) []time.Duration {
	armed := []time.Duration{}
	for {
		select {
		case timeout := <-clock.armed:
			armed = append(armed, timeout)
		default:
			return armed
		}
	}
}

// A search and a search_agents call carry a wait of the setting or of wait_ms, whichever is less. What the open takes
// comes out of the call's wait, and a call whose wait it used up still answers its first page.
func TestSearchToolsSyncWaitComesOutOfTheCallsWait(t *testing.T) {
	for _, test := range []struct {
		waitMs int
		// what the open takes
		opens time.Duration
		// the wait for syncs the call carries, and the timer that ends its pages, none where it has nothing left
		carried time.Duration
		pages   []time.Duration
	}{
		{waitMs: 25000, carried: 2 * time.Second, pages: []time.Duration{25 * time.Second}},
		{waitMs: 500, opens: 300 * time.Millisecond, carried: 500 * time.Millisecond, pages: []time.Duration{200 * time.Millisecond}},
		{waitMs: 500, opens: 500 * time.Millisecond, carried: 500 * time.Millisecond, pages: []time.Duration{}},
		{waitMs: 0, pages: []time.Duration{}},
	} {
		for _, agents := range []bool{false, true} {
			world := newTestEngineWorld(t, nil,
				testAgentsDocument(t, "note", 1, "note", evsTestId("dana laptop"), "scraper", "harbor limiter", time.Time{}, false))
			clock := newTestConfigClock()
			world.engine.clock = clock
			var carried *searchSyncWait
			world.engine.args.Scope = &testSyncWaitScope{SearchScopeSource: world.scope, asked: func(ctx context.Context) {
				carried = searchSyncWaitOf(ctx)
				clock.Advance(test.opens)
			}}
			tools, env := testSearchTools(t, world), &SearchToolEnv{Session: evsTestId("session")}
			var err error
			if agents {
				_, err = tools.Agents(t.Context(), env, &SearchAgentsToolArgs{Task: "harbor", Since: "2000-01-01T00:00:00Z", WaitMs: &test.waitMs})
			} else {
				var result *SearchToolResult
				result, err = tools.Search(t.Context(), env, &SearchToolArgs{Query: "harbor", WaitMs: &test.waitMs})
				if err == nil && len(result.Hits) != 1 {
					t.Errorf("wait_ms %d, opened in %s: %d hits", test.waitMs, test.opens, len(result.Hits))
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if carried == nil || carried.remaining() != test.carried {
				t.Errorf("wait_ms %d, agents %t: carried %+v, want %s", test.waitMs, agents, carried, test.carried)
			}
			if pages := testSyncWaitTimers(clock); !slices.Equal(pages, test.pages) {
				t.Errorf("wait_ms %d, opened in %s, agents %t: paged within %v, want %v", test.waitMs, test.opens, agents, pages, test.pages)
			}
		}
	}
}

// The networks of a search across networks open under one wait for syncs, no longer than the call's, and the call's
// deadline counts from before they open.
func TestDaemonSearchAllOpensItsNetworksUnderOneSyncWait(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	hosted := map[*Sidecar]*SearchTools{}
	waits := []*searchSyncWait{}
	clock := newTestConfigClock()
	for _, label := range []string{"east", "west"} {
		world := newTestEngineWorld(t, nil, testEngineDocument(t, label, 1, 1, label+".md", "harbor log"))
		world.engine.clock = clock
		world.engine.args.Scope = &testSyncWaitScope{SearchScopeSource: world.scope, asked: func(ctx context.Context) {
			waits = append(waits, searchSyncWaitOf(ctx))
			clock.Advance(150 * time.Millisecond)
		}}
		networkId := evsTestId(label + " network")
		shell := newSidecarBase(nil, cheapKeychainSettings())
		if err := daemon.AddSidecar(networkId, shell); err != nil {
			t.Fatal(err)
		}
		tools, err := NewSearchTools(world.engine, networkId, testTrustReader, nil)
		if err != nil {
			t.Fatal(err)
		}
		hosted[shell] = tools
	}
	for _, method := range DaemonSearchMethods(&DaemonSearchBackends{
		Tools:        func(shell *Sidecar) (*SearchTools, error) { return hosted[shell], nil },
		Secret:       func(*Sidecar) (func([]byte) bool, error) { return func([]byte) bool { return false }, nil },
		UnderHarness: func(context.Context, *DaemonCall) bool { return false },
	}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	session := &daemonSession{hello: &DaemonHello{Mode: DaemonModeControl}, done: done}
	waitMs := 700
	line, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": DaemonMethodSearch, "params": &SearchToolArgs{Query: "harbor", Scope: "all", WaitMs: &waitMs}})
	if err != nil {
		t.Fatal(err)
	}
	reply := daemon.dispatch(line, session, runUnbounded)
	result := &SearchToolResult{}
	if reply.Error != nil || json.Unmarshal(reply.Result, result) != nil || len(result.Hits) != 2 {
		t.Fatalf("a search across networks: %+v %s", reply.Error, reply.Result)
	}
	if len(waits) != 2 || waits[0] == nil || waits[0] != waits[1] || waits[0].remaining() != 700*time.Millisecond {
		t.Fatalf("the two networks opened under waits %+v", waits)
	}
	// each network pages within what is left of the call: 700 ms, less the 300 ms the two opens took
	if pages := testSyncWaitTimers(clock); !slices.Equal(pages, []time.Duration{400 * time.Millisecond, 400 * time.Millisecond}) {
		t.Fatalf("the networks paged within %v, want 400 ms each", pages)
	}
}

// A local engine that keeps the wait each search of it carries.
type testSyncWaitLocal struct {
	SidecarSearchEngine
	waits []*searchSyncWait
}

func (self *testSyncWaitLocal) Search(ctx context.Context, request *SearchRequest) (*SearchStream, error) {
	self.waits = append(self.waits, searchSyncWaitOf(ctx))
	return self.SidecarSearchEngine.Search(ctx, request)
}

// A remote search gives one wait, as long as the setting says, to the search of the cache it opens and to the hits
// indexers answer, and keeps the one its caller gave.
func TestSearchRemoteDrawsOnOneSyncWait(t *testing.T) {
	team := newTestConfigSearchTeam(t)
	fixture := newTestSearchRemoteAsker(t, team, team.danaPhone)
	fixture.serve(t, team.danaNas)
	local := &testSyncWaitLocal{SidecarSearchEngine: fixture.local}
	fixture.client.args.Local = local
	mode, err := fixture.world.state.Mode()
	if err != nil {
		t.Fatal(err)
	}
	for _, given := range []context.Context{t.Context(), withSearchSyncWait(t.Context(), fixture.clock, time.Millisecond)} {
		search, err := fixture.client.newSearch(given, &SearchRequest{Text: "plan", Repos: []Id{team.danaVault}, Scope: SearchAll, Remote: mode, PageSize: 50})
		if err != nil || search == nil {
			t.Fatalf("no remote search: %v", err)
		}
		t.Cleanup(search.Close)
		wait := searchSyncWaitOf(search.ctx)
		if wait == nil || len(local.waits) == 0 || local.waits[len(local.waits)-1] != wait {
			t.Fatalf("the remote search carries %+v, the search of the cache %+v", wait, local.waits)
		}
		if own := searchSyncWaitOf(given); own != nil && own != wait || own == nil && wait.remaining() != fixture.settings.RecordSyncWaitTimeout {
			t.Fatalf("the wait %+v, given %+v", wait, own)
		}
	}
}

// A search served for another device carries no wait, so it never holds its compute slot for a sync.
func TestSearchServedForAnotherDeviceCarriesNoSyncWait(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/harbor.md", "harbor lights"))
	waits := testSyncWaits(world)
	view, _, err := newSearchEngineRemoteCorpus(world.engine, nil).Open(t.Context(), &searchRemoteQuery{text: "harbor"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	view.Close()
	if len(*waits) != 1 || (*waits)[0] != nil {
		t.Fatalf("a search served for another device carried waits %+v", *waits)
	}
}
