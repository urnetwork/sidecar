//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// SEARCH-M10-29's tests of the search tools' calls and control methods (§16.10's MCP tools and wire rows; §5.8; FS-80;
// §22.6's MCP-arguments target; I-7, I-9, I-13, D-MCP-16): arguments outside §16.10's ranges refused with constant
// text; pages by cursor in one session, a cursor of another refused, no hit given twice and limit's surplus kept for
// the next page; untrusted text withheld as a stub, include tainting the run first and a failed taint failing the
// call; hit ids opening in their own session alone; the guard's admission leaving a hit out before anything of it
// shows; progress reported while a call pages and never after; the control methods on the call's network, none a
// Confirm one, include tainting the caller's ancestor runs by the peer pid and refused for a caller whose process
// cannot be read; search.progress streamed on a session before the answer and dropped after it; a status naming no
// requester or query.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Tools over the world's engine, read by testTrustReader's member.
func testSearchTools(t *testing.T, world *testEngineWorld) *SearchTools {
	t.Helper()
	tools, err := NewSearchTools(world.engine, evsTestId("network"), testTrustReader, nil)
	if err != nil {
		t.Fatal(err)
	}
	return tools
}

func TestSearchToolsOpenNamedRefAfterCut(t *testing.T) {
	world, cut := newTestNamedRefScan(t)
	cut()
	repoId, refId := world.sync.repoId, world.sync.refId
	ref := world.scope.repos[0].Refs[1]
	ref.IndexOff, ref.Unbuilt = false, true
	tools := testSearchTools(t, world)
	session := evsTestId("tool scan")
	result, err := tools.Search(t.Context(), &SearchToolEnv{Session: session}, &SearchToolArgs{
		Query: "harbor", Repos: []string{"id:" + repoId.String()}, Ref: "draft",
	})
	if err != nil || len(result.Hits) != 1 || result.Hits[0].Ref != refId.String() || result.Hits[0].Stub || result.Hits[0].Open.Arguments["hit"] != result.Hits[0].HitId {
		t.Fatalf("named tool search: %+v, %v", result, err)
	}
	opened, err := tools.OpenHit(session, result.Hits[0].HitId)
	if err != nil || opened.RefId != refId || opened.RefName != "draft" {
		t.Fatalf("named hit: %+v, %v", opened, err)
	}
}

func TestSearchToolsRefuseArgumentsOutsideTheirRanges(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/a.md", "rate limiter notes"))
	tools := testSearchTools(t, world)
	env := &SearchToolEnv{Session: NewId()}
	tooLong, negative := 25001, -1
	for _, args := range []*SearchToolArgs{
		{},
		{Query: "limiter", WaitMs: &tooLong},
		{Query: "limiter", WaitMs: &negative},
		{Query: "limiter", Limit: 101},
		{Query: "limiter", Limit: -1},
		{Query: "limiter", GroupBy: "agent", Limit: 51},
		{Query: "limiter", Scope: "galaxy"},
		{Query: "limiter", Scope: "repo"},
		{Query: "limiter", Ref: "main"},
		{Query: "limiter", Repos: []string{"id:" + world.sync.repoId.String()}, Ref: string(EvsIndexRefName)},
		{Query: "limiter", GroupBy: "colour"},
		{Query: "limiter", Untrusted: "maybe"},
		{Query: "limiter", Verify: "fetch"},
		{Query: "limiter", Sort: "size"},
		{Query: "limiter", Latest: true, More: true},
		{Query: "limiter", Repos: []string{"not a repo"}},
		{Query: "limiter", Filters: &SearchToolFilters{Fields: map[string]string{"body": "x"}}},
		{Query: "limiter", Filters: &SearchToolFilters{Since: "yesterday"}},
		{Query: "limiter", Filters: &SearchToolFilters{Sidecar: "not an id"}},
		{Query: "limiter", Filters: &SearchToolFilters{Member: "not an id"}},
		{Query: "limiter", Filters: &SearchToolFilters{Kind: []string{""}}},
	} {
		if _, err := tools.Search(context.Background(), env, args); !errors.Is(err, ErrSearchToolArguments) {
			t.Errorf("%+v: %v", args, err)
		}
	}
	for _, args := range []*SearchToolArgs{{Query: "limiter", Scope: "all"}} {
		if _, err := tools.Search(context.Background(), env, args); !errors.Is(err, ErrSearchToolUnbuilt) {
			t.Errorf("%+v: %v", args, err)
		}
	}
	// every refusal's text is constant: none echoes what it was given
	if _, err := tools.Search(context.Background(), env, &SearchToolArgs{Query: "limiter", Scope: "synthetic-canary-scope"}); err == nil || strings.Contains(err.Error(), "canary") {
		t.Errorf("a refusal echoed its argument: %v", err)
	}
	// include where nothing can taint the run first
	if _, err := tools.Search(context.Background(), env, &SearchToolArgs{Query: "limiter", Untrusted: "include"}); !errors.Is(err, ErrSearchToolInclude) {
		t.Errorf("include with no taint: %v", err)
	}
	if _, err := tools.Agents(context.Background(), env, &SearchAgentsToolArgs{Task: "limiter", Untrusted: "include"}); !errors.Is(err, ErrSearchToolInclude) {
		t.Errorf("search_agents' include with no taint: %v", err)
	}
	// filters alone are a search
	if result, err := tools.Search(context.Background(), env, &SearchToolArgs{Filters: &SearchToolFilters{PathPrefix: "notes/"}}); err != nil || len(result.Hits) != 1 {
		t.Errorf("a path prefix alone: %v", err)
	}
}

// A call returns limit hits and a cursor the same session resumes, the surplus of a page given first next; another
// session's use of the cursor is refused; every hit comes once, and the search completes.
func TestSearchToolsPageByCursorInOneSession(t *testing.T) {
	documents := []*indexPendingDocument{}
	for index := range 6 {
		documents = append(documents, testEngineDocument(t, "doc", index, 1, fmt.Sprintf("notes/%d.md", index), "rate limiter notes"))
	}
	world := newTestEngineWorld(t, nil, documents...)
	tools := testSearchTools(t, world)
	mine, theirs := &SearchToolEnv{Session: NewId()}, &SearchToolEnv{Session: NewId()}
	first, err := tools.Search(context.Background(), mine, &SearchToolArgs{Query: "limiter", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if first.Status.Complete || first.Status.NextCursor == "" || len(first.Hits) != 2 {
		t.Fatalf("a first page of two: complete %v, cursor %q, %d hits", first.Status.Complete, first.Status.NextCursor, len(first.Hits))
	}
	if _, err := tools.Search(context.Background(), theirs, &SearchToolArgs{Cursor: first.Status.NextCursor}); !errors.Is(err, ErrSearchCursorInvalid) {
		t.Fatalf("another session's cursor: %v", err)
	}
	if _, err := tools.Search(context.Background(), mine, &SearchToolArgs{Cursor: "forged" + first.Status.NextCursor}); !errors.Is(err, ErrSearchCursorInvalid) {
		t.Fatalf("a forged cursor: %v", err)
	}
	seen := map[string]bool{}
	for _, hit := range first.Hits {
		seen[hit.HitId] = true
	}
	cursor := first.Status.NextCursor
	for range 20 {
		page, err := tools.Search(context.Background(), mine, &SearchToolArgs{Cursor: cursor, Limit: 3})
		if err != nil {
			t.Fatal(err)
		}
		if 3 < len(page.Hits) {
			t.Fatalf("a page of %d past its limit", len(page.Hits))
		}
		for _, hit := range page.Hits {
			if seen[hit.HitId] {
				t.Fatal("a page gave a hit again")
			}
			seen[hit.HitId] = true
		}
		if page.Status.Complete {
			if page.Status.NextCursor != "" || len(seen) != 6 {
				t.Fatalf("%d hits over the pages, cursor %q", len(seen), page.Status.NextCursor)
			}
			if _, err := tools.Search(context.Background(), mine, &SearchToolArgs{Cursor: cursor}); !errors.Is(err, ErrSearchCursorExpired) {
				t.Fatalf("a finished search's cursor: %v", err)
			}
			return
		}
		cursor = page.Status.NextCursor
	}
	t.Fatal("the search never completed")
}

// D-MCP-25 (MCP-M10-02): ending a session ends what it holds on the engine, its cursor's next page answering
// cursor_expired and its hit ids opening nothing, and forgets its limits, while another session's cursor and hit ids
// stay; the daemon's own session is never ended.
func TestSearchToolsEndSessionEndsCursors(t *testing.T) {
	documents := []*indexPendingDocument{}
	for index := range 6 {
		documents = append(documents, testEngineDocument(t, "doc", index, 1, fmt.Sprintf("notes/%d.md", index), "rate limiter notes"))
	}
	world := newTestEngineWorld(t, nil, documents...)
	tools := testSearchTools(t, world)
	mine, theirs := &SearchToolEnv{Session: NewId()}, &SearchToolEnv{Session: NewId()}
	minePage, err := tools.Search(context.Background(), mine, &SearchToolArgs{Query: "limiter", Limit: 2})
	if err != nil || minePage.Status.NextCursor == "" || len(minePage.Hits) == 0 {
		t.Fatalf("a first page: %v %+v", err, minePage)
	}
	theirPage, err := tools.Search(context.Background(), theirs, &SearchToolArgs{Query: "limiter", Limit: 2})
	if err != nil || theirPage.Status.NextCursor == "" || len(theirPage.Hits) == 0 {
		t.Fatalf("their first page: %v %+v", err, theirPage)
	}
	if _, err := tools.OpenHit(mine.Session, minePage.Hits[0].HitId); err != nil {
		t.Fatalf("a hit before the session ended: %v", err)
	}
	limitsKept := func(session Id) bool {
		world.engine.limits.stateLock.Lock()
		defer world.engine.limits.stateLock.Unlock()
		_, kept := world.engine.limits.sessions[session]
		return kept
	}
	if !limitsKept(mine.Session) {
		t.Fatal("no limits kept for a searching session")
	}

	tools.EndSession(mine.Session)
	if _, err := tools.Search(context.Background(), mine, &SearchToolArgs{Cursor: minePage.Status.NextCursor}); !errors.Is(err, ErrSearchCursorExpired) {
		t.Fatalf("an ended session's cursor: %v", err)
	}
	if _, err := tools.OpenHit(mine.Session, minePage.Hits[0].HitId); !errors.Is(err, ErrSearchHitUnknown) {
		t.Fatalf("an ended session's hit opened: %v", err)
	}
	if limitsKept(mine.Session) {
		t.Error("an ended session's limits are kept")
	}
	if _, err := tools.OpenHit(theirs.Session, theirPage.Hits[0].HitId); err != nil {
		t.Fatalf("the other session's hit after one ended: %v", err)
	}
	if _, err := tools.Search(context.Background(), theirs, &SearchToolArgs{Cursor: theirPage.Status.NextCursor}); err != nil {
		t.Fatalf("the other session's cursor after one ended: %v", err)
	}
	// the daemon's own session stays whatever is asked
	local, _, err := world.engine.SearchIn(context.Background(), searchLocalSession, &SearchRequest{Text: "limiter", Scope: SearchCached, PageSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	world.engine.EndSession(searchLocalSession)
	localCount := func() int {
		world.engine.cursors.stateLock.Lock()
		defer world.engine.cursors.stateLock.Unlock()
		count := 0
		for _, cursor := range world.engine.cursors.cursors {
			if cursor.session == searchLocalSession {
				count += 1
			}
		}
		return count
	}()
	if localCount == 0 {
		t.Fatal("the daemon's own session was ended")
	}
}

// FS-80: a tainted run's entry comes back as a stub, counted, the run untainted and nothing fenced; include taints the
// run before its text is in the result, fenced; a failed taint fails the call and returns nothing.
func TestSearchToolsIncludeTaintsTheRunFirst(t *testing.T) {
	world := newTestEngineWorld(t, nil,
		testAgentsDocument(t, "note", 1, "note", evsTestId("dana laptop"), "scraper", "rate limiter from a pasted page", time.Time{}, true),
	)
	world.scope.repos[0].Kind = protocol.RepoKind_REPO_KIND_VAULT
	tools := testSearchTools(t, world)
	tainted, fenced := 0, 0
	env := &SearchToolEnv{Session: NewId(), Taint: func(ctx context.Context) error {
		tainted += 1
		return nil
	}, Fence: func(text string) string {
		fenced += 1
		return "<<" + text + ">>"
	}}
	withheld, err := tools.Search(context.Background(), env, &SearchToolArgs{Query: "limiter"})
	if err != nil {
		t.Fatal(err)
	}
	if len(withheld.Hits) != 1 || withheld.Counts.UntrustedWithheld != 1 || withheld.Status.Tainted || tainted != 0 || fenced != 0 {
		t.Fatalf("withheld: %d hits, %d withheld, tainted %v (%d), fenced %d", len(withheld.Hits), withheld.Counts.UntrustedWithheld, withheld.Status.Tainted, tainted, fenced)
	}
	stub := withheld.Hits[0]
	if !stub.Stub || stub.Snippet != "" || stub.Fields["title"] != "" || stub.Fields["agent"] != "" || stub.Kind != "note" ||
		stub.Trust != string(SearchTrustUntrusted) || stub.Open.Arguments["hit"] != stub.HitId || stub.Open.Arguments["path"] != nil ||
		withheld.Status.Trust != string(SearchTrustMember) {
		t.Fatalf("a stub: %+v, the result's trust %s", stub, withheld.Status.Trust)
	}
	included, err := tools.Search(context.Background(), env, &SearchToolArgs{Query: "limiter", Untrusted: "include"})
	if err != nil {
		t.Fatal(err)
	}
	if tainted != 1 || !included.Status.Tainted || included.Status.Trust != string(SearchTrustUntrusted) || included.Hits[0].Stub ||
		included.Hits[0].Fields["title"] != "<<rate limiter from a pasted page>>" || included.Hits[0].Fields["agent"] != "<<scraper>>" {
		t.Fatalf("include: tainted %d, %+v", tainted, included.Hits[0])
	}
	env.Taint = func(ctx context.Context) error { return errors.New("the run file could not be written") }
	if result, err := tools.Search(context.Background(), env, &SearchToolArgs{Query: "limiter", Untrusted: "include"}); err == nil || result != nil {
		t.Fatal("a failed taint returned untrusted text")
	}
}

// A hit id opens what it names in its own session while its cursor lives; another session, and a forged id, open
// nothing; the guard's admission leaves a hit out before anything of it is shown.
func TestSearchToolsHitIdsOpenInTheirSessionAlone(t *testing.T) {
	world := newTestEngineWorld(t, nil,
		testEngineDocument(t, "doc", 1, 1, "notes/harbor.md", "harbor lights"),
		testEngineDocument(t, "doc", 2, 1, "private/harbor.md", "harbor plans"),
	)
	tools := testSearchTools(t, world)
	mine := &SearchToolEnv{Session: NewId()}
	result, err := tools.Search(context.Background(), mine, &SearchToolArgs{Query: "harbor"})
	if err != nil || len(result.Hits) != 2 {
		t.Fatalf("%v, %+v", err, result)
	}
	for _, hit := range result.Hits {
		opened, err := tools.OpenHit(mine.Session, hit.HitId)
		if err != nil || opened.RepoId != world.sync.repoId || opened.RefId != world.sync.refId || opened.Version != 1 || !strings.HasSuffix(opened.Path, "/harbor.md") {
			t.Fatalf("opening %s: %+v %v", hit.HitId, opened, err)
		}
		if _, err := tools.OpenHit(NewId(), hit.HitId); !errors.Is(err, ErrSearchHitUnknown) {
			t.Fatalf("another session opened a hit: %v", err)
		}
	}
	if _, err := tools.OpenHit(mine.Session, "forged"); !errors.Is(err, ErrSearchHitUnknown) {
		t.Fatalf("a forged hit id: %v", err)
	}
	admitted := &SearchToolEnv{Session: NewId(), Admit: func(repoId Id, path string) bool { return !strings.HasPrefix(path, "private/") }}
	result, err = tools.Search(context.Background(), admitted, &SearchToolArgs{Query: "harbor"})
	if err != nil || len(result.Hits) != 1 || result.Hits[0].Open.Arguments["path"] != "notes/harbor.md" {
		t.Fatalf("a refused hit came back: %v %+v", err, result)
	}
}

// §16.10's async row: a call's report gets progress while it pages, never once it returned.
func TestSearchToolsReportProgressUntilReturn(t *testing.T) {
	documents := []*indexPendingDocument{}
	for index := range 8 {
		documents = append(documents, testEngineDocument(t, "doc", index, 1, fmt.Sprintf("notes/%d.md", index), "rate limiter notes"))
	}
	// pages of about two hits, so one call pages several times
	world := newTestEngineWorld(t, func(settings *SidecarSearchSettings) { settings.PageByteCount = 600 }, documents...)
	tools := testSearchTools(t, world)
	session := NewId()
	reportLock := sync.Mutex{}
	reports, late := 0, 0
	// one call's environment, whose reports count as late once the call returned
	call := func(args *SearchToolArgs) (*SearchToolResult, error) {
		returned := false
		env := &SearchToolEnv{Session: session, Report: func(progress *SearchToolProgress) {
			reportLock.Lock()
			defer reportLock.Unlock()
			if returned {
				late += 1
			}
			reports += 1
		}}
		result, err := tools.Search(context.Background(), env, args)
		reportLock.Lock()
		returned = true
		reportLock.Unlock()
		return result, err
	}
	result, err := call(&SearchToolArgs{Query: "limiter", Limit: 8, WaitMs: new(int)})
	if err != nil {
		t.Fatal(err)
	}
	// a wait of 0 still computes the first page, and the call returns after it
	if len(result.Hits) == 0 || 8 <= len(result.Hits) || result.Status.Complete {
		t.Fatalf("a call with no wait: %d hits, complete %v", len(result.Hits), result.Status.Complete)
	}
	given := len(result.Hits)
	waitMs := 25000
	result, err = call(&SearchToolArgs{Cursor: result.Status.NextCursor, Limit: 8, WaitMs: &waitMs})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Status.Complete || given+len(result.Hits) != 8 {
		t.Fatalf("the rest: %d and %d hits, complete %v", given, len(result.Hits), result.Status.Complete)
	}
	reportLock.Lock()
	defer reportLock.Unlock()
	if reports == 0 || late != 0 {
		t.Fatalf("%d reports, %d after a call returned", reports, late)
	}
}

// search_status names each repo's index state and holds no requester and no query.
func TestSearchToolsStatusNamesNoRequesterOrQuery(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/a.md", "rate limiter notes"))
	tools := testSearchTools(t, world)
	if _, err := tools.Search(context.Background(), &SearchToolEnv{Session: NewId()}, &SearchToolArgs{Query: "synthetic-canary-query"}); err != nil {
		t.Fatal(err)
	}
	status, err := tools.Status(&SearchStatusToolArgs{})
	if err != nil || len(status.Repos) != 1 {
		t.Fatalf("%v %+v", err, status)
	}
	encoded, _ := json.Marshal(status)
	if strings.Contains(string(encoded), "requester") || strings.Contains(string(encoded), "canary") {
		t.Fatalf("a status names a requester or a query: %s", encoded)
	}
	if _, err := tools.Status(&SearchStatusToolArgs{Repos: []string{"not a repo"}}); !errors.Is(err, ErrSearchToolArguments) {
		t.Fatalf("a malformed repo: %v", err)
	}
}

// What the search methods' backends were asked.
type testSearchBackends struct {
	stateLock sync.Mutex
	taintPids []int
	taintErr  error
	secretErr error
	tools     *SearchTools
}

func (self *testSearchBackends) backends() *DaemonSearchBackends {
	return &DaemonSearchBackends{
		Tools: func(sidecar *Sidecar) (*SearchTools, error) {
			return self.tools, nil
		},
		TaintAncestors: func(ctx context.Context, sidecar *Sidecar, pid int) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.taintPids = append(self.taintPids, pid)
			return self.taintErr
		},
		Secret: func(sidecar *Sidecar) (func(text []byte) bool, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.secretErr != nil {
				return nil, self.secretErr
			}
			return testSearchSecret, nil
		},
	}
}

// A daemon hosting one network, its search methods over fakes.
func newTestSearchDaemon(t *testing.T, fakes *testSearchBackends) *Daemon {
	t.Helper()
	daemon := newDispatchTestDaemon(t)
	if err := daemon.AddSidecar(NewId(), newSidecarBase(nil, cheapKeychainSettings())); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonSearchMethods(fakes.backends()) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	return daemon
}

// The control methods run on the call's network and none is a Confirm one; include taints the caller's ancestor runs
// by the peer pid before any untrusted text, a caller whose process cannot be read gets none, and a failed taint fails
// the call; search.agents and search.status answer; an unknown argument is refused.
func TestDaemonSearchMethods(t *testing.T) {
	for _, method := range DaemonSearchMethods(nil) {
		if !method.Network || method.Confirm {
			t.Errorf("%s: network %v, confirm %v", method.Name, method.Network, method.Confirm)
		}
	}
	world := newTestEngineWorld(t, nil,
		testAgentsDocument(t, "note", 1, "note", evsTestId("dana laptop"), "scraper", "rate limiter from a pasted page", time.Time{}, true),
	)
	world.scope.repos[0].Kind = protocol.RepoKind_REPO_KIND_VAULT
	fakes := &testSearchBackends{tools: testSearchTools(t, world)}
	daemon := newTestSearchDaemon(t, fakes)
	const pid = 4242
	dispatch := func(mode string, pid int, line string) *daemonRpcResponse {
		hello := &DaemonHello{UrLocal: 1, Mode: mode, Version: "synthetic-version", PeerPid: int64(pid)}
		return daemon.dispatch([]byte(line), &daemonSession{hello: hello}, runUnbounded)
	}
	result := &SearchToolResult{}
	response := dispatch(DaemonModeControl, pid, `{"jsonrpc":"2.0","id":1,"method":"search","params":{"query":"limiter"}}`)
	if response.Error != nil || json.Unmarshal(response.Result, result) != nil || len(result.Hits) != 1 || !result.Hits[0].Stub || result.Status.Tainted {
		t.Fatalf("a search: %+v %s", response.Error, response.Result)
	}
	if strings.Contains(string(response.Result), "pasted") || len(fakes.taintPids) != 0 {
		t.Fatalf("a stub search tainted or showed text: %s", response.Result)
	}
	response = dispatch(DaemonModeControl, pid, `{"jsonrpc":"2.0","id":2,"method":"search","params":{"query":"limiter","untrusted":"include"}}`)
	if response.Error != nil || json.Unmarshal(response.Result, result) != nil || !result.Status.Tainted || !strings.Contains(string(response.Result), "pasted") ||
		len(fakes.taintPids) != 1 || fakes.taintPids[0] != pid {
		t.Fatalf("an include: %+v %s, taints %v", response.Error, response.Result, fakes.taintPids)
	}
	if response = dispatch(DaemonModeControl, 0, `{"jsonrpc":"2.0","id":3,"method":"search","params":{"query":"limiter","untrusted":"include"}}`); response.Error == nil ||
		response.Result != nil || len(fakes.taintPids) != 1 {
		t.Fatalf("an unread caller got untrusted text: %+v %s", response.Error, response.Result)
	}
	fakes.taintErr = errors.New("synthetic fsync failure")
	if response = dispatch(DaemonModeControl, pid, `{"jsonrpc":"2.0","id":4,"method":"search","params":{"query":"limiter","untrusted":"include"}}`); response.Error == nil ||
		response.Result != nil || strings.Contains(response.Error.Message, "pasted") {
		t.Fatalf("a failed taint answered: %+v %s", response.Error, response.Result)
	}
	agents := &SearchAgentsToolResult{}
	if response = dispatch(DaemonModeMcp, pid, `{"jsonrpc":"2.0","id":5,"method":"search.agents","params":{"task":"limiter","since":"2000-01-01T00:00:00Z"}}`); response.Error != nil ||
		json.Unmarshal(response.Result, agents) != nil || len(agents.Groups) != 1 || !agents.Groups[0].Stub {
		t.Fatalf("search.agents: %+v %s", response.Error, response.Result)
	}
	status := &SearchStatusToolResult{}
	if response = dispatch(DaemonModeControl, pid, `{"jsonrpc":"2.0","id":6,"method":"search.status"}`); response.Error != nil || json.Unmarshal(response.Result, status) != nil ||
		len(status.Repos) != 1 || strings.Contains(string(response.Result), "requester") || strings.Contains(string(response.Result), "query") {
		t.Fatalf("search.status: %+v %s", response.Error, response.Result)
	}
	if response = dispatch(DaemonModeControl, pid, `{"jsonrpc":"2.0","id":7,"method":"search","params":{"query":"limiter","colour":"blue"}}`); response.Error == nil {
		t.Fatal("an unknown argument was taken")
	}
	// I-7: while the daemon's credentials cannot be read, no search answers, since its hits could not be checked
	fakes.secretErr = ErrSidecarStoreLocked
	for _, line := range []string{
		`{"jsonrpc":"2.0","id":8,"method":"search","params":{"query":"limiter"}}`,
		`{"jsonrpc":"2.0","id":9,"method":"search.agents","params":{"task":"limiter"}}`,
	} {
		if response = dispatch(DaemonModeControl, pid, line); response.Error == nil || response.Result != nil {
			t.Fatalf("a search answered unchecked: %+v %s", response.Error, response.Result)
		}
	}
}

// The desktop adapter can open an ordinary result without publishing any path
// beyond what the search trust check already put in its plain evs_read action.
func TestDaemonSearchControlShowsAuthorizedFilePath(t *testing.T) {
	const path = "notes/harbor.md"
	const privatePath = "notes/ur_test_secret_canary.md"
	const outsidePath = "notes/imported.md"
	plain := testEngineDocument(t, "plain", 1, 1, path, "harbor tide")
	private := testEngineDocument(t, "private", 2, 1, privatePath, "harbor tide")
	outside := testEngineDocument(t, "outside", 3, 1, outsidePath, "harbor tide")
	outside.row.flags |= indexRowOutside
	world := newTestEngineWorld(t, nil, plain, private, outside)
	daemon := newTestSearchDaemon(t, &testSearchBackends{tools: testSearchTools(t, world)})
	for _, mode := range []string{DaemonModeControl, DaemonModeMcp} {
		func(t *testing.T) {
			session := &daemonSession{hello: &DaemonHello{UrLocal: 1, Mode: mode, Version: "synthetic-version"}}
			reply := daemon.dispatch([]byte(`{"jsonrpc":"2.0","id":1,"method":"search","params":{"query":"harbor"}}`), session, runUnbounded)
			var result SearchToolResult
			if reply.Error != nil || json.Unmarshal(reply.Result, &result) != nil || len(result.Hits) != 3 || !result.Status.Complete {
				t.Fatalf("search did not produce a complete page of three hits: %+v", reply.Error)
			}
			if strings.Contains(string(reply.Result), privatePath) || strings.Contains(string(reply.Result), outsidePath) {
				t.Fatal("the search response carried a withheld path")
			}
			whole := 0
			for _, hit := range result.Hits {
				if hit.Stub {
					if _, exists := hit.Fields["path"]; exists {
						t.Fatal("a stub received a path field")
					}
					continue
				}
				whole++
				if hit.Open == nil || hit.Open.Tool != "evs_read" || hit.Open.Arguments["path"] != path ||
					hit.Open.Arguments["repo"] != world.sync.repoId.String() || hit.Open.Arguments["version"] != float64(hit.Version) {
					t.Fatal("the ordinary file lost its authorized open action")
				}
				displayPath, displayed := hit.Fields["path"]
				if mode == DaemonModeControl && (!displayed || displayPath != path) || mode == DaemonModeMcp && displayed {
					t.Fatal("the authorized file's path was not scoped to the desktop display field")
				}
			}
			if whole != 1 {
				t.Fatalf("search returned %d whole hits, wanted the plain file alone", whole)
			}
		}(t)
	}
}

func TestDaemonSearchFilePathsRequiresAPlainFileAction(t *testing.T) {
	const releasedPath = "notes/harbor.md"
	const existingPath = "notes/held.md"
	plain := &SearchToolOpen{Tool: "evs_read", Arguments: map[string]any{"path": releasedPath}}
	for _, row := range []struct {
		name string
		hit  *SearchToolHit
		want string
	}{
		{name: "nil hit"},
		{name: "no action", hit: &SearchToolHit{Doc: SearchToolDoc{Type: "file"}}},
		{name: "stub", hit: &SearchToolHit{Doc: SearchToolDoc{Type: "file"}, Stub: true, Open: plain}},
		{name: "different document", hit: &SearchToolHit{Doc: SearchToolDoc{Type: "entry"}, Open: plain}},
		{name: "different action", hit: &SearchToolHit{Doc: SearchToolDoc{Type: "file"},
			Open: &SearchToolOpen{Tool: "record_query", Arguments: plain.Arguments}}},
		{name: "opaque action", hit: &SearchToolHit{Doc: SearchToolDoc{Type: "file"},
			Open: &SearchToolOpen{Tool: "evs_read", Arguments: map[string]any{"hit": "synthetic hit"}}}},
		{name: "non-string path", hit: &SearchToolHit{Doc: SearchToolDoc{Type: "file"},
			Open: &SearchToolOpen{Tool: "evs_read", Arguments: map[string]any{"path": 12}}}},
		{name: "empty path", hit: &SearchToolHit{Doc: SearchToolDoc{Type: "file"},
			Open: &SearchToolOpen{Tool: "evs_read", Arguments: map[string]any{"path": ""}}}},
		{name: "existing display", hit: &SearchToolHit{Doc: SearchToolDoc{Type: "file"}, Open: plain,
			Fields: map[string]string{"path": existingPath}}, want: existingPath},
		{name: "ordinary file", hit: &SearchToolHit{Doc: SearchToolDoc{Type: "file"}, Open: plain}, want: releasedPath},
	} {
		func(t *testing.T) {
			daemonSearchFilePaths([]*SearchToolHit{row.hit})
			if row.hit != nil && row.hit.Fields["path"] != row.want {
				t.Fatal("the display field differed from the already authorized path")
			}
		}(t)
	}
}

func TestDaemonSearchAllResumesAcrossHostedNetworks(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	hosted := map[*Sidecar]*SearchTools{}
	worlds := []*testEngineWorld{}
	for _, label := range []string{"east", "west"} {
		world := newTestEngineWorld(t, nil, testEngineDocument(t, label, 1, 1, label+".md", "harbor log"))
		worlds = append(worlds, world)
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
	agent := false
	for _, method := range DaemonSearchMethods(&DaemonSearchBackends{
		Tools:        func(shell *Sidecar) (*SearchTools, error) { return hosted[shell], nil },
		Secret:       func(*Sidecar) (func([]byte) bool, error) { return func([]byte) bool { return false }, nil },
		UnderHarness: func(context.Context, *DaemonCall) bool { return agent },
	}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	session := func() *daemonSession {
		done := make(chan struct{})
		t.Cleanup(func() { close(done) })
		return &daemonSession{hello: &DaemonHello{Mode: DaemonModeControl}, done: done}
	}
	call := func(s *daemonSession, args *SearchToolArgs) (*SearchToolResult, *DaemonRpcError) {
		data, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": DaemonMethodSearch, "params": args})
		if err != nil {
			t.Fatal(err)
		}
		reply := daemon.dispatch(data, s, runUnbounded)
		if reply.Error != nil {
			return nil, reply.Error
		}
		out := &SearchToolResult{}
		if err := json.Unmarshal(reply.Result, out); err != nil {
			t.Fatal(err)
		}
		return out, nil
	}
	s := session()
	request := &SearchToolArgs{Query: "harbor", Scope: "all", Limit: 1}
	restricted := session()
	restricted.hello.Mode = DaemonModeMcp
	if result, failure := call(restricted, request); result != nil || failure == nil || failure.Code != DaemonRpcFailedPrecondition {
		t.Fatalf("membership-scoped session initiated a host-wide query: %+v, %+v", result, failure)
	}
	// an agent's shell searches one network a call: a new search of all, a page of the person's and the status
	agent = true
	if result, failure := call(s, request); result != nil || failure == nil || failure.Message != errDaemonSearchAllPerson.Error() {
		t.Fatalf("an agent's shell searched every network: %+v, %+v", result, failure)
	}
	if reply := daemon.dispatch([]byte(`{"jsonrpc":"2.0","id":2,"method":"search.status","params":{"scope":"all"}}`), s, runUnbounded); reply.Error == nil {
		t.Fatalf("an agent's shell read every network's status: %s", reply.Result)
	}
	agent = false
	first, failure := call(s, request)
	if failure != nil || len(first.Hits) != 1 || first.Status.Complete || first.Status.NextCursor == "" || len(first.Coverage) != 2 {
		t.Fatalf("first host-wide page: %+v, %+v", first, failure)
	}
	if _, foreign := call(session(), &SearchToolArgs{Cursor: first.Status.NextCursor}); foreign == nil {
		t.Fatal("foreign session resumed all-network search")
	}
	seen := map[string]bool{first.Hits[0].Network: true}
	page := first
	for i := 0; i < 8 && !page.Status.Complete; i++ {
		page, failure = call(s, &SearchToolArgs{Cursor: page.Status.NextCursor, Limit: 2})
		if failure != nil {
			t.Fatal(failure)
		}
		for _, hit := range page.Hits {
			if seen[hit.Network] {
				t.Fatalf("duplicate network hit: %+v", hit)
			}
			seen[hit.Network] = true
		}
	}
	if !page.Status.Complete || len(seen) != 2 {
		t.Fatalf("hit networks: %v, complete %t", seen, page.Status.Complete)
	}
	first, failure = call(s, request)
	if failure != nil {
		t.Fatal(failure)
	}
	world := worlds[1]
	doc := testEngineDocument(t, "west", 1, 1, "west.md", "harbor log")
	eraser := testNewEraser(t, world.sync.head.ref.store(evsTestId("all cut")), false, &testIndexWorldClock{world: world.sync.head}, nil)
	testCut(t, eraser, "all cut", &IndexCutDocument{Key: doc.key, Version: 1})
	world.sync.round(t)
	if result, failure := call(s, &SearchToolArgs{Cursor: first.Status.NextCursor}); result != nil || failure == nil || !strings.Contains(failure.Message, ErrSearchCursorExpired.Error()) {
		t.Fatalf("continued past remote-network cut: %+v, %+v", result, failure)
	}

	worlds[0].scope.repos[0].Refs[0].Unbuilt = true
	worlds[1].scope.repos[0].Refs[0].IndexOff = true
	reply := daemon.dispatch([]byte(`{"jsonrpc":"2.0","id":2,"method":"search.status","params":{"scope":"all"}}`), s, runUnbounded)
	var status SearchStatusToolResult
	if reply.Error != nil || json.Unmarshal(reply.Result, &status) != nil || len(status.Repos) != 2 || len(status.Excluded) != 2 {
		t.Fatalf("all-network status: %+v %s", reply.Error, reply.Result)
	}
	wantReasons := map[string]string{
		evsTestId("east network").String(): SearchExcludedUnbuilt,
		evsTestId("west network").String(): SearchExcludedIndexOff,
	}
	for _, row := range status.Excluded {
		if row == nil || row.RepoId != world.sync.repoId.String() || row.RefId != world.sync.refId.String() || row.Reason != wantReasons[row.Network] {
			t.Fatalf("status associated an exclusion with the wrong network or ref: %s", reply.Result)
		}
		delete(wantReasons, row.Network)
	}
}

// An MCP session's grants constrain implicit scope, metadata and already-issued references without narrowing the host.
func TestSearchSessionGrantLimitsCoverageAndRetainedHits(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/one", "rate limiter"), testEngineDocument(t, "doc", 2, 1, "notes/two", "rate limiter"))
	host := testSearchTools(t, world)
	allowed := false
	session := host.WithRepoAccess(func(repo Id, now time.Time) bool { return allowed && repo == world.sync.repoId })
	env := &SearchToolEnv{Session: NewId()}
	query := &SearchToolArgs{Query: "limiter", Limit: 1}
	denied, err := session.Search(context.Background(), env, query)
	if err != nil || len(denied.Hits) != 0 || len(denied.Coverage) != 0 {
		t.Fatalf("denied query: %+v, %v", denied, err)
	}
	status, err := session.Status(&SearchStatusToolArgs{})
	if err != nil || len(status.Repos) != 1 || status.Repos[0].IndexOn {
		t.Fatalf("denied status: %+v, %v", status, err)
	}
	allowed = true
	page, err := session.Search(context.Background(), env, query)
	if err != nil || len(page.Hits) != 1 || page.Status.NextCursor == "" {
		t.Fatalf("allowed query: %+v, %v", page, err)
	}
	allowed = false
	if _, err := session.OpenHit(env.Session, page.Hits[0].HitId); !errors.Is(err, ErrSearchHitUnknown) {
		t.Fatalf("revoked hit: %v", err)
	}
	if _, err := session.Search(context.Background(), env, &SearchToolArgs{Cursor: page.Status.NextCursor}); !errors.Is(err, ErrSearchCursorExpired) {
		t.Fatalf("revoked cursor: %v", err)
	}
	own, err := host.Search(context.Background(), &SearchToolEnv{Session: NewId()}, query)
	if err != nil || len(own.Hits) != 1 {
		t.Fatalf("host query: %+v, %v", own, err)
	}
}
