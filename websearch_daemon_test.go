//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// ur daemon's web_search method (websearch_daemon.go; SRCH-M13-11), and the surfaces' search beneath it
// (websearch_surface.go): at a terminal no run binds, the disclosure and personal data come back as asks, which only a
// confirmed call answers for personal data; under a harness, never an ask, the search charged to the session's agent
// and counted toward the nearest run, each ancestor run tainted and the printed bytes served before they return; a
// caller whose ancestry cannot be read searches nothing. The searcher is a fake: the client's own tests run the gateway.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The method's world: the surfaces' tool over the Harness tool's fakes, the caller's ancestor runs, and the record's
// served set.
type testDaemonWebSearchWorld struct {
	t           *testing.T
	instance    *SidecarInstance
	runs        *RunStore
	clock       *recordTestClock
	searcher    *testWebSearchSearcher
	disclosures *testWebSearchDisclosures
	policy      *testWebSearchToolPolicy
	tool        *WebSearchTool
	served      *SessionServedHashes

	stateLock sync.Mutex
	// the caller's ancestor runs, none for a terminal outside every harness
	ancestors   []*RunFile
	ancestorErr error
	// each taint, in order, and an error for one
	tainted  []Id
	taintErr error
}

func newTestDaemonWebSearchWorld(t *testing.T) *testDaemonWebSearchWorld {
	t.Helper()
	instance, runs, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	world := &testDaemonWebSearchWorld{
		t:           t,
		instance:    instance,
		runs:        runs,
		clock:       clock,
		searcher:    &testWebSearchSearcher{answer: testWebSearchToolAnswer()},
		disclosures: &testWebSearchDisclosures{version: 1, acknowledged: 1},
		policy:      &testWebSearchToolPolicy{offered: true},
	}
	tool, err := NewWebSearchTool(&WebSearchToolArgs{
		Searcher:    world.searcher,
		Policy:      world.policy,
		Network:     &testWebSearchNetwork{},
		Disclosures: world.disclosures,
		Clock:       clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.tool = tool
	store, err := instance.Store(&testNetworkId).Directory("session_served", "session")
	if err != nil {
		t.Fatal(err)
	}
	if world.served, err = NewSessionServedHashes(store, nil, clock); err != nil {
		t.Fatal(err)
	}
	return world
}

// The method over the world's backends.
func (self *testDaemonWebSearchWorld) method() *DaemonMethod {
	methods := DaemonWebSearchMethods(&DaemonWebSearchBackends{
		Tool: func(sidecar *Sidecar) (*WebSearchTool, error) { return self.tool, nil },
		AncestorRuns: func(ctx context.Context, call *DaemonCall) ([]*RunFile, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.ancestors, self.ancestorErr
		},
		Taint: func(ctx context.Context, sidecar *Sidecar, runId Id) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.taintErr != nil {
				return self.taintErr
			}
			self.tainted = append(self.tainted, runId)
			return self.runs.Taint(ctx, runId, RunTaintWebTool)
		},
		Served: func(sidecar *Sidecar) (*SessionServedHashes, error) { return self.served, nil },
	})
	if len(methods) != 1 || methods[0].Name != DaemonMethodWebSearch || !methods[0].Network || methods[0].Confirm {
		self.t.Fatalf("the methods %+v", methods)
	}
	return methods[0]
}

// One call of the method with params, confirmed or not, as agent's session.
func (self *testDaemonWebSearchWorld) call(params *DaemonWebSearchParams, confirmed bool, agent *SidecarAgent) (*DaemonWebSearchReply, error) {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	reply, err := self.method().Handler(context.Background(), &DaemonCall{Params: encoded, Confirmed: confirmed, Sidecar: &Sidecar{}, Agent: agent})
	if err != nil {
		return nil, err
	}
	return reply.(*DaemonWebSearchReply), nil
}

// A run of a harness process, created in the world's store.
func (self *testDaemonWebSearchWorld) harnessRun(pid int) *RunFile {
	self.t.Helper()
	run := &RunFile{RunId: NewId(), Harness: "claude", ProcessId: pid, ProcessStartMillis: int64(pid) * 10}
	if err := self.runs.Create(context.Background(), run); err != nil {
		self.t.Fatal(err)
	}
	return run
}

// A search's params.
func testDaemonWebSearchParams() *DaemonWebSearchParams {
	return &DaemonWebSearchParams{Objective: "synthetic objective", Queries: []string{"synthetic keyword query"}}
}

// At a terminal no run binds: an unacknowledged search:parallel is an ask naming its id, version and line, and nothing
// is searched; once the person acknowledged it, the search goes, charged to the device naming no agent, nothing tainted,
// and the whitelist printed, each line printable.
func TestUrWebSearchTerminalDisclosure(t *testing.T) {
	world := newTestDaemonWebSearchWorld(t)
	world.disclosures.acknowledged = 0
	reply, err := world.call(testDaemonWebSearchParams(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Ask == nil || reply.Ask.Code != DaemonWebSearchAskDisclosure || reply.Ask.DisclosureId != "search:parallel" ||
		reply.Ask.DisclosureVersion != 1 || !strings.Contains(reply.Ask.Summary, "Parallel reads this search") || reply.Output != "" {
		t.Fatalf("the ask %+v", reply)
	}
	if world.searcher.count() != 0 {
		t.Fatal("an unacknowledged search went")
	}

	// the person acknowledged it on /dev/tty, by CTRUST's flow
	world.disclosures.ack(1)
	reply, err = world.call(testDaemonWebSearchParams(), false, &SidecarAgent{Label: "builder", Id: &testNetworkId})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Ask != nil || reply.Results != 2 || reply.PriceNanoUsd != 12_000_000 {
		t.Fatalf("the reply %+v", reply)
	}
	for _, want := range []string{"[1] One — https://one.search.example/a (2026-01-02)\nfirst excerpt\n", "[2] Two — https://two.search.example/b\n",
		"Warnings: a synthetic warning\n"} {
		if !strings.Contains(reply.Output, want) {
			t.Errorf("the output lacks %q:\n%s", want, reply.Output)
		}
	}
	if strings.Contains(reply.Output, "UNTRUSTED") {
		t.Error("the terminal's output is fenced for a model")
	}
	query := world.searcher.queries[0]
	if query.AgentId != nil || query.Objective != "synthetic objective" || query.Mode != WebSearchModeFast {
		t.Errorf("a terminal search outside every harness was charged to %v: %+v", query.AgentId, query)
	}
	if len(world.tainted) != 0 {
		t.Error("a terminal outside every harness tainted a run")
	}

	// --json is the details, the UI's whitelist
	reply, err = world.call(&DaemonWebSearchParams{Queries: []string{"synthetic keyword query"}, Format: DaemonWebSearchFormatJson}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	details := &WebSearchDetails{}
	decoder := json.NewDecoder(strings.NewReader(reply.Output))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(details); err != nil {
		t.Fatal(err)
	}
	if details.Kind != "web_search" || details.Keep || len(details.Results) != 2 || details.Results[0].Site != "one.search.example" ||
		details.Disclosure == nil || details.Disclosure.Id != "search:parallel" || details.PriceNanoUsd != 12_000_000 {
		t.Errorf("the json %+v", details)
	}
	for _, never := range []string{"search_id", "session_id", "usage"} {
		if strings.Contains(reply.Output, never) {
			t.Errorf("the json holds %s", never)
		}
	}

	// a network scope's disclosure is no ask: only an Owner or Admin gives it, with --network
	world = newTestDaemonWebSearchWorld(t)
	world.disclosures.acknowledged = 0
	world.disclosures.scope = ComputeDisclosureScopeNetwork
	_, err = world.call(testDaemonWebSearchParams(), false, nil)
	var required *DisclosureRequiredError
	if !errors.As(err, &required) || !strings.Contains(err.Error(), "ur disclosures ack search:parallel --network") {
		t.Fatalf("a network's disclosure: %v", err)
	}
}

// Under a harness the daemon never asks: an unacknowledged disclosure is disclosure_required naming ur disclosures, and
// personal data refuses even on a confirmed call that says the person confirmed it; nothing is searched or tainted.
func TestUrWebSearchRefusedUnderHarness(t *testing.T) {
	world := newTestDaemonWebSearchWorld(t)
	world.ancestors = []*RunFile{world.harnessRun(20)}
	world.disclosures.acknowledged = 0
	reply, err := world.call(testDaemonWebSearchParams(), true, nil)
	var required *DisclosureRequiredError
	if !errors.As(err, &required) || reply != nil || !strings.Contains(err.Error(), "ur disclosures ack search:parallel") ||
		strings.Contains(err.Error(), "--network") {
		t.Fatalf("an unacknowledged search under a harness: %+v %v", reply, err)
	}
	world.disclosures.ack(1)
	params := &DaemonWebSearchParams{Queries: []string{"call builder at +14155550123"}, PersonalConfirmed: true}
	reply, err = world.call(params, true, nil)
	if WebSearchErrorCode(err) != WebSearchCodeQueryRefused || !errors.Is(err, ErrWebSearchQueryPersonal) || reply != nil {
		t.Fatalf("personal data under a harness: %+v %v", reply, err)
	}
	if world.searcher.count() != 0 || len(world.tainted) != 0 {
		t.Fatal("a refused search went, or tainted a run")
	}
}

// At a terminal, personal data is an ask naming its kinds; the person's yes counts only on a confirmed call, and the
// search then goes; an unconfirmed call naming it is asked again.
func TestDaemonWebSearchPersonalConfirmedAtTerminal(t *testing.T) {
	world := newTestDaemonWebSearchWorld(t)
	params := &DaemonWebSearchParams{Queries: []string{"builder@example.com newsletter archive"}}
	reply, err := world.call(params, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Ask == nil || reply.Ask.Code != DaemonWebSearchAskPersonalData || len(reply.Ask.Kinds) != 1 || reply.Ask.Kinds[0] != "an email address" {
		t.Fatalf("the ask %+v", reply.Ask)
	}
	// a caller that claims the person confirmed it, unconfirmed
	params.PersonalConfirmed = true
	if reply, err = world.call(params, false, nil); err != nil || reply.Ask == nil || reply.Ask.Code != DaemonWebSearchAskPersonalData {
		t.Fatalf("an unconfirmed claim: %+v %v", reply, err)
	}
	if world.searcher.count() != 0 {
		t.Fatal("unconfirmed personal data left")
	}
	if reply, err = world.call(params, true, nil); err != nil || reply.Ask != nil || reply.Results != 2 {
		t.Fatalf("the confirmed search: %+v %v", reply, err)
	}
	// a secret refuses whatever was confirmed
	secret := &DaemonWebSearchParams{Queries: []string{"ghp_" + strings.Repeat("aB3dE5fG7h", 3) + "abcdef"}, PersonalConfirmed: true}
	if _, err := world.call(secret, true, nil); !errors.Is(err, ErrWebSearchQuerySecret) {
		t.Fatalf("a secret: %v", err)
	}
	if world.searcher.count() != 1 {
		t.Fatalf("searches %d", world.searcher.count())
	}
}

// Under a harness the search is charged to the session's agent and counted toward the nearest run; before the answer
// returns each ancestor run is tainted, web_tool, and the printed bytes are served under it with the search's stub; a
// taint that fails withholds the results.
func TestUrWebSearchTaintsAncestors(t *testing.T) {
	world := newTestDaemonWebSearchWorld(t)
	nearest, outer := world.harnessRun(30), world.harnessRun(20)
	world.ancestors = []*RunFile{nearest, outer}
	agentId := NewId()
	reply, err := world.call(testDaemonWebSearchParams(), false, &SidecarAgent{Label: "builder", Id: &agentId})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Ask != nil || reply.Results != 2 {
		t.Fatalf("the reply %+v", reply)
	}
	if query := world.searcher.queries[0]; query.AgentId == nil || *query.AgentId != agentId {
		t.Errorf("charged to %v", query.AgentId)
	}
	if len(world.tainted) != 2 || world.tainted[0] != nearest.RunId || world.tainted[1] != outer.RunId {
		t.Fatalf("tainted %v", world.tainted)
	}
	for _, run := range []*RunFile{nearest, outer} {
		if !world.runs.Tainted(run.RunId) || !strings.Contains(strings.Join(func() []string {
			reasons := []string{}
			for _, reason := range world.runs.TaintReasons(run.RunId) {
				reasons = append(reasons, string(reason))
			}
			return reasons
		}(), ","), string(RunTaintWebTool)) {
			t.Errorf("run %s is not tainted web_tool", run.RunId)
		}
		for _, text := range []string{reply.Output, strings.TrimRight(reply.Output, "\n")} {
			stub, ok, err := world.served.stubOf([]Id{run.RunId}, []byte(text))
			// the served set keeps the stub's canonical form, its members sorted
			if err != nil || !ok || !strings.Contains(string(stub), `"payments":[{"agent_id":"`+agentId.String()+`","attempt":1,`) ||
				!strings.Contains(string(stub), `"results":2`) {
				t.Errorf("the printed text is not served under %s: %s %v %v", run.RunId, stub, ok, err)
			}
		}
	}
	// the nearest run's limit counts it: RunSearchMaxCount searches in it, then limit
	world.tool.settings.RunSearchMaxCount = 2
	if _, err := world.call(testDaemonWebSearchParams(), false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := world.call(testDaemonWebSearchParams(), false, nil); WebSearchErrorCode(err) != WebSearchCodeLimit {
		t.Fatalf("past the run's limit: %v", err)
	}

	// a taint that fails withholds the results
	world = newTestDaemonWebSearchWorld(t)
	world.ancestors = []*RunFile{world.harnessRun(40)}
	world.taintErr = errors.New("synthetic taint failure")
	if reply, err := world.call(testDaemonWebSearchParams(), false, nil); !errors.Is(err, ErrDaemonWebSearchWithheld) || reply != nil {
		t.Fatalf("a failed taint: %+v %v", reply, err)
	}
}

// A search from a harness's shell spends the budgets of the runs its process holds, the nearest's named first and no
// other process's; one at a terminal no run binds spends none.
func TestDaemonWebSearchSpendsTheRunsBudget(t *testing.T) {
	world := newTestDaemonWebSearchWorld(t)
	newer, older, outer := world.harnessRun(30), world.harnessRun(30), world.harnessRun(20)
	asked := [][]Id{}
	budget := &ComputeBudget{Name: ComputeBudgetNameRun, SubjectId: newer.RunId, Period: ComputeBudgetPeriodRun, CapNanoUsd: 1}
	world.tool.runBudgets = func(runIds []Id) []*ComputeBudget {
		asked = append(asked, runIds)
		return []*ComputeBudget{budget}
	}
	world.ancestors = []*RunFile{newer, older, outer}
	if _, err := world.call(testDaemonWebSearchParams(), false, nil); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || !slices.Equal(asked[0], []Id{newer.RunId, older.RunId}) {
		t.Fatalf("the budgets asked for are of the runs %v", asked)
	}
	if spent := world.searcher.queries[0].RunBudgets; len(spent) != 1 || spent[0] != budget {
		t.Fatalf("the search spends %+v", spent)
	}
	world.ancestors = nil
	if _, err := world.call(testDaemonWebSearchParams(), false, nil); err != nil || len(asked) != 1 || len(world.searcher.queries[1].RunBudgets) != 0 {
		t.Fatalf("a terminal's search spends %+v: %v", world.searcher.queries, err)
	}
}

// A tainted ancestor run refuses a URL or host its fetches may not reach, every one while FETCH's list is not wired;
// a terminal outside every harness is no tainted run.
func TestDaemonWebSearchTaintedRunUrls(t *testing.T) {
	world := newTestDaemonWebSearchWorld(t)
	run := world.harnessRun(20)
	if err := world.runs.Taint(context.Background(), run.RunId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	run.Tainted = true
	world.ancestors = []*RunFile{run}
	params := &DaemonWebSearchParams{Queries: []string{"reviews of docs.example.org"}}
	if _, err := world.call(params, false, nil); WebSearchErrorCode(err) != WebSearchCodeUnlistedUrl {
		t.Fatalf("a tainted run's host: %v", err)
	}
	world.ancestors = nil
	if reply, err := world.call(params, false, nil); err != nil || reply.Results != 2 {
		t.Fatalf("a terminal's host: %+v %v", reply, err)
	}
}

// A caller whose ancestry cannot be read searches nothing; params past the method's fields are refused.
func TestDaemonWebSearchCallerUnread(t *testing.T) {
	world := newTestDaemonWebSearchWorld(t)
	world.ancestorErr = ErrProcessUnknown
	if _, err := world.call(testDaemonWebSearchParams(), true, nil); !errors.Is(err, ErrDaemonWebSearchCaller) {
		t.Fatalf("an unread caller: %v", err)
	}
	world.ancestorErr = nil
	if _, err := world.method().Handler(context.Background(), &DaemonCall{Params: json.RawMessage(`{"queries":["q"],"session_id":"x"}`), Sidecar: &Sidecar{}}); !errors.Is(err, ErrDaemonWebSearchParams) {
		t.Fatalf("an unknown field: %v", err)
	}
	if _, err := world.call(&DaemonWebSearchParams{Queries: []string{"q"}, Format: "yaml"}, false, nil); !errors.Is(err, ErrDaemonWebSearchParams) {
		t.Fatalf("a format: %v", err)
	}
	if world.searcher.count() != 0 {
		t.Fatal("a refused call searched")
	}
}

// The runs a caller's ancestry binds: the nearest harness's first and, of one process, the newest first; a run of an
// earlier process that held a pid, or of another harness, is none of them; a pid the table cannot read is an error.
func TestWebSearchAncestorRunsOn(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	table := testProcessTable{}
	table.add(10, 1, 100, "zsh")
	table.add(20, 10, 200, "claude")
	table.add(30, 20, 300, "codex")
	table.add(40, 30, 400, "bash")
	table.add(50, 40, 500, "ur")
	table.add(21, 10, 210, "grok")
	ctx := context.Background()
	outer := &RunFile{RunId: NewId(), Harness: "claude", ProcessId: 20, ProcessStartMillis: 200}
	older := &RunFile{RunId: NewId(), Harness: "codex", ProcessId: 30, ProcessStartMillis: 300}
	newer := &RunFile{RunId: NewId(), Harness: "codex", ProcessId: 30, ProcessStartMillis: 300}
	reused := &RunFile{RunId: NewId(), Harness: "codex", ProcessId: 30, ProcessStartMillis: 30}
	other := &RunFile{RunId: NewId(), Harness: "grok", ProcessId: 21, ProcessStartMillis: 210}
	for _, run := range []*RunFile{outer, older, newer, reused, other} {
		if err := runs.Create(ctx, run); err != nil {
			t.Fatal(err)
		}
	}
	if err := runs.Taint(ctx, outer.RunId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	bound, err := webSearchAncestorRunsOn(ctx, runs, table, DefaultSidecarSettings().Ingest, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(bound) != 3 || bound[0].RunId != newer.RunId || bound[1].RunId != older.RunId || bound[2].RunId != outer.RunId {
		t.Fatalf("the bound runs %v", bound)
	}
	if bound[0].Tainted || !bound[2].Tainted {
		t.Error("the runs' taint as the store reads it")
	}
	if none, err := webSearchAncestorRunsOn(ctx, runs, table, DefaultSidecarSettings().Ingest, 10); err != nil || len(none) != 0 {
		t.Fatalf("a shell outside every harness: %v %v", none, err)
	}
	if _, err := webSearchAncestorRunsOn(ctx, runs, table, DefaultSidecarSettings().Ingest, 999); !errors.Is(err, ErrProcessUnknown) {
		t.Fatalf("an unread pid: %v", err)
	}
}

// The tools of a person's first talk are chosen before the device ever worked remotely, so with no ticket held: the search
// is among them where the policy that came with the app has its line. A policy without the line offers none.
func TestWebSearchIsOfferedBeforeTheFirstTicket(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, "{\"version\":1}")
	device := &webSearchSidecarPolicy{sidecar: world.core, settings: DefaultWebSearchSettings()}
	if device.Offered() {
		t.Fatal("offered by a policy with no search line")
	}
	line, err := WebSearchPolicyLineJson(testWebSearchLine(t))
	if err != nil {
		t.Fatal(err)
	}
	changes := testAttestFirstChanges()
	changes.Search, changes.Disclosures = line, append(changes.Disclosures, testAttestSearchDisclosures(t)...)
	testPlanRegisteredOffer(t, world, changes)
	gate, err := world.core.ComputePolicyGate()
	if err != nil {
		t.Fatal(err)
	}
	if gate.Ticket() != nil || !device.Offered() {
		t.Fatalf("with a ticket %t, offered %t", gate.Ticket() != nil, device.Offered())
	}
}
