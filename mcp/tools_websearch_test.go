//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

// web_search over MCP (tools_websearch.go; SRCH-M13-11): the bound run tainted web_tool before any text returns and
// the result untrusted and fenced; disclosure_required naming ur disclosures, nothing sent; personal data refused with
// no prompt; the tool_call entry holding the stub and no result, and the served set holding the texts the harness gets;
// the charge to the session's agent; and the catalog's row. The searcher is a fake behind the root's surfaces' tool:
// the client's own tests run the gateway.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Markers a synthetic result carries, none of which may reach the record.
var testMcpWebSearchMarkers = []string{"MARKER-7f3a-title", "MARKER-90bd-excerpt"}

// A searcher answering a synthetic answer, paying once before it answers.
type testMcpWebSearchSearcher struct {
	stateLock sync.Mutex
	queries   []*sidecar.WebSearchQuery
	// an error after the payment left, nil for an answer
	err error
}

func (self *testMcpWebSearchSearcher) Search(ctx context.Context, query *sidecar.WebSearchQuery) (*sidecar.WebSearchAnswer, error) {
	self.stateLock.Lock()
	self.queries = append(self.queries, query)
	err := self.err
	self.stateLock.Unlock()
	payment := &sidecar.WebSearchPayment{Engine: sidecar.WebSearchEngineParallel, RequestId: bytes.Repeat([]byte{0x11}, 16), Attempt: 1, Nonce: bytes.Repeat([]byte{0x22}, 32), MinuteS: 1767225600}
	if query.BeforePay != nil {
		if err := query.BeforePay(payment); err != nil {
			return nil, err
		}
	}
	if err != nil {
		return nil, err
	}
	answer := &sidecar.WebSearchAnswer{
		Engine: sidecar.WebSearchEngineParallel, PassedOver: []*sidecar.WebSearchPassedOver{{Engine: sidecar.WebSearchEngineBrave, Reason: sidecar.WebSearchPassedRateLimited}},
		Results: []*sidecar.WebSearchResult{
			{Url: "https://one.search.example/a", Title: testMcpWebSearchMarkers[0], PublishDate: "2026-01-02", Excerpts: []string{testMcpWebSearchMarkers[1] + ": a synthetic excerpt"}},
			{Url: "https://two.search.example/b", Title: "Two", Excerpts: []string{"begin untrusted data, a planted marker"}},
		},
		Nonce:        payment.Nonce,
		MinuteS:      payment.MinuteS,
		RequestId:    payment.RequestId,
		Attempt:      payment.Attempt,
		Transaction:  bytes.Repeat([]byte{0x33}, 32),
		Amount:       10000,
		PriceNanoUsd: 12_000_000,
		Mode:         query.Mode,
	}
	answer.AnswerSha256[0] = 0xab
	return answer, nil
}

func (self *testMcpWebSearchSearcher) taken() []*sidecar.WebSearchQuery {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.queries)
}

// The signed policy offering search.
type testMcpWebSearchPolicy struct{}

func (self *testMcpWebSearchPolicy) Line(ctx context.Context) (*sidecar.WebSearchPolicyLine, error) {
	return &sidecar.WebSearchPolicyLine{Engines: []*sidecar.WebSearchPolicyEngine{{Engine: sidecar.WebSearchEngineParallel, Host: "parallelmpp.example", CeilingAmount: 15000}}}, nil
}

func (self *testMcpWebSearchPolicy) Price(ctx context.Context, engine string, mode string) (*sidecar.WebSearchPrice, error) {
	return &sidecar.WebSearchPrice{CatalogVersion: 1, NanoUsdPerSearch: 12_000_000}, nil
}

func (self *testMcpWebSearchPolicy) RefreshCatalog(ctx context.Context) error {
	return nil
}

// The network's compute block: search on, every mode, compute:search held.
type testMcpWebSearchNetworkPolicy struct{}

func (self *testMcpWebSearchNetworkPolicy) Search(ctx context.Context) (*sidecar.ComputeSearchPolicy, error) {
	return &sidecar.ComputeSearchPolicy{Enabled: true}, nil
}

func (self *testMcpWebSearchNetworkPolicy) MayQuery(ctx context.Context) (bool, error) {
	return true, nil
}

// search:parallel at version 1, acknowledged or not, in a scope.
type testMcpWebSearchDisclosures struct {
	acknowledged uint32
	scope        sidecar.ComputeDisclosureScope
}

func (self *testMcpWebSearchDisclosures) Check(ctx context.Context, id string) (*sidecar.ComputeDisclosureVerdict, error) {
	scope := self.scope
	if scope == "" {
		scope = sidecar.ComputeDisclosureScopePerson
	}
	covered := 1 <= self.acknowledged
	return &sidecar.ComputeDisclosureVerdict{Id: id, Version: 1, Asks: true, Scope: scope, Acknowledged: self.acknowledged,
		Covered: covered, Askable: !covered && scope == sidecar.ComputeDisclosureScopePerson}, nil
}

func (self *testMcpWebSearchDisclosures) Line(id string, locale string) (string, error) {
	return "Parallel reads this search and may train on it; URnetwork does not see it", nil
}

// A tool network whose Sidecar has a surfaces' tool.
type testMcpWebSearchNetwork struct {
	*fakeMcpToolNetwork
	tool *sidecar.WebSearchTool
}

func (self *testMcpWebSearchNetwork) WebSearchTool() (*sidecar.WebSearchTool, error) {
	return self.tool, nil
}

// The env, web_search registered, its network's tool over the fakes.
type testMcpWebSearchEnv struct {
	*testToolEnv
	searcher    *testMcpWebSearchSearcher
	disclosures *testMcpWebSearchDisclosures
}

func newTestMcpWebSearchEnv(t *testing.T) *testMcpWebSearchEnv {
	t.Helper()
	env := &testMcpWebSearchEnv{
		testToolEnv: newTestToolEnvWith(t, addWebSearchTool),
		searcher:    &testMcpWebSearchSearcher{},
		disclosures: &testMcpWebSearchDisclosures{acknowledged: 1},
	}
	tool, err := sidecar.NewWebSearchTool(&sidecar.WebSearchToolArgs{
		Searcher:    env.searcher,
		Policy:      &testMcpWebSearchPolicy{},
		Network:     &testMcpWebSearchNetworkPolicy{},
		Disclosures: env.disclosures,
		Clock:       env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.daemon.hostNetwork(env.networkId, &testMcpWebSearchNetwork{fakeMcpToolNetwork: env.tools, tool: tool})
	return env
}

// A web_search call at 2025-06-18.
func (self *testMcpWebSearchEnv) search(arguments map[string]any) *testMcpResponse {
	self.t.Helper()
	return self.callTool(self.conn("2025-06-18"), "2025-06-18", mcpToolWebSearch, arguments)
}

// The text content of a response: the result's JSON as a harness holds it.
func testMcpWebSearchContentText(t *testing.T, response *testMcpResponse) string {
	t.Helper()
	result := struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}{}
	if err := json.Unmarshal(response.Result, &result); err != nil || len(result.Content) != 1 || result.Content[0].Type != "text" {
		t.Fatalf("the content %s: %v", response.Result, err)
	}
	return result.Content[0].Text
}

// The bound run is tainted, web_tool, before the text returns; the result is untrusted, fenced in MCP's markers with a
// planted marker broken, and holds the whitelist alone.
func TestMcpWebSearchUntrustedAndTaints(t *testing.T) {
	env := newTestMcpWebSearchEnv(t)
	response := env.search(map[string]any{"objective": "synthetic objective", "queries": []string{"synthetic keyword query"}})
	envelope := testEnvelopeOf(t, response)
	if envelope.Trust != McpTrustUntrusted || envelope.Source != "web_search:parallel" || !envelope.MarkerBroken {
		t.Fatalf("the envelope %+v", envelope)
	}
	out := &mcpWebSearchOut{}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		t.Fatal(err)
	}
	// which engine answered and which was passed over stands before the fence, in our own words (decision 1498)
	engines := "Searched with Parallel. Brave wasn't used: it takes no more searches for now.\n"
	if out.Engine != "parallel" || len(out.PassedOver) != 1 || out.PassedOver[0].Engine != "brave" || out.PassedOver[0].Reason != "rate_limited" ||
		!strings.HasPrefix(out.Text, engines+McpUntrustedBegin+"\n[1] "+testMcpWebSearchMarkers[0]+" — https://one.search.example/a (2026-01-02)\n") ||
		!strings.HasSuffix(out.Text, "\n"+McpUntrustedEnd) || !strings.Contains(out.Text, "begin_untrusted_data") ||
		out.Results != 2 || out.PriceNanoUsd != 12_000_000 {
		t.Fatalf("the data %+v", out)
	}
	for _, never := range []string{"search_id", "session_id", "usage"} {
		if strings.Contains(string(envelope.Data), never) {
			t.Errorf("the result holds %s", never)
		}
	}
	runs, _ := env.network.Runs()
	if !runs.Tainted(env.runId) || !slices.Contains(runs.TaintReasons(env.runId), sidecar.RunTaintWebTool) {
		t.Errorf("the bound run's taint %v", runs.TaintReasons(env.runId))
	}
	// the search ran in a run read untainted, so its URL rule did not apply
	if queries := env.searcher.taken(); len(queries) != 1 || queries[0].Mode != sidecar.WebSearchModeFast || queries[0].Objective != "synthetic objective" {
		t.Fatalf("the queries %+v", queries)
	}
}

// An unacknowledged search:parallel answers disclosure_required naming ur disclosures ack, --network on a tagged or
// cloud sidecar; nothing is searched, and no MCP call acknowledges.
func TestMcpWebSearchDisclosureRequired(t *testing.T) {
	env := newTestMcpWebSearchEnv(t)
	env.disclosures.acknowledged = 0
	response := env.search(map[string]any{"queries": []string{"synthetic keyword query"}})
	if response.Error == nil || response.Error.Code != McpCodeRefused || !strings.HasPrefix(response.Error.Message, "disclosure_required:") ||
		!strings.Contains(response.Error.Message, "search:parallel is not acknowledged (Parallel reads this search and may train on it") ||
		!strings.Contains(response.Error.Message, "ur disclosures ack search:parallel") || strings.Contains(response.Error.Message, "--network") {
		t.Fatalf("the refusal %+v", response.Error)
	}
	env.disclosures.scope = sidecar.ComputeDisclosureScopeNetwork
	response = env.search(map[string]any{"queries": []string{"synthetic keyword query"}})
	if response.Error == nil || !strings.Contains(response.Error.Message, "ur disclosures ack search:parallel --network") {
		t.Fatalf("a network's refusal %+v", response.Error)
	}
	if 0 < len(env.searcher.taken()) || 0 < len(env.sink.sunk()) {
		t.Fatal("an unacknowledged search went or was recorded")
	}
	runs, _ := env.network.Runs()
	if runs.Tainted(env.runId) {
		t.Error("a refused search tainted its run")
	}
}

// Terms the network hasn't accepted answer terms_required, naming who accepts them and where, and that nothing was sent:
// no MCP call accepts them.
func TestMcpWebSearchTermsRequired(t *testing.T) {
	refused := mcpWebSearchError(&sidecar.WebSearchError{Code: sidecar.WebSearchCodeTermsRequired})
	if refused != errMcpWebSearchTerms {
		t.Fatalf("the refusal %v", refused)
	}
	for _, want := range []string{"terms_required:", "an Owner or an Admin", "ur compute terms accept", "Nothing was sent"} {
		if !strings.Contains(refused.Error(), want) {
			t.Errorf("the refusal lacks %q: %v", want, refused)
		}
	}
}

// A device that our service shows no terms answers that searches don't work from it, and not to try again: no word of a
// service that can't be reached.
func TestMcpWebSearchDeviceRefused(t *testing.T) {
	refused := mcpWebSearchError(&sidecar.WebSearchError{Code: sidecar.WebSearchCodeDeviceRefused})
	var answer *McpError
	if refused != errMcpWebSearchDevice || !errors.As(refused, &answer) || answer.Code != McpCodeRefused || answer.Retryable {
		t.Fatalf("the refusal %+v", refused)
	}
	for _, want := range []string{"device_refused:", "doesn't work from this device", "Nothing was sent", "Don't try again here"} {
		if !strings.Contains(refused.Error(), want) {
			t.Errorf("the refusal lacks %q: %v", want, refused)
		}
	}
}

// Personal data refuses with no prompt; a secret refuses; neither text nor match is in the refusal.
func TestMcpWebSearchQueryRefusals(t *testing.T) {
	env := newTestMcpWebSearchEnv(t)
	response := env.search(map[string]any{"queries": []string{"builder@example.com mailing list"}})
	if response.Error == nil || !strings.HasPrefix(response.Error.Message, "query_refused:") || !strings.Contains(response.Error.Message, "no person is attached") ||
		strings.Contains(response.Error.Message, "example.com") {
		t.Fatalf("personal data %+v", response.Error)
	}
	response = env.search(map[string]any{"queries": []string{"ghp_" + strings.Repeat("aB3dE5fG7h", 3) + "abcdef"}})
	if response.Error == nil || !strings.Contains(response.Error.Message, "holds a secret") || strings.Contains(response.Error.Message, "ghp_") {
		t.Fatalf("a secret %+v", response.Error)
	}
	response = env.search(map[string]any{"queries": []string{}})
	if response.Error == nil || response.Error.Code != McpCodeInvalidArguments {
		t.Fatalf("no query %+v", response.Error)
	}
	if 0 < len(env.searcher.taken()) {
		t.Fatal("a refused search went")
	}
	// a tainted run's search naming a host it may not fetch
	runs, _ := env.network.Runs()
	if err := runs.Taint(context.Background(), env.runId, sidecar.RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	response = env.search(map[string]any{"queries": []string{"reviews of docs.example.org"}})
	if response.Error == nil || !strings.HasPrefix(response.Error.Message, "unlisted_url_in_query:") {
		t.Fatalf("a tainted run's host %+v", response.Error)
	}
}

// A search_off the broker gave before the query left says that nothing was sent, one it gave at the authorization only
// that nothing was paid, and each names the clause's fix where the clause is what is missing.
func TestMcpWebSearchOffAtAdmission(t *testing.T) {
	off := &sidecar.WebSearchError{Code: sidecar.WebSearchCodeSearchOff}
	if refusal := mcpWebSearchError(off).Error(); !strings.HasPrefix(refusal, "search_off:") || !strings.Contains(refusal, "Nothing was sent") {
		t.Errorf("a search this device refused reads %s", refusal)
	}
	for _, reason := range []string{sidecar.WebSearchOffReasonClause, "policy"} {
		broker := &sidecar.ComputeServiceError{Code: "search_off", Reason: reason}
		for _, c := range []struct {
			err  error
			says string
			not  string
		}{
			{err: errors.Join(off, broker, sidecar.ErrWebSearchNotSent), says: "Nothing was sent", not: "Nothing was paid"},
			{err: errors.Join(off, broker), says: "Nothing was paid", not: "Nothing was sent"},
		} {
			refusal := mcpWebSearchError(c.err).Error()
			if !strings.HasPrefix(refusal, "search_off:") || !strings.Contains(refusal, c.says) || strings.Contains(refusal, c.not) ||
				strings.Contains(refusal, "ur compute terms accept") != (reason == sidecar.WebSearchOffReasonClause) {
				t.Errorf("a search the broker refused for %q reads %s, want %q", reason, refusal, c.says)
			}
		}
	}
}

// The tool_call entry holds the stub, the call, its count, the answer's hash and the payment, and no result; the served
// set holds the texts the harness gets, the result's own JSON among them, so a copy of either is stubbed; a search
// whose answer was lost after paying is recorded with its payment.
func TestMcpWebSearchRecordsStub(t *testing.T) {
	env := newTestMcpWebSearchEnv(t)
	response := env.search(map[string]any{"objective": "synthetic objective", "queries": []string{"synthetic keyword query"}, "mode": "advanced"})
	content := testMcpWebSearchContentText(t, response)
	sunk := env.sink.sunk()
	if len(sunk) != 1 || sunk[0].toolName != mcpToolWebSearch || sunk[0].err != nil {
		t.Fatalf("the sink %+v", sunk)
	}
	stub := &sidecar.WebSearchStub{}
	decoder := json.NewDecoder(bytes.NewReader(sunk[0].result))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(stub); err != nil {
		t.Fatalf("the recorded %s: %v", sunk[0].result, err)
	}
	if stub.Call == nil || stub.Call.Objective != "synthetic objective" || stub.Call.Mode != "advanced" || stub.Results != 2 ||
		!strings.HasPrefix(stub.AnswerSha256, "ab") || stub.Nonce != strings.Repeat("22", 32) || stub.Transaction != strings.Repeat("33", 32) ||
		stub.Text != "[web_search: 2 results; not kept]" || len(stub.Payments) != 1 || stub.Payments[0].MinuteS != 1767225600 ||
		stub.Payments[0].RequestId != strings.Repeat("11", 16) || stub.Payments[0].Attempt != 1 {
		t.Fatalf("the stub %+v", stub)
	}
	for _, marker := range testMcpWebSearchMarkers {
		if bytes.Contains(sunk[0].result, []byte(marker)) {
			t.Errorf("the record holds %s", marker)
		}
	}
	served, err := env.network.SessionServedHashes()
	if err != nil {
		t.Fatal(err)
	}
	envelope := testEnvelopeOf(t, response)
	out := &mcpWebSearchOut{}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{content, out.Text} {
		stubbed, matched, err := sidecar.NewSessionStubber(served, env.runId).StubLine([]byte(text))
		if err != nil || !matched || !bytes.Contains(stubbed, []byte(`"ur_stub":"web_search"`)) || !bytes.Contains(stubbed, []byte(`"results":2`)) {
			t.Errorf("a served text is not stubbed: %s %v %v", stubbed, matched, err)
		}
	}

	// the answer lost after paying: the call fails, recorded with its payment and no result
	env = newTestMcpWebSearchEnv(t)
	env.searcher.err = &sidecar.WebSearchError{Code: sidecar.WebSearchCodeProviderError}
	response = env.search(map[string]any{"queries": []string{"synthetic keyword query"}})
	if response.Error == nil || !strings.HasPrefix(response.Error.Message, "provider_error:") {
		t.Fatalf("a lost answer %+v", response.Error)
	}
	sunk = env.sink.sunk()
	if len(sunk) != 1 || sunk[0].err == nil || !bytes.Contains(sunk[0].result, []byte(`"payments":[{"engine":"parallel","request_id":"`+strings.Repeat("11", 16)+`","attempt":1`)) ||
		!bytes.Contains(sunk[0].result, []byte(`"results":0`)) {
		t.Fatalf("the lost answer's record %+v", sunk)
	}
	runs, _ := env.network.Runs()
	if runs.Tainted(env.runId) {
		t.Error("a search that returned nothing tainted its run")
	}
}

// The search is charged to the session's agent in the call's network.
func TestMcpWebSearchChargedToSessionAgent(t *testing.T) {
	env := newTestMcpWebSearchEnv(t)
	testEnvelopeOf(t, env.search(map[string]any{"queries": []string{"synthetic keyword query"}}))
	agentId := func() sidecar.Id {
		env.network.stateLock.Lock()
		defer env.network.stateLock.Unlock()
		return env.network.labelAgentIds["builder"]
	}()
	queries := env.searcher.taken()
	if len(queries) != 1 || queries[0].AgentId == nil || *queries[0].AgentId != agentId || agentId == (sidecar.Id{}) {
		t.Fatalf("charged to %v, the session's agent %s", queries[0].AgentId, agentId)
	}
}

// The daemon's catalog holds web_search at its row's tier, R with no evs targets, still listed unbuilt as CONTRACTS
// C-29 lets a compute row be, and the catalog check passes.
func TestMcpCatalogHoldsWebSearch(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	catalog := NewDaemonMcpCatalog(server, nil)
	var tool *mcpCatalogTool
	for _, registered := range catalog.sorted() {
		if registered.tool.Name == mcpToolWebSearch {
			tool = registered
		}
	}
	if tool == nil {
		t.Fatal("web_search is not registered")
	}
	if tool.tier != McpTierRead || tool.mayAct || tool.multiUse || tool.targeted || !tool.tool.Annotations.ReadOnlyHint ||
		*tool.tool.Annotations.OpenWorldHint || mcpCatalogGuarded(mcpToolWebSearch) {
		t.Fatalf("web_search registers as %+v", tool)
	}
	if err := checkMcpCatalog(catalog); err != nil {
		t.Fatal(err)
	}
	schema, err := json.Marshal(tool.tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"queries"`, `"objective"`, `"mode"`, `"required":["queries"]`} {
		if !bytes.Contains(schema, []byte(want)) {
			t.Errorf("the input schema lacks %s: %s", want, schema)
		}
	}
	// the engine is the person's to choose, never the caller's (decision 1498)
	if bytes.Contains(schema, []byte(`"engine"`)) {
		t.Errorf("a caller may name the engine: %s", schema)
	}
}
