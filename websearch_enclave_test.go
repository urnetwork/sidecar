//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// Web search on the enclave leg (websearch_enclave.go; SRCH-M14-01): the sponsor's acknowledgment and never the
// network's; an enclave agent with no session attached refused with disclosure_required; MCP's surface through the
// container socket as a tainted run's, the socket letting no web search control method through; and the search leaving
// by the enclave daemon's own egress on auto, charged to the enclave's agent. The enclave daemon's own stack (ENC's
// reference provider) is not wired yet: these run on the tool and client with fakes.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// web_search serves the enclave profile beside the local one, one registration under one name.
func TestWebSearchEnclaveRegistered(t *testing.T) {
	spec, ok := harnessToolSpecs[WebSearchToolName]
	if !ok || !slices.Contains(spec.Profiles, HarnessProfileLocal) || !slices.Contains(spec.Profiles, HarnessProfileEnclave) || !spec.BuiltIn {
		t.Fatalf("web_search's registration %+v", spec)
	}
	// the registration helper adds the enclave once, and copies rather than writing through a caller's list
	local := []HarnessProfile{HarnessProfileLocal}
	added := RegisterWebSearchEnclaveTools(&HarnessToolSpec{Name: "synthetic", Profiles: local})
	if !slices.Equal(local, []HarnessProfile{HarnessProfileLocal}) || !slices.Equal(added.Profiles, []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}) {
		t.Fatalf("the profiles %v, the caller's %v", added.Profiles, local)
	}
	if again := RegisterWebSearchEnclaveTools(added); len(again.Profiles) != 2 {
		t.Fatalf("added twice: %v", again.Profiles)
	}
	if RegisterWebSearchEnclaveTools(nil) != nil {
		t.Fatal("a nil spec")
	}
}

// The sponsor's acknowledgment covers an enclave's search; the network's never does on an enclave, whose refusal then
// names the person's acknowledgment and asks no one, while a tagged sidecar that is no enclave keeps the network's.
func TestWebSearchEnclaveUsesSponsorAck(t *testing.T) {
	base := &testWebSearchDisclosures{version: 1, acknowledged: 1}
	enclave := true
	disclosures := &webSearchEnclaveDisclosures{base: base, enclave: func() bool { return enclave }}

	// the sponsor's, read from their vault as their other devices read it
	verdict, err := disclosures.Check(context.Background(), WebSearchDisclosureId(WebSearchEngineParallel))
	if err != nil || !verdict.Covered || verdict.Scope != ComputeDisclosureScopePerson {
		t.Fatalf("the sponsor's acknowledgment: %+v %v", verdict, err)
	}
	// the network's, on an enclave: no cover
	base.scope = ComputeDisclosureScopeNetwork
	verdict, err = disclosures.Check(context.Background(), WebSearchDisclosureId(WebSearchEngineParallel))
	if err != nil || verdict.Covered || verdict.Askable || verdict.InGrace || verdict.Scope != ComputeDisclosureScopePerson || verdict.Acknowledged != 0 {
		t.Fatalf("the network's on an enclave: %+v %v", verdict, err)
	}
	required := verdict.Required("summary")
	if !strings.Contains(required.Fix(), "ur disclosures ack search:parallel") || strings.Contains(required.Fix(), "--network") {
		t.Errorf("the refusal's fix %q", required.Fix())
	}
	// the base's own answer is left as it was
	if direct, _ := base.Check(context.Background(), WebSearchDisclosureId(WebSearchEngineParallel)); !direct.Covered || direct.Scope != ComputeDisclosureScopeNetwork {
		t.Fatalf("the base was written through: %+v", direct)
	}
	// a tagged sidecar that is no enclave keeps the network's acknowledgment
	enclave = false
	if verdict, err = disclosures.Check(context.Background(), WebSearchDisclosureId(WebSearchEngineParallel)); err != nil || !verdict.Covered || verdict.Scope != ComputeDisclosureScopeNetwork {
		t.Fatalf("a tagged sidecar: %+v %v", verdict, err)
	}

	// the surfaces' search on an enclave, the network's acknowledgment its only one: disclosure_required, nothing sent
	enclave = true
	searcher := &testWebSearchSearcher{answer: testWebSearchToolAnswer()}
	tool, err := NewWebSearchTool(&WebSearchToolArgs{Searcher: searcher, Policy: &testWebSearchToolPolicy{offered: true},
		Network: &testWebSearchNetwork{}, Disclosures: disclosures})
	if err != nil {
		t.Fatal(err)
	}
	_, err = tool.SearchSurface(context.Background(), &WebSearchSurfaceArgs{Surface: WebSearchSurfaceMcp, Queries: []string{"synthetic keyword query"}})
	var refused *DisclosureRequiredError
	if !errors.As(err, &refused) || refused.Scope != ComputeDisclosureScopePerson || searcher.count() != 0 {
		t.Fatalf("an enclave under the network's acknowledgment: %v", err)
	}
	// once the sponsor acknowledged it, as their vault shows
	base.scope = ComputeDisclosureScopePerson
	if _, err := tool.SearchSurface(context.Background(), &WebSearchSurfaceArgs{Surface: WebSearchSurfaceMcp, Queries: []string{"synthetic keyword query"}}); err != nil {
		t.Fatalf("the sponsor's acknowledgment: %v", err)
	}
}

// An enclave agent's run with no session attached gets disclosure_required at once, naming search:parallel, and nothing
// is searched; the run is not stopped by the tool, which HARN's loop has no stop for yet.
func TestWebSearchEnclaveUnattendedStops(t *testing.T) {
	world := newTestWebSearchToolWorld(t)
	world.disclosures.acknowledged = 0
	world.tool.disclosures = &webSearchEnclaveDisclosures{base: world.disclosures, enclave: func() bool { return true }}
	call := NewHarnessCall(&HarnessCallArgs{
		Run:        world.run,
		Profile:    HarnessProfileEnclave,
		ToolCallId: "call-enclave",
		ToolName:   WebSearchToolName,
		Ask: func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error) {
			t.Fatal("an unattended enclave run asked")
			return nil, nil
		},
		Attached: func() bool { return false },
	})
	spec := &HarnessToolSpec{Name: WebSearchToolName, Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}, BuiltIn: true,
		New: func(*Harness) (HarnessTool, error) { return world.tool, nil }}
	_, err := harnessRunToolCall(context.Background(), call, spec, world.tool, []byte(testWebSearchToolArgs), nil)
	var required *DisclosureRequiredError
	if !errors.As(err, &required) || required.Id != "search:parallel" || required.Version != 1 {
		t.Fatalf("an unattended enclave run: %v", err)
	}
	if world.searcher.count() != 0 || world.run.Tainted() {
		t.Fatal("a refused enclave search went or tainted its run")
	}
}

// MCP's web_search through the container socket answers as any MCP call, every call a tainted run's (§11.10): a URL
// or host the run may not fetch refuses, a search by words goes and its stub names the enclave's agent; the socket lets
// no web search control method through, so `ur web-search` in the agents' container reaches nothing.
func TestWebSearchEnclaveContainerSocketTaints(t *testing.T) {
	searcher := &testWebSearchSearcher{answer: testWebSearchToolAnswer()}
	tool, err := NewWebSearchTool(&WebSearchToolArgs{Searcher: searcher, Policy: &testWebSearchToolPolicy{offered: true},
		Network: &testWebSearchNetwork{}, Disclosures: &testWebSearchDisclosures{version: 1, acknowledged: 1}})
	if err != nil {
		t.Fatal(err)
	}
	enclaveAgentId, runId := NewId(), NewId()
	_, err = tool.SearchSurface(context.Background(), &WebSearchSurfaceArgs{Surface: WebSearchSurfaceMcp, Queries: []string{"read https://docs.example.org/a"},
		AgentId: &enclaveAgentId, RunId: &runId, Tainted: true})
	if WebSearchErrorCode(err) != WebSearchCodeUnlistedUrl || searcher.count() != 0 {
		t.Fatalf("a tainted container call naming a URL: %v", err)
	}
	answer, err := tool.SearchSurface(context.Background(), &WebSearchSurfaceArgs{Surface: WebSearchSurfaceMcp, Queries: []string{"synthetic keyword query"},
		AgentId: &enclaveAgentId, RunId: &runId, Tainted: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(answer.Stub.Payments) != 1 || answer.Stub.Payments[0].AgentId == nil || *answer.Stub.Payments[0].AgentId != enclaveAgentId ||
		searcher.queries[0].AgentId == nil || *searcher.queries[0].AgentId != enclaveAgentId {
		t.Fatalf("the enclave agent's search %+v", answer.Stub.Payments)
	}
	if enclaveContainerSocketMethodAllowed(DaemonModeControl, DaemonMethodWebSearch) {
		t.Fatal("the container socket lets web_search's control method through")
	}
}

// A dialer that records what each session asked for and gives none.
type testWebSearchEnclaveDialer struct {
	stateLock sync.Mutex
	asked     []*WebSearchSessionArgs
}

func (self *testWebSearchEnclaveDialer) Session(ctx context.Context, args *WebSearchSessionArgs) (WebSearchSession, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, args)
	return nil, ErrWebSearchNoEgress
}

// A budget that admits every hold, recording whose.
type testWebSearchEnclaveBudget struct {
	stateLock  sync.Mutex
	agentIds   []*Id
	runBudgets []*ComputeBudget
}

// Admits the hold, noting its agent and its run's budgets.
func (self *testWebSearchEnclaveBudget) Hold(ctx context.Context, holdId Id, agentId *Id, runBudgets []*ComputeBudget, priceNanoUsd int64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.agentIds = append(self.agentIds, agentId)
	self.runBudgets = append(self.runBudgets, runBudgets...)
	return nil
}

func (self *testWebSearchEnclaveBudget) Settle(holdId Id, priceNanoUsd int64) error {
	return nil
}

func (self *testWebSearchEnclaveBudget) Release(holdId Id) error {
	return nil
}

// The terms of a network that accepted them, its searches open.
type testWebSearchOpenTerms struct{}

func (testWebSearchOpenTerms) Terms(ctx context.Context) (*ComputeTerms, error) {
	return &ComputeTerms{TermsVersion: 1, WebSearchClause: &ComputeTermsClause{Version: 1, Text: "synthetic terms"},
		SearchAccepted: true, SearchCurrent: true, SearchOpen: true}, nil
}

// A broker that takes the device's searches, none of which gets as far as a payment here.
type testWebSearchEnclaveBroker struct{}

func (self *testWebSearchEnclaveBroker) CheckAdmission(ctx context.Context) error {
	return nil
}

func (self *testWebSearchEnclaveBroker) Authorize(ctx context.Context, request *protocol.ComputeSearchAuthorizeRequest) (*protocol.ComputeSearchAuthorizeResponse, error) {
	return nil, errors.New("no broker in this test")
}

func (self *testWebSearchEnclaveBroker) ReportOutcomes(ctx context.Context, request *protocol.ComputeSearchOutcomesRequest) error {
	return errors.New("no broker in this test")
}

// The enclave agent's search leaves through the enclave daemon's own client, asking its egress for auto whatever the
// network's egress mode, and holds its price under the enclave's agent; with no egress it is unavailable before a byte
// leaves.
func TestWebSearchEnclaveAutoEgress(t *testing.T) {
	dialer, budget := &testWebSearchEnclaveDialer{}, &testWebSearchEnclaveBudget{}
	client, err := NewWebSearchClient(&WebSearchClientArgs{
		Policy: &testWebSearchToolPolicy{offered: true},
		Terms:  testWebSearchOpenTerms{},
		Broker: &testWebSearchEnclaveBroker{},
		Dialer: dialer,
		Budget: budget,
	})
	if err != nil {
		t.Fatal(err)
	}
	world := newTestWebSearchToolWorld(t)
	world.tool.searcher = client
	call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileEnclave, ToolCallId: "call-egress", ToolName: WebSearchToolName,
		Attached: func() bool { return false }})
	_, err = world.tool.Execute(harnessCallContext(context.Background(), call), "call-egress", []byte(testWebSearchToolArgs), nil)
	if WebSearchErrorCode(err) != WebSearchCodeUnavailable {
		t.Fatalf("no egress: %v", err)
	}
	if len(dialer.asked) != 1 || dialer.asked[0].Egress != AclComputeEgressAuto {
		t.Fatalf("the egress asked %+v", dialer.asked)
	}
	agentId := call.AgentId()
	if len(budget.agentIds) != 1 || budget.agentIds[0] == nil || *budget.agentIds[0] != agentId {
		t.Fatalf("held under %v, the run's agent %s", budget.agentIds, agentId)
	}
}
