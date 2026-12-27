package computeservice

// Web search's two engines at the broker (decision 1498): each held, priced and counted by itself, and one closed alone.

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Brave's search holds its own price, $0.006, under Brave's code, and its ticket goes to the signer naming Brave;
// Parallel's holds $0.012 under its own.
func TestSearchEnginesHoldTheirOwnPrice(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	ledger := &testCommunitySearchLedger{fakeComputeSearchLedger: fixture.ledger}
	fixture.engine.deps.SearchLedger = ledger
	for _, request := range []*protocol.ComputeSearchAuthorizeRequest{
		fixture.braveRequest(testSearchRequestId("brave"), 1), fixture.request(testSearchRequestId("parallel"), 1),
	} {
		if recorder, _ := fixture.authorize(request); recorder.Code != http.StatusOK {
			t.Fatalf("%s answered %d %s", request.GetEngine(), recorder.Code, recorder.Body.String())
		}
	}
	holds := ledger.holdList()
	signs := fixture.signer.signList()
	if len(holds) != 2 || len(signs) != 2 {
		t.Fatalf("%d holds and %d signs", len(holds), len(signs))
	}
	if holds[0].Provider != ComputeProviderCodeBrave || holds[0].HoldNanoUsd != 6_000_000 ||
		holds[1].Provider != ComputeProviderCodeParallel || holds[1].HoldNanoUsd != 12_000_000 {
		t.Fatalf("the holds: %+v, %+v", holds[0], holds[1])
	}
	if signs[0].GetEngine() != sidecar.WebSearchEngineBrave || signs[0].GetAmount() != 5_000 ||
		signs[1].GetEngine() != sidecar.WebSearchEngineParallel || signs[1].GetAmount() != 10_000 {
		t.Fatalf("the signs: %v, %v", signs[0], signs[1])
	}
}

// An engine whose gate failed, is suspended or was never passed is closed alone, by the one reason that lets the
// device's next engine take over, and nothing is held for it; statuses that don't read refuse both as capacity, on
// which no engine takes over.
func TestSearchEngineClosedAlone(t *testing.T) {
	for _, status := range []ComputeProviderStatus{ComputeProviderStatusListed, ComputeProviderStatusSuspended, ComputeProviderStatusOut} {
		fixture := newComputeSearchFixture(t, &computeSearchFixtureOptions{providers: func(ctx context.Context) (map[ComputeProviderId]ComputeProviderStatus, error) {
			return map[ComputeProviderId]ComputeProviderStatus{ComputeProviderIdBrave: status, ComputeProviderIdParallel: ComputeProviderStatusGated}, nil
		}})
		recorder, _ := fixture.authorize(fixture.braveRequest(testSearchRequestId("closed"), 1))
		requireComputeSearchRefusal(t, recorder, ComputeRefusalSearchOff, sidecar.WebSearchReasonEngine)
		if fixture.ledger.openCount() != 0 || len(fixture.signer.signList()) != 0 {
			t.Fatalf("%s: a closed engine's search was held or signed", status)
		}
		if recorder, _ := fixture.authorize(fixture.request(testSearchRequestId("open"), 1)); recorder.Code != http.StatusOK {
			t.Fatalf("%s: the other engine answered %d %s", status, recorder.Code, recorder.Body.String())
		}
	}
	unread := newComputeSearchFixture(t, &computeSearchFixtureOptions{providers: func(ctx context.Context) (map[ComputeProviderId]ComputeProviderStatus, error) {
		return nil, errors.New("the rows don't read")
	}})
	recorder, _ := unread.authorize(unread.braveRequest(testSearchRequestId("unread"), 1))
	requireComputeSearchRefusal(t, recorder, ComputeRefusalCapacity, ComputeSearchCapacityReasonGate)
}

// An engine the signed line or the catalog version leaves out is closed alone too.
func TestSearchEngineTheLineLeavesOut(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	line := *fixture.line
	line.Engines = fixture.line.Engines[1:]
	lineJson, err := sidecar.WebSearchPolicyLineJson(&line)
	if err != nil {
		t.Fatal(err)
	}
	fixture.setPolicy(&sidecar.ComputePolicy{Search: lineJson})
	recorder, _ := fixture.authorize(fixture.braveRequest(testSearchRequestId("left out"), 1))
	requireComputeSearchRefusal(t, recorder, ComputeRefusalSearchOff, sidecar.WebSearchReasonEngine)
	if recorder, _ := fixture.authorize(fixture.request(testSearchRequestId("still in"), 1)); recorder.Code != http.StatusOK {
		t.Fatalf("the other engine answered %d %s", recorder.Code, recorder.Body.String())
	}
}

// A retry names its admission's engine: the same request id and attempt on the other engine is refused before the
// signer sees it.
func TestSearchRetryNamesItsEngine(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	requestId := testSearchRequestId("two engines")
	first := fixture.request(requestId, 1)
	first.Amount = 5_000
	if recorder, _ := fixture.authorize(first); recorder.Code != http.StatusOK {
		t.Fatalf("answered %d %s", recorder.Code, recorder.Body.String())
	}
	recorder, _ := fixture.authorize(fixture.braveRequest(requestId, 1))
	requireComputeSearchRefusal(t, recorder, ComputeRefusalInvalid, ComputeSearchInvalidReasonRetry)
	if signs := len(fixture.signer.signList()); signs != 1 {
		t.Fatalf("%d signs", signs)
	}
}

// Outcomes count by engine beside the totals, never past them, an unknown engine's and a second entry's left out; the
// reasons an engine was passed over count too, bounded, and a payee the policy doesn't name alarms.
func TestSearchOutcomesByEngine(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	fixture.authorize(fixture.request(testSearchRequestId("counted 1"), 1))
	request := fixture.request(testSearchRequestId("counted 2"), 1)
	request.Outcomes = &protocol.SearchOutcomes{Ok: 2, Engines: []*protocol.SearchEngineOutcomes{
		{Engine: sidecar.WebSearchEngineBrave, Ok: 1, Timeout: 9, PassedPayee: 2, PassedClosed: 1 << 30},
		{Engine: sidecar.WebSearchEngineBrave, Ok: 1},
		{Engine: "another", Ok: 1},
		{Engine: sidecar.WebSearchEngineParallel, Ok: 5},
	}}
	if recorder, _ := fixture.authorize(request); recorder.Code != http.StatusOK {
		t.Fatalf("answered %d %s", recorder.Code, recorder.Body.String())
	}
	for _, want := range []struct {
		engine, class string
		count         float64
	}{
		{engine: "brave", class: "ok", count: 1}, {engine: "brave", class: "timeout", count: 0},
		{engine: "brave", class: "passed_payee", count: 2}, {engine: "brave", class: "passed_closed", count: 1000},
		{engine: "parallel", class: "ok", count: 1}, {engine: "another", class: "ok", count: 0},
	} {
		if got := fixture.metrics.Value("urnetwork_compute_search_engine_outcomes_total", want.engine, want.class); got != want.count {
			t.Errorf("%s's %s counts %v, want %v", want.engine, want.class, got, want.count)
		}
	}
	if fixture.metrics.Value("urnetwork_compute_search_outcomes_total", "ok") != 2 {
		t.Error("the total isn't the report's")
	}
	if fixture.metrics.Value("urnetwork_compute_alarms_total", computeAlarmSearchPayeeChanged) != 1 {
		t.Error("a payee the policy doesn't name did not alarm")
	}
}

// An engine this build doesn't know, or at no price, refuses the start.
func TestSearchSettingsEngines(t *testing.T) {
	for _, amounts := range []map[string]uint64{nil, {"another": 5_000}, {sidecar.WebSearchEngineBrave: 0}} {
		settings := DefaultComputeSearchSettings()
		settings.GatewayAmounts = amounts
		if err := settings.Validate(); err == nil {
			t.Errorf("%v was taken", amounts)
		}
	}
	settings := DefaultComputeSearchSettings()
	if err := settings.Validate(); err != nil || settings.SignerTimeout < time.Second {
		t.Fatal(err)
	}
}
