package searchsigner

// The search engines one signer pays (decision 1498): each to its own addresses, under its own ceiling and daily cap,
// and one closed while the other is signed.

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A sign for label on engine to payTo, its response.
func (self *testSearchSignerWorld) signFor(engine string, label string, payTo sidecar.WebSearchAddress, amount uint64) *protocol.SearchSignResponse {
	self.t.Helper()
	sealed, _ := self.sealOn(engine, payTo, testSearchSignerNonce(label), amount)
	response, err := self.signOn(engine, testSearchSignerTicket(label), amount, sealed)
	if err != nil {
		self.t.Fatalf("%s: %v", label, err)
	}
	return response
}

// Fails unless label's sign on engine signs.
func (self *testSearchSignerWorld) requireSigned(engine string, label string, payTo sidecar.WebSearchAddress, amount uint64) {
	self.t.Helper()
	if response := self.signFor(engine, label, payTo, amount); len(response.GetSealedAuthorization()) == 0 {
		self.t.Fatalf("%s: %s refused %s", label, engine, response.GetRefusal())
	}
}

// Brave is paid at the one address the policy names, under its own ceiling; Parallel at any it makes. An engine the
// policy doesn't name is closed, and a request that names none is of no format.
func TestSearchSignerEngineItsOwnPayee(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	brave, another := testSearchSignerAddress("brave payee"), testSearchSignerAddress("another payee")
	world.requireSigned("brave", "one", brave, 5_000)
	world.requireSigned("parallel", "two", another, 10_000)
	closed := protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_ENGINE_CLOSED
	requireSearchSignRefusal(t, world.signFor("brave", "three", another, 5_000), nil, closed)
	requireSearchSignRefusal(t, world.signFor("brave", "four", brave, 7_501), nil, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_CEILING)
	requireSearchSignRefusal(t, world.signFor("another", "five", brave, 5_000), nil, closed)
	sealed, _ := world.sealOn("brave", brave, testSearchSignerNonce("six"), 5_000)
	if _, err := world.signOn("", testSearchSignerTicket("six"), 5_000, sealed); !errors.Is(err, ErrSearchSignerRequest) {
		t.Fatalf("a request that names no engine: %v", err)
	}
	// sealed for one engine, asked on the other: the seal doesn't open
	response, err := world.signOn("parallel", testSearchSignerTicket("six"), 5_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_SEAL_INVALID)
	if world.store.NonceCount() != 2 {
		t.Fatalf("%d nonces issued, want 2", world.store.NonceCount())
	}
}

// An engine this signer's settings leave out is closed alone; so is one that makes an address for each search while no
// facilitator is recorded, and it opens with the first.
func TestSearchSignerEngineClosedAlone(t *testing.T) {
	brave, payee := testSearchSignerAddress("brave payee"), testSearchSignerAddress("payee")
	closed := protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_ENGINE_CLOSED
	settings := DefaultSearchSignerSettings()
	settings.Enabled = true
	delete(settings.SearchEngines, "brave")
	world := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{settings: settings})
	requireSearchSignRefusal(t, world.signFor("brave", "one", brave, 5_000), nil, closed)
	world.requireSigned("parallel", "two", payee, 10_000)

	unrecorded := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{noFacilitator: true})
	requireSearchSignRefusal(t, unrecorded.signFor("parallel", "one", payee, 10_000), nil, closed)
	unrecorded.requireSigned("brave", "two", brave, 5_000)
	if err := unrecorded.signer.AddFacilitator(unrecorded.ctx, testSearchSignerAddress("facilitator")); err != nil {
		t.Fatal(err)
	}
	unrecorded.requireSigned("parallel", "three", payee, 10_000)
}

// An engine at its own daily cap is closed until the next UTC day, alarming, while the other is signed.
func TestSearchSignerEngineDayCap(t *testing.T) {
	settings := DefaultSearchSignerSettings()
	settings.Enabled = true
	settings.SearchEngines["brave"].DayMaxValue = 9_999
	world := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{settings: settings})
	brave := testSearchSignerAddress("brave payee")
	world.requireSigned("brave", "one", brave, 5_000)
	requireSearchSignRefusal(t, world.signFor("brave", "two", brave, 5_000), nil, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_ENGINE_CLOSED)
	if world.metrics.Value("urnetwork_compute_alarms_total", SearchSignerAlarmEngineDayCap) != 1 {
		t.Fatal("the cap did not alarm")
	}
	world.requireSigned("parallel", "three", testSearchSignerAddress("payee"), 10_000)
	world.clock.Advance(24 * time.Hour)
	world.requireSigned("brave", "four", brave, 5_000)
}

// A sanctions list that names an engine's own address closes the engine and alarms: no payee goes back, so the broker
// keeps no record against the network that searched.
func TestSearchSignerEnginePayeeListed(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	world.screen.Set(SearchSignerScreenRefused, nil)
	response := world.signFor("brave", "one", testSearchSignerAddress("brave payee"), 5_000)
	requireSearchSignRefusal(t, response, nil, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_ENGINE_CLOSED)
	if len(response.GetPayee()) != 0 {
		t.Fatal("the refusal names a payee")
	}
	if world.metrics.Value("urnetwork_compute_alarms_total", SearchSignerAlarmEnginePayee) != 1 {
		t.Fatal("a listed engine's address did not alarm")
	}
}

// Settings with an engine this build doesn't know, or at no cap, refuse the start.
func TestSearchSignerSettingsEngines(t *testing.T) {
	for name, engine := range map[string]*SearchSignerSearchEngineSettings{"another": {DayMaxValue: 1}, "brave": {}, "parallel": nil} {
		settings := DefaultSearchSignerSettings()
		settings.SearchEngines[name] = engine
		if err := settings.Validate(); err == nil {
			t.Errorf("%s: %+v was taken", name, engine)
		}
	}
}
