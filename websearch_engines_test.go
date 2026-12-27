//go:build !ios_extension && !sidecar_http

package sidecar_test

// Two engines behind one search (decision 1498), on computetest.FakeBrave and FakeParallel over one FakeBase: Brave asked
// first and paid at its one address, Parallel only where Brave takes no search and before a payment left, each search
// paid once, and every answer and refusal naming who was asked. The client's own rules on one engine are
// websearch_client_test.go's.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// What a search came to: who answered, or the refusal's code and engine, then each engine passed over with why.
func testWebSearchCameTo(answer *sidecar.WebSearchAnswer, err error) string {
	parts, passed := []string{}, []*sidecar.WebSearchPassedOver{}
	if refusal, ok := err.(*sidecar.WebSearchError); ok {
		parts, passed = append(parts, refusal.Code, refusal.Engine), refusal.PassedOver
	} else if err != nil {
		return err.Error()
	} else {
		parts, passed = append(parts, answer.Engine), answer.PassedOver
	}
	for _, one := range passed {
		parts = append(parts, one.Engine+"="+one.Reason)
	}
	return strings.Join(parts, " ")
}

func testWebSearchBothWorld(t *testing.T) *testWebSearchWorld {
	t.Helper()
	return newTestWebSearchWorld(t, &testWebSearchWorldArgs{brave: true})
}

// What each gateway was asked and settled: Brave's requests and settlements, then Parallel's.
func (self *testWebSearchWorld) traffic() [4]int {
	return [4]int{len(self.brave.Requests()), len(self.brave.Settlements()), len(self.parallel.Requests()), len(self.parallel.Settlements())}
}

// One search, and what it came to.
func (self *testWebSearchWorld) cameTo(query *sidecar.WebSearchQuery) string {
	return testWebSearchCameTo(self.client.Search(self.t.Context(), query))
}

// A search goes to Brave alone: GET with the documented parameters, the queries as one, no objective, no key, URnetwork
// named, one payment of the offer's amount to the address the line pins, and the answer's passages with their dates. The
// broker is told the engine and never the payee.
func TestWebSearchAsksBraveFirst(t *testing.T) {
	world := testWebSearchBothWorld(t)
	query := &sidecar.WebSearchQuery{Objective: "a synthetic objective", Queries: []string{"synthetic first query", "synthetic second query"}, Mode: sidecar.WebSearchModeAdvanced}
	paid := []*sidecar.WebSearchPayment{}
	query.BeforePay = func(payment *sidecar.WebSearchPayment) error {
		paid = append(paid, payment)
		return nil
	}
	answer, err := world.client.Search(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	if came := testWebSearchCameTo(answer, err); came != "brave" || world.traffic() != [4]int{2, 1, 0, 0} {
		t.Fatalf("came to %s, the gateways saw %v", came, world.traffic())
	}
	if sidecar.WebSearchEngineText(answer) != "Searched with Brave." {
		t.Errorf("told as %q", sidecar.WebSearchEngineText(answer))
	}
	if len(answer.Results) != 3 || answer.Results[0].Title != "Synthetic page 1" || answer.Results[0].PublishDate != "2026-01-02" ||
		len(answer.Results[0].Excerpts) != 1 || answer.Mode != sidecar.WebSearchKindContext || answer.Amount != 5000 || answer.PriceNanoUsd != 6_000_000 {
		t.Fatalf("the answer %+v", answer)
	}
	for i, request := range world.brave.Requests() {
		names := []string{}
		for name := range request.Params {
			names = append(names, name)
		}
		slices.Sort(names)
		if request.Method != http.MethodGet || request.Path != computetest.FakeBraveSearchPath ||
			!slices.Equal(names, []string{"count", "maximum_number_of_tokens", "maximum_number_of_urls", "q"}) ||
			request.Params.Get("q") != "synthetic first query second" {
			t.Errorf("request %d: %s %s %v", i, request.Method, request.Path, request.Params)
		}
		if request.Header.Get("User-Agent") != "ur/2026.11.27-test (URnetwork; https://ur.io)" || request.Header.Get("Authorization") != "" ||
			request.Header.Get("Content-Type") != "" || request.Header.Get("X-Subscription-Token") != "" {
			t.Errorf("request %d's headers %v", i, request.Header)
		}
	}
	settled := world.brave.Settlements()[0]
	if settled.Payment.Authorization.To != world.brave.Payee() || !bytes.Equal(answer.Transaction, settled.Receipt.TxHash[:]) {
		t.Fatal("paid elsewhere than the pinned address, or another transaction named")
	}
	received := world.broker.received(t)
	payee := world.brave.Payee()
	if len(received) != 1 || received[0].Engine != sidecar.WebSearchEngineBrave || received[0].Amount != 5000 || bytes.Contains(world.broker.requests[0], payee[:]) {
		t.Fatalf("the broker received %v", received)
	}
	if len(paid) != 1 || paid[0].Engine != sidecar.WebSearchEngineBrave {
		t.Fatalf("journaled %+v", paid)
	}
	if !slices.Equal(world.budget.settled, []int64{6_000_000}) || len(world.budget.holds) != 0 {
		t.Fatalf("the budget settled %v, held %d", world.budget.settled, len(world.budget.holds))
	}
}

// How often counts say that an engine was passed over for reason, and -1 where they say another reason too.
func testWebSearchPassedCount(counts *protocol.SearchEngineOutcomes, reason string) int {
	byReason := map[string]uint32{
		sidecar.WebSearchPassedUnavailable: counts.GetPassedUnavailable(), sidecar.WebSearchPassedRefused: counts.GetPassedRefused(),
		sidecar.WebSearchPassedRateLimited: counts.GetPassedRateLimited(), sidecar.WebSearchPassedPrice: counts.GetPassedPrice(),
		sidecar.WebSearchPassedPayee: counts.GetPassedPayee(), sidecar.WebSearchPassedOffer: counts.GetPassedOffer(),
		sidecar.WebSearchPassedClosed: counts.GetPassedClosed(),
	}
	for other, count := range byReason {
		if other != reason && count != 0 {
			return -1
		}
	}
	return int(byReason[reason])
}

// Whatever keeps Brave from taking a search before it is paid sends that search to Parallel, once and paid once there,
// and the answer says who was passed over and why; Brave is paid nothing. The counts tell our service the same.
func TestWebSearchParallelTakesOver(t *testing.T) {
	step := func(outcome computetest.FakeBraveOutcome, status int) func(world *testWebSearchWorld) {
		return func(world *testWebSearchWorld) {
			world.brave.Script(&computetest.FakeBraveStep{Outcome: outcome, Status: status})
		}
	}
	for _, c := range []struct {
		name, reason string
		set          func(world *testWebSearchWorld)
	}{
		{name: "an error of its own", reason: "unavailable", set: step(computetest.FakeBraveStatus, http.StatusServiceUnavailable)},
		{name: "gone", reason: "unavailable", set: step(computetest.FakeBraveGone, 0)},
		{name: "its door closed to us", reason: "refused", set: step(computetest.FakeBraveStatus, http.StatusForbidden)},
		{name: "a request it doesn't take", reason: "refused", set: step(computetest.FakeBraveStatus, http.StatusBadRequest)},
		{name: "too many searches", reason: "rate_limited", set: step(computetest.FakeBraveStatus, http.StatusTooManyRequests)},
		{name: "a higher price", reason: "price", set: func(world *testWebSearchWorld) { world.brave.SetSearchAmount(5001) }},
		{name: "another payee", reason: "payee", set: func(world *testWebSearchWorld) {
			world.brave.SetPayee(computetest.NewFakeEvmKey("websearch", "another payee").Address())
		}},
		{name: "a 402 with no offer", reason: "offer", set: step(computetest.FakeBraveStatus, http.StatusPaymentRequired)},
		{name: "not in the catalog", reason: "closed", set: func(world *testWebSearchWorld) { world.policy.bravePrice = nil }},
		{name: "closed at our service", reason: "closed", set: func(world *testWebSearchWorld) {
			world.broker.refusals = []*sidecar.ComputeServiceError{{Status: http.StatusConflict, Code: "search_off", Reason: sidecar.WebSearchReasonEngine}}
		}},
	} {
		world := testWebSearchBothWorld(t)
		c.set(world)
		answer, err := world.client.Search(t.Context(), testWebSearchQuery())
		if came := testWebSearchCameTo(answer, err); came != "parallel brave="+c.reason {
			t.Errorf("%s: came to %q", c.name, came)
			continue
		}
		if traffic := world.traffic(); traffic[1] != 0 || traffic[2] != 2 || traffic[3] != 1 {
			t.Errorf("%s: the gateways saw %v", c.name, traffic)
		}
		if !slices.Equal(world.budget.settled, []int64{12_000_000}) || len(world.budget.holds) != 0 {
			t.Errorf("%s: the budget settled %v, held %d", c.name, world.budget.settled, len(world.budget.holds))
		}
		if text := sidecar.WebSearchEngineText(answer); !strings.HasPrefix(text, "Searched with Parallel. Brave wasn't used: ") {
			t.Errorf("%s: told as %q", c.name, text)
		}
		counts, err := world.outcomes.Unreported()
		if err != nil || counts.GetOk() != 1 || len(counts.GetEngines()) != 1 && len(counts.GetEngines()) != 2 {
			t.Errorf("%s: counted %v, %v", c.name, counts, err)
			continue
		}
		// what was counted before the authorization left with it
		if reported := counts.GetEngines()[len(counts.GetEngines())-1]; reported.GetEngine() != sidecar.WebSearchEngineParallel || reported.GetOk() != 1 {
			t.Errorf("%s: counted %v", c.name, counts)
		}
		requests := world.broker.received(t)
		if sent := requests[len(requests)-1].GetOutcomes().GetEngines(); len(sent) != 1 || sent[0].GetEngine() != sidecar.WebSearchEngineBrave || testWebSearchPassedCount(sent[0], c.reason) != 1 {
			t.Errorf("%s: our service was told %v", c.name, sent)
		}
	}
	// neither can be paid: the last one's refusal ends the search, naming both
	world := testWebSearchBothWorld(t)
	line := *world.line
	line.Asset[0] ^= 0xff
	world.policy.line = &line
	if came := world.cameTo(testWebSearchQuery()); came != "bad_offer parallel brave=offer" || world.traffic() != [4]int{1, 0, 1, 0} {
		t.Fatalf("neither: came to %q, the gateways saw %v", came, world.traffic())
	}
}

// Once a payment left for Brave the search ends there, whatever it comes to: Parallel is never asked, so a search is
// never paid twice, and the refusal names Brave.
func TestWebSearchNeverPaysASecondEngine(t *testing.T) {
	for _, c := range []struct {
		name, code string
		step       *computetest.FakeBraveStep
		settled    int
	}{
		{name: "the search failed there", code: sidecar.WebSearchCodeProviderError, step: &computetest.FakeBraveStep{Outcome: computetest.FakeBraveStatus, Status: http.StatusBadGateway, Paid: true}},
		{name: "its door closed after paying", code: sidecar.WebSearchCodeProviderError, step: &computetest.FakeBraveStep{Outcome: computetest.FakeBraveStatus, Status: http.StatusForbidden, Paid: true}},
		{name: "gone after paying", code: sidecar.WebSearchCodeProviderError, step: &computetest.FakeBraveStep{Outcome: computetest.FakeBraveGone, Paid: true}},
		{name: "the answer lost", code: sidecar.WebSearchCodeProviderError, step: &computetest.FakeBraveStep{Outcome: computetest.FakeBraveLostAnswer, Paid: true}, settled: 1},
		// a payment Brave doesn't take is one 402, asked for no second time
		{name: "a payment refused", code: sidecar.WebSearchCodeRefused, step: &computetest.FakeBraveStep{Outcome: computetest.FakeBraveStatus, Status: http.StatusPaymentRequired, Paid: true}},
	} {
		world := testWebSearchBothWorld(t)
		world.brave.Script(c.step)
		if came := world.cameTo(testWebSearchQuery()); came != c.code+" brave" {
			t.Errorf("%s: came to %q", c.name, came)
		}
		if traffic := world.traffic(); traffic != [4]int{2, c.settled, 0, 0} || world.broker.requestCount() != 1 {
			t.Errorf("%s: the gateways saw %v, %d authorizations", c.name, traffic, world.broker.requestCount())
		}
		// the authorization is out, so the budget counts it as spent
		if !slices.Equal(world.budget.settled, []int64{6_000_000}) {
			t.Errorf("%s: the budget settled %v", c.name, world.budget.settled)
		}
	}
}

// Our service's own refusals are no engine's: the search ends, and the next engine isn't asked.
func TestWebSearchServiceRefusalEndsTheSearch(t *testing.T) {
	for _, refusal := range []*sidecar.ComputeServiceError{
		{Status: http.StatusConflict, Code: "search_off"},
		{Status: http.StatusPaymentRequired, Code: "insufficient_quota", Reason: "balance"},
		{Status: http.StatusConflict, Code: "payee_refused"},
	} {
		world := testWebSearchBothWorld(t)
		world.broker.refusal = refusal
		if came := world.cameTo(testWebSearchQuery()); came != refusal.Code+" brave" || world.traffic() != [4]int{1, 0, 0, 0} {
			t.Errorf("%s: came to %q, the gateways saw %v", refusal.Code, came, world.traffic())
		}
	}
}

// An engine that closed its door to us, or names an address the list doesn't, isn't asked again while it rests: by no
// other exit, and not by a search held to it either, which says when to ask again. A new list ends the rest at once.
func TestWebSearchLeavesAClosedDoorAlone(t *testing.T) {
	world := testWebSearchBothWorld(t)
	world.brave.Script(&computetest.FakeBraveStep{Outcome: computetest.FakeBraveStatus, Status: http.StatusForbidden})
	for i := range 3 {
		if came := world.cameTo(testWebSearchQuery()); came != "parallel brave=refused" {
			t.Fatalf("search %d came to %q", i, came)
		}
	}
	held := testWebSearchQuery()
	held.Engines = []string{sidecar.WebSearchEngineBrave}
	_, err := world.client.Search(t.Context(), held)
	refusal, _ := err.(*sidecar.WebSearchError)
	if refusal == nil || refusal.Code != sidecar.WebSearchCodeUnavailable || refusal.RetryAfter <= 0 || world.settings.EngineRefusedRest < refusal.RetryAfter {
		t.Fatalf("held to Brave: %v", err)
	}
	if asked := len(world.brave.Requests()); asked != 1 {
		t.Fatalf("Brave was asked %d times after it closed its door", asked)
	}
	world.clock.Advance(world.settings.EngineRefusedRest)
	if came := world.cameTo(testWebSearchQuery()); came != "brave" {
		t.Fatalf("after the rest: %q", came)
	}

	// another payee, then the list that names it
	payee := computetest.NewFakeEvmKey("websearch", "a new payee").Address()
	world.brave.SetPayee(payee)
	for range 2 {
		if came := world.cameTo(testWebSearchQuery()); came != "parallel brave=payee" {
			t.Fatalf("another payee: %q", came)
		}
	}
	if asked := len(world.brave.Requests()); asked != 4 {
		t.Fatalf("Brave was asked %d times", asked)
	}
	line := *world.line
	entry := *line.Engines[0]
	entry.Payees = []sidecar.WebSearchAddress{sidecar.WebSearchAddress(payee)}
	line.Engines = []*sidecar.WebSearchPolicyEngine{&entry, line.Engines[1]}
	world.line, world.policy.line = &line, &line
	if came := world.cameTo(testWebSearchQuery()); came != "brave" {
		t.Fatalf("after the new list: %q", came)
	}
}

// A Brave out of reach twice in a row is asked last for a while, so a search doesn't wait for it; it is still asked
// where Parallel can't take the search, and first again once it answered. An engine that rests behind the one that
// answers was not passed over, and none is said to be.
func TestWebSearchAsksAnUnreachedEngineLast(t *testing.T) {
	world := testWebSearchBothWorld(t)
	for range world.settings.EngineOutageCount {
		world.brave.Script(&computetest.FakeBraveStep{Outcome: computetest.FakeBraveGone})
		if came := world.cameTo(testWebSearchQuery()); came != "parallel brave=unavailable" {
			t.Fatalf("out of reach: %q", came)
		}
	}
	asked := len(world.brave.Requests())
	if came := world.cameTo(testWebSearchQuery()); came != "parallel brave=unavailable" || len(world.brave.Requests()) != asked {
		t.Fatalf("while it rests: %q, asked %d times", came, len(world.brave.Requests())-asked)
	}
	world.parallel.Script(&computetest.FakeParallelStep{Outcome: computetest.FakeParallelRateLimited})
	if came := world.cameTo(testWebSearchQuery()); came != "brave parallel=rate_limited" {
		t.Fatalf("with Parallel busy: %q", came)
	}
	if came := world.cameTo(testWebSearchQuery()); came != "brave" {
		t.Fatalf("once it answered: %q", came)
	}
}

// A search held to one engine goes to no other, whatever happens there.
func TestWebSearchHeldToOneEngine(t *testing.T) {
	world := testWebSearchBothWorld(t)
	held := testWebSearchQuery()
	held.Engines = []string{sidecar.WebSearchEngineParallel}
	if came := world.cameTo(held); came != "parallel" || world.traffic() != [4]int{0, 0, 2, 1} {
		t.Fatalf("Parallel alone: %q, %v", came, world.traffic())
	}
	world.brave.Script(&computetest.FakeBraveStep{Outcome: computetest.FakeBraveStatus, Status: http.StatusServiceUnavailable})
	held.Engines = []string{sidecar.WebSearchEngineBrave}
	if came := world.cameTo(held); came != "unavailable brave" || world.traffic() != [4]int{1, 0, 2, 1} {
		t.Fatalf("Brave alone: %q, %v", came, world.traffic())
	}
}

// With Not private off a search is Brave's alone (decision 1557): where Brave can't answer, it fails with Brave's reason,
// names Parallel's tier, and nothing goes to Parallel. A tier that is switched off while the search is on its way counts
// too, for the engine that hasn't been asked yet.
func TestWebSearchTierOffKeepsParallelOut(t *testing.T) {
	refused := errors.New("the tier is off")
	for _, c := range []struct {
		name    string
		outcome *computetest.FakeBraveStep
		came    string
		brave   int
	}{
		{name: "gone", outcome: &computetest.FakeBraveStep{Outcome: computetest.FakeBraveStatus, Status: http.StatusServiceUnavailable}, came: "unavailable brave parallel=tier", brave: 1},
		{name: "refuses us", outcome: &computetest.FakeBraveStep{Outcome: computetest.FakeBraveStatus, Status: http.StatusForbidden}, came: "unavailable brave parallel=tier", brave: 1},
	} {
		world := testWebSearchBothWorld(t)
		world.brave.Script(c.outcome)
		query := testWebSearchQuery()
		query.Engines, query.TierOff = []string{sidecar.WebSearchEngineBrave}, []string{sidecar.WebSearchEngineParallel}
		_, err := world.client.Search(t.Context(), query)
		if came := testWebSearchCameTo(nil, err); came != c.came || world.traffic() != [4]int{c.brave, 0, 0, 0} || !strings.Contains(err.Error(), "Parallel wasn't used: its privacy tier is off") {
			t.Errorf("Brave %s: %q, %v, %v", c.name, came, world.traffic(), err)
		}
	}
	// switched off between the two engines
	world := testWebSearchBothWorld(t)
	world.brave.Script(&computetest.FakeBraveStep{Outcome: computetest.FakeBraveStatus, Status: http.StatusServiceUnavailable})
	asked := []sidecar.ModelTier{}
	query := testWebSearchQuery()
	query.AllowsTier = func(ctx context.Context, tier sidecar.ModelTier) error {
		if asked = append(asked, tier); len(asked) == 1 {
			return nil
		}
		return refused
	}
	if _, err := world.client.Search(t.Context(), query); sidecar.WebSearchErrorCode(err) != sidecar.WebSearchCodeSearchOff || !errors.Is(err, refused) || world.traffic() != [4]int{1, 0, 0, 0} {
		t.Errorf("switched off on the way: %v, %v", err, world.traffic())
	}
	if len(asked) != 2 {
		t.Errorf("the tiers were read %d times for two engines", len(asked))
	}
	// off before the first: nothing leaves, and nobody is counted as passed over
	world = testWebSearchBothWorld(t)
	query = testWebSearchQuery()
	query.AllowsTier = func(ctx context.Context, tier sidecar.ModelTier) error { return refused }
	if _, err := world.client.Search(t.Context(), query); !errors.Is(err, refused) || world.traffic() != [4]int{} {
		t.Errorf("both off: %v, %v", err, world.traffic())
	}
}

// A Brave that takes a request and says nothing is given up on after OfferTimeout, not the whole answer's time, and one
// that falls silent after the payment left ends the search as a timeout.
func TestWebSearchSilentEngine(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, c := range []struct {
		paid bool
		came string
	}{{paid: false, came: "parallel brave=unavailable"}, {paid: true, came: "timeout brave"}} {
		world := testWebSearchBothWorld(t)
		wait := world.settings.OfferTimeout
		if c.paid {
			wait = world.settings.AnswerTimeout
		}
		stall := computetest.NewFakeParallelStall()
		world.brave.Script(&computetest.FakeBraveStep{Outcome: computetest.FakeBraveStalled, Stall: stall, Paid: c.paid})
		due := world.clock.Now().Add(wait)
		done := world.searchAsync(ctx, testWebSearchQuery())
		select {
		case <-stall.Reached():
		case <-ctx.Done():
			t.Fatal("the request never came")
		}
		if err := testAwaitTimerAt(ctx, world.clock, due); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(wait)
		if result := <-done; testWebSearchCameTo(result.answer, result.err) != c.came {
			t.Fatalf("silent, paid %v: came to %q", c.paid, testWebSearchCameTo(result.answer, result.err))
		}
	}
}

// A payee sealed for one engine opens under no other: a broker that names Parallel for a Brave payment, to have it
// checked against no address, gets nothing signed.
func TestWebSearchSealNamesTheEngine(t *testing.T) {
	world := testWebSearchBothWorld(t)
	if came := world.cameTo(testWebSearchQuery()); came != "brave" {
		t.Fatal(came)
	}
	request := world.broker.received(t)[0]
	for _, c := range []struct {
		engine string
		opens  bool
	}{{engine: sidecar.WebSearchEngineBrave, opens: true}, {engine: sidecar.WebSearchEngineParallel}, {engine: ""}} {
		_, _, err := sidecar.WebSearchOpenPayee(world.signer, request.SealedPayee, &sidecar.WebSearchSealBinding{Engine: c.engine, Amount: request.Amount,
			Asset: world.line.Asset, Network: world.line.Network}, world.settings)
		if (err == nil) != c.opens {
			t.Errorf("opened for %q: %v", c.engine, err)
		}
	}
}

// Brave's 429 names its time, for which it is asked last, and no search waits for it.
func TestWebSearchBusyEngine(t *testing.T) {
	world := testWebSearchBothWorld(t)
	world.brave.Script(&computetest.FakeBraveStep{Outcome: computetest.FakeBraveStatus, Status: http.StatusTooManyRequests, RetryAfter: 5 * time.Second})
	if came := world.cameTo(testWebSearchQuery()); came != "parallel brave=rate_limited" {
		t.Fatalf("busy: %q", came)
	}
	world.clock.Advance(5 * time.Second)
	if came := world.cameTo(testWebSearchQuery()); came != "brave" {
		t.Fatalf("after its time: %q", came)
	}
}
