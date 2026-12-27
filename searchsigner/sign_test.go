package searchsigner

// SearchSigner.Sign (SRCH-M13-03; DESIGN-COMPUTE §21.5): the authorization a device checks, its determinism, and every
// refusal §21.5 names, each before anything is written.

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An authorization that recovers to the payer and names the device's payee, value, nonce and the minute's window,
// opened only under the device's own seal.
func TestSearchSignerSignsTicket(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	payTo := testSearchSignerAddress("payee")
	nonce := testSearchSignerNonce("one")
	sealed, key := world.seal(payTo, nonce, 10_000)
	response, authorization := world.mustSign(testSearchSignerTicket("one"), 10_000, sealed, key)

	if !bytes.Equal(authorization.GetFrom(), world.payer[:]) || !bytes.Equal(authorization.GetTo(), payTo[:]) ||
		authorization.GetValue() != 10_000 || !bytes.Equal(authorization.GetNonce(), nonce) {
		t.Fatalf("the authorization names %x to %x for %d with nonce %x", authorization.GetFrom(), authorization.GetTo(), authorization.GetValue(), authorization.GetNonce())
	}
	minuteS := world.minuteS()
	if authorization.GetValidAfterS() != minuteS-60 || authorization.GetValidBeforeS() != minuteS+120 {
		t.Fatalf("the window is %d to %d, want the minute %d less 60 s to plus 120 s", authorization.GetValidAfterS(), authorization.GetValidBeforeS(), minuteS)
	}
	digest, err := sidecar.WebSearchTransferDigest(world.line.Domain(), authorization)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sidecar.WebSearchRecoverSigner(digest, authorization.GetSignature())
	if err != nil || signer != world.payer {
		t.Fatalf("the signature recovers to %s (%v), want the payer %s", signer.Hex(), err, world.payer.Hex())
	}
	// another device's request, sealed under its own context, does not open this answer
	_, otherKey := world.seal(payTo, nonce, 10_000)
	if _, err := sidecar.WebSearchOpenAuthorization(otherKey, response.GetSealedAuthorization()); err == nil {
		t.Fatal("the answer opened under another request's key")
	}
	if outcome, answer, found := world.store.NonceState(nonce); !found || outcome != "open" || answer != "none" {
		t.Fatalf("the nonce's row is %q %q %v", outcome, answer, found)
	}
	day := world.store.DayOf(time.Unix(minuteS, 0).UTC().Truncate(24 * time.Hour).Unix())
	if day.GetIssuedCount() != 1 || day.GetIssuedValue() != 10_000 {
		t.Fatalf("the day issued %d for %d", day.GetIssuedCount(), day.GetIssuedValue())
	}
	if value := world.metrics.Value("urnetwork_compute_signer_unsettled_nano_usd"); value != 10_000*1_000 {
		t.Fatalf("the unsettled gauge reads %v", value)
	}
}

// The same ticket and sealed payee twice: byte-equal sealed answers and signatures, one issue counted.
func TestSearchSignerDeterministic(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	payTo := testSearchSignerAddress("payee")
	nonce := testSearchSignerNonce("one")
	ticket := testSearchSignerTicket("one")
	sealed, key := world.seal(payTo, nonce, 10_000)
	first, firstAuthorization := world.mustSign(ticket, 10_000, sealed, key)
	second, secondAuthorization := world.mustSign(ticket, 10_000, sealed, key)
	if !bytes.Equal(first.GetSealedAuthorization(), second.GetSealedAuthorization()) {
		t.Fatal("a retry's sealed answer differs")
	}
	if !bytes.Equal(firstAuthorization.GetSignature(), secondAuthorization.GetSignature()) {
		t.Fatal("a retry's signature differs")
	}
	// a retry the broker relays with the device's new encapsulation of the same payee seals another way, signs alike
	resealed, rekey := world.seal(payTo, nonce, 10_000)
	_, thirdAuthorization := world.mustSign(ticket, 10_000, resealed, rekey)
	if !bytes.Equal(firstAuthorization.GetSignature(), thirdAuthorization.GetSignature()) {
		t.Fatal("a re-sealed retry's signature differs")
	}
	day := world.store.DayOf(time.Unix(world.minuteS(), 0).UTC().Truncate(24 * time.Hour).Unix())
	if day.GetIssuedCount() != 1 {
		t.Fatalf("a retry counted again: %d issued", day.GetIssuedCount())
	}
	if world.metrics.Value("urnetwork_compute_signer_signs_total", "signed") != 1 || world.metrics.Value("urnetwork_compute_signer_signs_total", "resigned") != 2 {
		t.Fatalf("signs counted %v and resigns %v", world.metrics.Value("urnetwork_compute_signer_signs_total", "signed"), world.metrics.Value("urnetwork_compute_signer_signs_total", "resigned"))
	}
}

// A nonce issued under one ticket refuses another ticket, and a ticket bound to one nonce refuses another nonce; a
// retry naming another payee under the same ticket is no retry.
func TestSearchSignerRefusesNonceReuse(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	payTo := testSearchSignerAddress("payee")
	nonce := testSearchSignerNonce("one")
	sealed, key := world.seal(payTo, nonce, 10_000)
	world.mustSign(testSearchSignerTicket("one"), 10_000, sealed, key)

	response, err := world.sign(testSearchSignerTicket("two"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_NONCE_REUSED)

	otherSealed, _ := world.seal(payTo, testSearchSignerNonce("other"), 10_000)
	response, err = world.sign(testSearchSignerTicket("one"), 10_000, otherSealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_NONCE_REUSED)

	movedSealed, _ := world.seal(testSearchSignerAddress("another payee"), nonce, 10_000)
	response, err = world.sign(testSearchSignerTicket("one"), 10_000, movedSealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_NONCE_REUSED)

	if world.store.NonceCount() != 1 {
		t.Fatalf("%d nonces issued, want 1", world.store.NonceCount())
	}
}

// An amount past the policy's ceiling refuses ceiling; a payee sealed for another engine, asset, network or amount does not
// open (the device's binding), so the broker can move none.
func TestSearchSignerRefusesCeilingAndAsset(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	payTo := testSearchSignerAddress("payee")
	sealed, _ := world.seal(payTo, testSearchSignerNonce("ceiling"), 15_001)
	response, err := world.sign(testSearchSignerTicket("ceiling"), 15_001, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_CEILING)

	webSearch := world.settings.webSearch()
	for _, binding := range []*sidecar.WebSearchSealBinding{
		{Engine: "parallel", Amount: 10_000, Asset: testSearchSignerAddress("another asset"), Network: world.line.Network},
		{Engine: "parallel", Amount: 10_000, Asset: world.line.Asset, Network: "eip155:1"},
		{Engine: "parallel", Amount: 9_000, Asset: world.line.Asset, Network: world.line.Network},
		{Engine: "brave", Amount: 10_000, Asset: world.line.Asset, Network: world.line.Network},
	} {
		moved, _, err := sidecar.WebSearchSealPayee(world.line.SignerKey, &protocol.SearchPayee{PayTo: payTo[:], Nonce: testSearchSignerNonce("moved")}, binding, webSearch)
		if err != nil {
			t.Fatal(err)
		}
		response, err := world.sign(testSearchSignerTicket("moved"), 10_000, moved)
		requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_SEAL_INVALID)
	}
	if world.store.NonceCount() != 0 {
		t.Fatal("a refused request issued a nonce")
	}
}

// The signer's own daily cap, by count and by value, and its own rate, which frees at the next window.
func TestSearchSignerDayCapAndRate(t *testing.T) {
	settings := DefaultSearchSignerSettings()
	settings.Enabled = true
	settings.DayMaxCount = 2
	settings.RateWindowCount = 3
	world := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{settings: settings})
	payTo := testSearchSignerAddress("payee")
	for _, label := range []string{"one", "two"} {
		sealed, key := world.seal(payTo, testSearchSignerNonce(label), 10_000)
		world.mustSign(testSearchSignerTicket(label), 10_000, sealed, key)
	}
	sealed, _ := world.seal(payTo, testSearchSignerNonce("three"), 10_000)
	response, err := world.sign(testSearchSignerTicket("three"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_DAY_CAP)
	// a refused issue keeps no claim: the same ticket may come again once the cap allows
	if record, err := world.signer.tickets.byNonce(world.ctx, testSearchSignerNonce("three")); err != nil || record != nil {
		t.Fatalf("a refused issue left its claim: %v %v", record, err)
	}
	response, err = world.sign(testSearchSignerTicket("four"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_RATE_LIMITED)
	world.clock.Advance(time.Second)
	response, err = world.sign(testSearchSignerTicket("four"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_DAY_CAP)

	// by value: two searches' worth a day
	settings = DefaultSearchSignerSettings()
	settings.Enabled = true
	settings.DayMaxValue = 20_000
	world = newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{settings: settings})
	for _, label := range []string{"one", "two"} {
		sealed, key := world.seal(payTo, testSearchSignerNonce(label), 10_000)
		world.mustSign(testSearchSignerTicket(label), 10_000, sealed, key)
	}
	sealed, _ = world.seal(payTo, testSearchSignerNonce("three"), 10_000)
	response, err = world.sign(testSearchSignerTicket("three"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_DAY_CAP)
}

// The value issued and not yet final against max_unsettled: refused unsettled_cap past it, the gauge the monitor pages
// from at 80% reading the value and the cap.
func TestSearchSignerUnsettledCap(t *testing.T) {
	settings := DefaultSearchSignerSettings()
	settings.Enabled = true
	settings.MaxUnsettledValue = 30_000
	world := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{settings: settings})
	payTo := testSearchSignerAddress("payee")
	for _, label := range []string{"one", "two", "three"} {
		sealed, key := world.seal(payTo, testSearchSignerNonce(label), 10_000)
		world.mustSign(testSearchSignerTicket(label), 10_000, sealed, key)
		if label == "three" {
			unsettled := world.metrics.Value("urnetwork_compute_signer_unsettled_nano_usd")
			maxUnsettled := world.metrics.Value("urnetwork_compute_signer_max_unsettled_nano_usd")
			if maxUnsettled != 30_000*1_000 || !(0.8*maxUnsettled < unsettled) {
				t.Fatalf("the gauges read %v of %v, which the 80%% page does not cross", unsettled, maxUnsettled)
			}
		}
	}
	sealed, _ := world.seal(payTo, testSearchSignerNonce("four"), 10_000)
	response, err := world.sign(testSearchSignerTicket("four"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSETTLED_CAP)
	if world.store.NonceCount() != 3 {
		t.Fatalf("%d nonces issued past max_unsettled", world.store.NonceCount())
	}
}

// A stop compute_search_watch or compute_search_settle raises answers every sign stopped, across a restart of the
// process, until an operator restarts the signer; a pause while the sources disagree, until they agree.
func TestSearchSignerStoppedAnswersStopped(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	payTo := testSearchSignerAddress("payee")
	world.signer.raiseStop(world.ctx, searchSignerStopForeignTransfer, &searchSignerPosition{blockNumber: 7})
	sealed, key := world.seal(payTo, testSearchSignerNonce("one"), 10_000)
	response, err := world.sign(testSearchSignerTicket("one"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED)
	if !world.signer.Stopped() || world.metrics.Value("urnetwork_compute_alarms_total", SearchSignerAlarmPayerTransfer) != 1 {
		t.Fatal("the stop neither stands nor alarmed")
	}

	// the process restarts on the same database: still stopped
	restarted := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{sharedWith: world})
	response, err = restarted.sign(testSearchSignerTicket("one"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED)

	if err := restarted.signer.Restart(world.ctx); err != nil {
		t.Fatal(err)
	}
	restarted.mustSign(testSearchSignerTicket("one"), 10_000, sealed, key)

	restarted.signer.pause()
	sealed, _ = restarted.seal(payTo, testSearchSignerNonce("two"), 10_000)
	response, err = restarted.sign(testSearchSignerTicket("two"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED)
	restarted.signer.halt.setPaused(false)
	if _, err := restarted.sign(testSearchSignerTicket("two"), 10_000, sealed); err != nil {
		t.Fatal(err)
	}
}

// By D-CPHASE-9 signing is off by default, every sign answering stopped whatever else holds; and before the finality
// cursor stands, or with no search line naming this signer, nothing is signed either.
func TestSearchSignerDisabledInProduction(t *testing.T) {
	if DefaultSearchSignerSettings().Enabled {
		t.Fatal("signing is on by default")
	}
	world := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{settings: DefaultSearchSignerSettings()})
	sealed, _ := world.seal(testSearchSignerAddress("payee"), testSearchSignerNonce("one"), 10_000)
	response, err := world.sign(testSearchSignerTicket("one"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED)

	world = newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{noCursor: true})
	sealed, _ = world.seal(testSearchSignerAddress("payee"), testSearchSignerNonce("one"), 10_000)
	response, err = world.sign(testSearchSignerTicket("one"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED)

	world = newTestSearchSignerWorld(t, nil)
	// the signer has read the policy's good line once, as it does at its first sign or pass
	if world.signer.policyLine() == nil {
		t.Fatal("the world's own line does not read")
	}
	world.setLine(nil)
	response, err = world.sign(testSearchSignerTicket("one"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED)

	other := *world.line
	other.Payer = testSearchSignerAddress("another payer")
	world.setLine(&other)
	for i := 0; i < 3; i++ {
		response, err = world.sign(testSearchSignerTicket("one"), 10_000, sealed)
		requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED)
	}
	if world.metrics.Value("urnetwork_compute_alarms_total", SearchSignerAlarmPolicy) != 1 || len(world.log.Lines()) != 1 {
		t.Fatalf("a line naming another payer alarmed %v times with %d lines, want once for the policy", world.metrics.Value("urnetwork_compute_alarms_total", SearchSignerAlarmPolicy), len(world.log.Lines()))
	}
	// settlement reads on under the last line that named this signer, so authorizations in flight settle
	if line := world.signer.settleLine(); line == nil || line.Payer != world.payer {
		t.Fatalf("settlement lost the last good line: %v", line)
	}
	if world.store.NonceCount() != 0 {
		t.Fatal("a stopped signer issued a nonce")
	}
}

// The screen: no screen answers lists_stale; a refused payee answers payee_refused with the payee, for the broker's
// sanctions record; a screen that cannot say answers lists_stale; payee_fresh reaches the screen from the policy.
func TestSearchSignerScreenRefusals(t *testing.T) {
	world := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{noScreen: true})
	payTo := testSearchSignerAddress("listed")
	sealed, _ := world.seal(payTo, testSearchSignerNonce("one"), 10_000)
	response, err := world.sign(testSearchSignerTicket("one"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE)

	world = newTestSearchSignerWorld(t, nil)
	world.screen.Set(SearchSignerScreenRefused, nil)
	sealed, _ = world.seal(payTo, testSearchSignerNonce("one"), 10_000)
	response, err = world.sign(testSearchSignerTicket("one"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_PAYEE_REFUSED)
	if !bytes.Equal(response.GetPayee(), payTo[:]) {
		t.Fatalf("payee_refused returned %x, want the payee", response.GetPayee())
	}
	world.screen.Set(SearchSignerScreenStale, nil)
	response, err = world.sign(testSearchSignerTicket("one"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE)
	world.screen.Set(SearchSignerScreenPass, errors.New("a freshness read failed"))
	response, err = world.sign(testSearchSignerTicket("one"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE)
	if world.store.NonceCount() != 0 || world.leaks(payTo[:]) {
		t.Fatal("a refused payee was issued, logged or counted")
	}

	fresh := *world.line
	fresh.Engines = []*sidecar.WebSearchPolicyEngine{{Engine: sidecar.WebSearchEngineParallel, Host: "gateway.example", CeilingAmount: 15_000, PayeeFresh: true}}
	world.setLine(&fresh)
	world.screen.Set(SearchSignerScreenPass, nil)
	sealed, key := world.seal(payTo, testSearchSignerNonce("two"), 10_000)
	world.mustSign(testSearchSignerTicket("two"), 10_000, sealed, key)
	if last := world.screen.fresh[len(world.screen.fresh)-1]; !last {
		t.Fatal("payee_fresh did not reach the screen")
	}
}
