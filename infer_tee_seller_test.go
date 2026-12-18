//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

// A picked offer and its possible alternative. The decision uses
// measured performance and price for the same task and exact weights.
func testTeeSellerOffers() (*inferTeeSellerChoice, inferTeeOffer, inferTeeOffer) {
	choice := &inferTeeSellerChoice{settings: DefaultInferTeeSettings(), now: time.Unix(1, 0), estimate: inferTeeEstimate{input: 1000, cached: 800, output: 20}, sellerPrice: func(ctx context.Context, offer inferTeeOffer) (InferOfferTier, error) { return offer.tier, nil }}
	p := inferTeeOffer{provider: "ptest", name: "ptest-model-high", weights: "q-fp8", verified: true, allowed: true, label: ComputeLabelAp, bench: "tasks-1", score: 90, latency: time.Second, tier: InferOfferTier{Name: inferTierInteractive, InputNanoUsdPerMillion: 100, CachedInputNanoUsdPerMillion: 10, OutputNanoUsdPerMillion: 100}}
	q := p
	q.provider = "qtest"
	q.name = "qtest-model-high"
	q.score = 87
	q.tier.InputNanoUsdPerMillion = 70
	q.tier.CachedInputNanoUsdPerMillion = 7
	q.tier.OutputNanoUsdPerMillion = 70
	return choice, p, q
}

// The closed member switch, quality and latency gates, and seller
// verification all apply before a price is allowed to change the pick.
func TestTeePlacementSeller(t *testing.T) {
	choice, p, q := testTeeSellerOffers()
	check := func(want, other inferTeeOffer) {
		t.Helper()
		if got := choice.choose(t.Context(), p, []inferTeeOffer{other}); got != want {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	check(p, q)
	choice.anySeller = true
	check(q, q)
	for _, change := range []func(*inferTeeOffer){
		func(o *inferTeeOffer) { o.weights = "q-fp4" },
		func(o *inferTeeOffer) { o.score = 85 },
		func(o *inferTeeOffer) { o.bench = "another" },
		func(o *inferTeeOffer) { o.verified = false },
		func(o *inferTeeOffer) { o.label = ComputeLabelNone },
		func(o *inferTeeOffer) { o.excluded = true },
		func(o *inferTeeOffer) { o.allowed = false },
		func(o *inferTeeOffer) { o.tier.CachedInputNanoUsdPerMillion = 15 },
	} {
		other := q
		change(&other)
		check(p, other)
	}
	choice.attended = true
	q.latency += 250 * time.Millisecond
	check(p, q)
	choice.attended = false
	check(q, q)
	q.tier.InputNanoUsdPerMillion = 90
	q.tier.CachedInputNanoUsdPerMillion = 9
	q.tier.OutputNanoUsdPerMillion = 90
	check(q, q)
	q.tier.OutputNanoUsdPerMillion++
	check(p, q)
	q.tier.OutputNanoUsdPerMillion--
	var mismatch string
	choice.mismatch = func(provider string) { mismatch = provider }
	choice.sellerPrice = func(ctx context.Context, o inferTeeOffer) (InferOfferTier, error) {
		if o.provider == q.provider {
			o.tier.InputNanoUsdPerMillion++
		}
		return o.tier, nil
	}
	check(p, q)
	if mismatch != q.provider {
		t.Fatal("missed price steering")
	}
	choice.sellerPrice = func(context.Context, inferTeeOffer) (InferOfferTier, error) {
		return InferOfferTier{}, errors.New("seller unreachable")
	}
	check(p, q)
	choice.sellerPrice = nil
	check(p, q)
}

// Even maximum uint64 token counts do not round a sub-threshold saving
// up to the switch threshold.
func TestTeePlacementSellerOverflow(t *testing.T) {
	choice, p, q := testTeeSellerOffers()
	choice.anySeller = true
	choice.estimate = inferTeeEstimate{input: math.MaxUint64, output: 1}
	q.tier.InputNanoUsdPerMillion = 90
	q.tier.OutputNanoUsdPerMillion = 91
	if choice.choose(t.Context(), p, []inferTeeOffer{q}) != p {
		t.Fatal("overflow or rounded threshold")
	}
	q.tier.OutputNanoUsdPerMillion--
	if choice.choose(t.Context(), p, []inferTeeOffer{q}) != q {
		t.Fatal("missed exact threshold")
	}
}

// Same-seller batch offers may pay at a schedule boundary without
// enabling another seller. Starting too late always forfeits the saving.
func TestTeePlacementCheapestBy(t *testing.T) {
	choice, p, q := testTeeSellerOffers()
	q.provider, q.name = p.provider, p.name
	q.start = choice.now.Add(time.Hour)
	q.tier.Name = inferTierBatch
	q.tier.WindowSeconds = 3600
	q.duration = 10 * time.Minute
	choice.independent = true
	choice.deadline = choice.now.Add(2 * time.Hour)
	check := func(want inferTeeOffer) {
		t.Helper()
		if choice.choose(t.Context(), p, []inferTeeOffer{q}) != want {
			t.Fatalf("wanted %+v", want)
		}
	}
	check(p)
	choice.cheapestBy = true
	check(q)
	q.start = q.start.Add(time.Nanosecond)
	check(p)
	q.start = choice.now
	choice.independent = false
	check(p)
	choice.independent = true
	choice.behind = true
	check(p)
}

// The selection survives the canonical member config and is not widened
// by sharing a backing array, a wildcard or a malformed model.
func TestTeePlacementSellerSettings(t *testing.T) {
	settings := DefaultModelsKeySettings()
	key, _, err := ParseHarnessModelsKey([]byte(`{"any_seller":["ptest-model-high"],"residency":"custodian"}`), true, settings, DefaultInferSettings())
	if err != nil || len(key.AnySeller) != 1 {
		t.Fatalf("read %v", err)
	}
	other := key.Clone()
	other.AnySeller[0] = "changed"
	raw := harnessModelsKeyJson(key)
	again, _, err := ParseHarnessModelsKey(raw, true, settings, DefaultInferSettings())
	if err != nil || again.AnySeller[0] != "ptest-model-high" {
		t.Fatal("lost exact member choice")
	}
	for _, bad := range []string{`["*"]`, `["ptest-model-high","ptest-model-high"]`, `["ptest-model"]`, `["local-model-high"]`} {
		if _, _, err := ParseHarnessModelsKey([]byte(`{"any_seller":`+bad+`}`), true, settings, DefaultInferSettings()); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// Keep old releases able to decode everything which might be published.
// Independently exercise an upgraded signer on a synthetic policy fixture.
func TestTeePlacementSellerPolicy(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestFirstChanges()
	provider := changes.Providers[0]
	provider.Holder = inferTeeAnonymous
	provider.PriceList = &ComputePolicyTeeEndpoint{Host: "prices.example.org", Path: "/models"}
	score := int32(88)
	provider.Models[0].Weights = "q4-fp8"
	provider.Models[0].BenchTasks = "tasks-1"
	provider.Models[0].BenchScore = &score
	args := &ComputePolicyBuildArgs{Changes: changes}
	if _, err := builder.Build(args); err == nil {
		t.Fatal("published before reader gate")
	}
	builder.settings.SellerPolicySignable = true
	build, err := builder.Build(args)
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.policy, ComputePolicyNamespace, build.Document)
	policy, err := keys.verifier(false).Verify(build.Document, signature, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	got := policy.Provider(provider.Id)
	if got.PriceList == nil || got.PriceList.Host != provider.PriceList.Host || got.Models[0].BenchScore == nil || *got.Models[0].BenchScore != 88 {
		t.Fatal("signed fields lost")
	}
	builder.settings.SellerPolicySignable = false
	if _, err := builder.CheckSignable(build.Document); err == nil {
		t.Fatal("accepted external policy before reader gate")
	}
	builder.settings.SellerPolicySignable = true
	score = 101
	if _, err := builder.Build(args); err == nil {
		t.Fatal("unbounded score")
	}
	score = 88
	provider.PriceKey = "bad-key"
	if _, err := builder.Build(args); err == nil {
		t.Fatal("ambiguous price source")
	}
}
