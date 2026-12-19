//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"slices"
	"testing"
	"time"
)

// A cheaper hour causes just the initial wait. A stalled paid batch
// is canceled before the fresh interactive admission, never in parallel.
func TestTeePlacementSchedule(t *testing.T) {
	_, picked, offer := testTeeSellerOffers()
	offer.name, offer.provider = picked.name, picked.provider
	offer.tier.Name = inferTierBatch
	offer.tier.WindowSeconds = 3600
	clock := newHarnessTestClock()
	offer.start = clock.Now().Add(time.Hour)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var trace []string
	admitted := make(chan struct{}, 1)
	step := &inferTeeScheduleStep{eligible: func(context.Context, inferTeeOffer) bool { return true }, clock: clock, notify: func(row string, until time.Time) func() {
		trace = append(trace, row)
		return func() { trace = append(trace, "closed") }
	}, dispatch: func(ctx context.Context, sale inferTeeOffer) error {
		trace = append(trace, sale.tier.Name)
		if sale.tier.Name == inferTierBatch {
			admitted <- struct{}{}
			<-ctx.Done()
			trace = append(trace, "canceled")
			return ctx.Err()
		}
		return nil
	}}
	done := make(chan error, 1)
	go func() { done <- step.runClock(ctx, offer, picked, clock.Now().Add(90*time.Minute)) }()
	for _, delay := range []time.Duration{time.Hour, 30 * time.Minute} {
		if err := clock.AwaitTimers(ctx, 1); err != nil {
			t.Fatal(err)
		}
		if delay == 30*time.Minute {
			select {
			case <-admitted:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		clock.Advance(delay)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(trace, []string{"K-137", "closed", "K-138", "batch", "canceled", "closed", "interactive"}) || clock.TimerCount() != 0 {
		t.Fatalf("waits %v", trace)
	}
	trace = nil
	if err := step.runClock(ctx, offer, picked, clock.Now()); err != nil || !slices.Equal(trace, []string{"interactive"}) {
		t.Fatalf("behind pace %v %v", trace, err)
	}
}

// Thirty calls use the same seller even if the original seller's
// price falls. Each invocation must still match current evidence.
func TestTeePlacementKeepsSeller(t *testing.T) {
	choice, p, q := testTeeSellerOffers()
	choice.anySeller = true
	run, chosen := choice.begin(t.Context(), p, []inferTeeOffer{q})
	if chosen != q {
		t.Fatal("did not select the measured seller")
	}
	score := int32(q.score)
	provider := &ComputePolicyProvider{Id: q.provider, PriceList: &ComputePolicyTeeEndpoint{Host: "price.test", Path: "/prices"}, Models: []*ComputePolicyModel{{Model: "model", ProviderModelId: "pin", Weights: q.weights, BenchTasks: q.bench, BenchScore: &score}}}
	policy := &ComputePolicy{Providers: []*ComputePolicyProvider{provider}, NotAfterMs: choice.now.Add(time.Hour).UnixMilli()}
	call := &InferCall{Policy: policy, Name: q.name, Entry: &InferCatalogEntry{Provider: q.provider, Label: q.label, Model: "model", Kind: InferCatalogKindTee, Remote: &InferRemoteModel{ProviderModelId: "pin", Weights: q.weights, Tiers: []InferOfferTier{q.tier}}}}
	expires := choice.now.Add(time.Hour)
	scope := &inferTeeScope{provider: q.provider, policy: policy, name: q.name, providerModelId: "pin"}
	p.tier.InputNanoUsdPerMillion = 1
	for n := range 30 {
		inv := &inferTeeVerifiedInvocation{scope: scope, expires: expires, selection: &inferTeeSelection{required: 1, expires: []time.Time{expires}}}
		if err := run.bind(call, inv, q, choice.now.Add(time.Duration(n)*time.Second)); err != nil || !call.anySeller || call.offer.provider != q.provider {
			t.Fatalf("call %d: %v", n, err)
		}
		if run.bind(call, inv, p, choice.now) == nil {
			t.Fatal("changed seller after a price cut")
		}
		if run.bind(call, inv, q, expires) == nil {
			t.Fatal("used expired evidence")
		}
	}
}
