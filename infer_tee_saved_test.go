//go:build !ios_extension && !sidecar_http && !js

// D-TEE-10 measured amounts without an actual provider or purchase.
package sidecar

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

// Include both fresh and cached input. Round once, then compare. A
// changed quote, extra write, covered charge or overflow omits the row.
func TestTeePlacementSavedByWaiting(t *testing.T) {
	_, before, _ := testTeeSellerOffers()
	now := before
	now.tier.Name = inferTierBatch
	now.tier.WindowSeconds = 60
	now.tier.InputNanoUsdPerMillion = 50
	now.tier.OutputNanoUsdPerMillion = 50
	now.tier.CachedInputNanoUsdPerMillion = 5
	usage := InferUsage{InputTokens: 1_000_000, CachedTokens: 400_000, OutputTokens: 1, ChargeNanoUsd: 33, ProviderChargeNanoUsd: 33}
	receipt := &inferTeeWaitReceipt{request: NewId(), original: before, offer: now, usage: usage}
	if got := receipt.savings(now, before); got != 32 {
		t.Fatal("wrong saving", got)
	}
	for _, change := range []func(*inferTeeWaitReceipt){
		func(r *inferTeeWaitReceipt) { r.request = Id{} },
		func(r *inferTeeWaitReceipt) { r.original.provider = "substitute" },
		func(r *inferTeeWaitReceipt) { r.offer.tier.InputNanoUsdPerMillion++ },
		func(r *inferTeeWaitReceipt) { r.usage.CacheWriteTokens++ },
		func(r *inferTeeWaitReceipt) { r.usage.CoveredNanoUsd++ },
		func(r *inferTeeWaitReceipt) { r.usage.ProviderChargeNanoUsd++ },
		func(r *inferTeeWaitReceipt) { r.usage.CachedTokens = r.usage.InputTokens + 1 },
	} {
		next := *receipt
		change(&next)
		if next.savings(now, before) != 0 {
			t.Fatal("ineligible saving")
		}
	}
	if _, ok := (inferTeeEstimate{input: math.MaxUint64}).billed(InferOfferTier{InputNanoUsdPerMillion: math.MaxInt64}); ok {
		t.Fatal("overflow charged")
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	var saved []uint64
	step := &inferTeeScheduleStep{eligible: func(context.Context, inferTeeOffer) bool { return true }, clock: world.clock, dispatch: func(ctx context.Context, offer inferTeeOffer) error { return nil }, settled: func() *inferTeeWaitReceipt { return receipt }, saved: func(id Id, amount uint64) {
		if id != receipt.request {
			t.Error("other settlement")
		}
		saved = append(saved, amount)
	}}
	if err := step.runClock(t.Context(), now, before, time.Time{}); err != nil || len(saved) != 1 || saved[0] != 32 {
		t.Fatal(saved, err)
	}
	// A reply and the deadline can become ready together. A completed
	// dispatch never grants the discount after its window closes.
	step.dispatch = func(ctx context.Context, offer inferTeeOffer) error {
		world.clock.Advance(time.Minute)
		return nil
	}
	if err := step.runClock(t.Context(), now, before, time.Time{}); err != nil || len(saved) != 1 {
		t.Fatal("late charge claimed", err)
	}
	step.dispatch = func(ctx context.Context, offer inferTeeOffer) error { return ErrInferModelCallInvalid }
	if err := step.runClock(t.Context(), now, before, time.Time{}); !errors.Is(err, ErrInferModelCallInvalid) || len(saved) != 1 {
		t.Fatal("failed call claimed a saving", err)
	}
}
