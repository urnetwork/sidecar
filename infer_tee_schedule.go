//go:build !ios_extension && !sidecar_http

// A schedule may wait at an independent step boundary and start one
// fresh interactive call if the batch window closes. Each attempt must
// be admitted and billed by its own normal dispatch.
package sidecar

import (
	"context"
	"errors"
	"math"
	"slices"
	"time"
)

// The chosen seller stays fixed through the run. Keep no changed price,
// instance or approval here. Those are checked again at each call.
type inferTeeSellerRun struct {
	provider  string
	model     string
	weights   string
	holder    string
	label     ComputeLabel
	anySeller bool
}

// Called at the boundary, after a checked choice, before the first call.
func (self *inferTeeSellerChoice) begin(ctx context.Context, picked inferTeeOffer, offers []inferTeeOffer) (*inferTeeSellerRun, inferTeeOffer) {
	chosen := self.choose(ctx, picked, offers)
	holder := inferTeeAnonymous
	if chosen.custody != nil {
		holder = inferTeeCustodian
	}
	return &inferTeeSellerRun{provider: chosen.provider, model: chosen.name, weights: chosen.weights, label: chosen.label, holder: holder, anySeller: self.anySeller}, chosen
}

// A later offer cannot change the seller or holder class. Reject a
// changed pin, a sale revoked mid-run or a stale verified invocation.
func (self *inferTeeSellerRun) bind(call *InferCall, inv *inferTeeVerifiedInvocation, offer inferTeeOffer, now time.Time) error {
	if call == nil || call.Entry == nil || call.Entry.Remote == nil || call.Entry.Kind != InferCatalogKindTee ||
		inv == nil || inv.scope == nil || inv.selection == nil || inv.selection.required <= 0 || !inv.selection.covered(now) || !now.Before(inv.expires) ||
		call.Policy == nil || !call.Policy.Current(now) || call.Policy != inv.scope.policy || call.Name != self.model || inv.scope.name != self.model ||
		call.Entry.Provider != self.provider || inv.scope.provider != self.provider || call.Entry.Remote.ProviderModelId != inv.scope.providerModelId ||
		!call.Entry.Label.Meets(self.label) || offer.name != self.model || offer.provider != self.provider ||
		!offer.verified || !offer.allowed || offer.excluded || offer.weights != self.weights || self.weights == "" ||
		call.Entry.Remote.Weights != self.weights || !slices.Contains(call.Entry.Remote.Tiers, offer.tier) || self.holder == inferTeeCustodian && inv.currentCustody(now) == nil {
		return ErrInferModelCallInvalid
	}
	provider := call.Policy.Provider(self.provider)
	if provider == nil || provider.PriceList == nil && provider.PriceKey == "" {
		return ErrInferModelCallInvalid
	}
	model := provider.Model(call.Entry.Model)
	if model == nil || model.Weights != self.weights || model.ProviderModelId != inv.scope.providerModelId || model.BenchScore == nil || model.BenchTasks != offer.bench || int(*model.BenchScore) != offer.score {
		return ErrInferModelCallInvalid
	}
	call.offer = &offer
	call.anySeller = self.anySeller
	return nil
}

// An earlier start has no wait. Interruption never issues a purchase.
// An invocation which fails or cannot be canceled cannot be treated as
// a successful paid request or silently replayed.
type inferTeeScheduleStep struct {
	clock    Clock
	notify   func(string, time.Time) func()
	dispatch func(context.Context, inferTeeOffer) error
}

// The clock is local. The callback records the corresponding Harness
// wait while the operation is in flight. Cleanup is exactly once.
func (self *inferTeeScheduleStep) wait(row string, until time.Time) func() {
	if self.notify != nil {
		return self.notify(row, until)
	}
	return func() {}
}

// Start at the chosen instant. Cancel the batch at the earlier end of
// its window or the point at which it would fall behind a steady pace.
// Only a confirmed cancellation permits the independent fallback.
func (self *inferTeeScheduleStep) run(ctx context.Context, offer, interactive inferTeeOffer, pace time.Time) error {
	if self.clock == nil || self.dispatch == nil || interactive.tier.Name != inferTierInteractive || interactive.provider != offer.provider || interactive.name != offer.name || interactive.weights != offer.weights {
		return ErrInferModelCallInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if delay := offer.start.Sub(self.clock.Now()); delay > 0 {
		if !pace.IsZero() && !offer.start.Before(pace) {
			return self.dispatch(ctx, interactive)
		}
		ready := make(chan struct{})
		closeWait := self.wait("K-137", offer.start)
		stop := self.clock.AfterFunc(delay, func() { close(ready) })
		select {
		case <-ctx.Done():
			stop()
			closeWait()
			return ctx.Err()
		case <-ready:
			closeWait()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := self.clock.Now()
	if !pace.IsZero() && !now.Before(pace) {
		return self.dispatch(ctx, interactive)
	}
	if offer.tier.Name != inferTierBatch {
		return self.dispatch(ctx, offer)
	}
	if offer.tier.WindowSeconds <= 0 || offer.tier.WindowSeconds > int64(time.Duration(math.MaxInt64)/time.Second) {
		return ErrInferModelCallInvalid
	}
	end := now.Add(time.Duration(offer.tier.WindowSeconds) * time.Second)
	if !pace.IsZero() && pace.Before(end) {
		end = pace
	}
	batch, cancel := context.WithCancel(ctx)
	closeWait := self.wait("K-138", end)
	stop := self.clock.AfterFunc(end.Sub(now), cancel)
	err := self.dispatch(batch, offer)
	timedOut := batch.Err() != nil && !self.clock.Now().Before(end)
	stop()
	cancel()
	closeWait()
	if err == nil || !timedOut || !errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return err
	}
	return self.dispatch(ctx, interactive)
}
