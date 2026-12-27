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
	"sync"
	"time"
)

// The chosen seller stays fixed through the run. Keep no changed price,
// instance or approval here. Those are checked again at each call.
type inferTeeSellerRun struct {
	due       *inferTeeOffer
	chosen    inferTeeOffer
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
	if chosen.custody != nil || picked.holder == inferTeeCustodian {
		// a run that leaves a custodian needs proof of another at each call
		holder = inferTeeCustodian
	}
	run := &inferTeeSellerRun{provider: chosen.provider, model: chosen.name, weights: chosen.weights, label: chosen.label, holder: holder, anySeller: self.anySeller, chosen: chosen}
	if self.cheapestBy && self.independent && chosen != picked && (chosen.start.After(self.now) || chosen.tier.Name == inferTierBatch) {
		run.due = &picked
	}
	return run, chosen
}

// A later offer cannot change the seller or holder class. Reject a
// changed pin, a sale revoked mid-run or a stale verified invocation.
func (self *inferTeeSellerRun) bind(call *InferCall, inv *inferTeeVerifiedInvocation, offer inferTeeOffer, now time.Time) error {
	if call == nil || call.Entry == nil || call.Entry.Remote == nil || call.Entry.Kind != InferCatalogKindTee ||
		inv == nil || inv.scope == nil || inv.selection == nil || inv.selection.required <= 0 || !inv.selection.covered(now) || !clockBeforeEnd(now, inv.expires) ||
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
	call.dueOffer = nil
	if self.chosen == offer && self.due != nil {
		due := *self.due
		call.dueOffer = &due
	}
	call.offer = &offer
	call.anySeller = self.anySeller
	return nil
}

// An earlier start has no wait. Interruption never issues a purchase.
// An invocation which fails or cannot be canceled cannot be treated as
// a successful paid request or silently replayed.
type inferTeeScheduleStep struct {
	clock  Clock
	notify func(string, time.Time) func()
	// The owning run, where a Harness schedules this call.
	agent *harnessAgent
	// A live seller, budget, price and invocation recheck on this agent.
	// It never substitutes for the ordinary admission of dispatch.
	eligible func(context.Context, inferTeeOffer) bool
	dispatch func(context.Context, inferTeeOffer) error
	// The ordinary, locally verified final settlement. Missing receipts
	// leave the amount absent from the spend view.
	settled func() *inferTeeWaitReceipt
	saved   func(Id, uint64)
}

// The clock is local. The callback records the corresponding Harness
// wait while the operation is in flight. Cleanup is exactly once.
func (self *inferTeeScheduleStep) wait(row string, until time.Time) func() {
	if self.notify != nil {
		return self.notify(row, until)
	}
	return func() {}
}

// A real invocation always needs an active occurrence, current price
// and policy rechecks in addition to the ordinary provider admission.
func (self *inferTeeScheduleStep) run(ctx context.Context, offer, interactive inferTeeOffer, pace time.Time) error {
	if self.agent == nil || self.agent.run == nil || self.agent.run.schedule == nil || self.agent.harness == nil || self.eligible == nil {
		return ErrProgramScheduleRefused
	}
	return self.runClock(ctx, offer, interactive, pace)
}

// Start at the chosen instant. Cancel the batch at the earlier end of
// its window or the point at which it would fall behind a steady pace.
// Only a confirmed cancellation permits the independent fallback.
func (self *inferTeeScheduleStep) runClock(ctx context.Context, offer, interactive inferTeeOffer, pace time.Time) error {
	if self.clock == nil || self.dispatch == nil || self.eligible == nil || interactive.tier.Name != inferTierInteractive || interactive.provider != offer.provider || interactive.name != offer.name || interactive.weights != offer.weights {
		return ErrInferModelCallInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	owner := &Harness{clock: self.clock}
	var runId, agentId Id
	if agent := self.agent; agent != nil {
		if agent.run == nil || agent.harness == nil {
			return ErrInferModelCallInvalid
		}
		owner, runId, agentId = agent.harness, agent.run.Id(), agent.id
	}
	eligible := func(ctx context.Context, sale inferTeeOffer, discount bool) bool {
		if ctx.Err() != nil {
			return false
		}
		agent := self.agent
		if agent == nil {
			// The unbound clock simulation has no provider or owning agent.
			return self.eligible(ctx, sale) && ctx.Err() == nil
		}
		schedule := agent.run.schedule
		if !schedule.coversTiming(ctx, agent, sale.name, owner.clock.Now(), discount) || !self.eligible(ctx, sale) {
			return false
		}
		return schedule.coversTiming(ctx, agent, sale.name, owner.clock.Now(), discount)
	}
	fallback := func() error {
		if !eligible(ctx, interactive, false) {
			return ErrProgramScheduleRefused
		}
		return self.dispatch(ctx, interactive)
	}
	if !eligible(ctx, offer, true) {
		return fallback()
	}
	waited := offer.start.After(owner.clock.Now())
	if waited {
		if !pace.IsZero() && !offer.start.Before(pace) || self.agent != nil && !offer.start.Before(self.agent.run.schedule.deadline) {
			return fallback()
		}
		wait := &HarnessWait{Row: "K-137", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsRun, On: "the cheaper start before the deadline", Deadline: offer.start, RunId: runId, AgentId: agentId}
		closeWait := self.wait(wait.Row, wait.Deadline)
		err := owner.Wait(ctx, wait, nil, func() error { return nil })
		closeWait()
		if err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if waited && !eligible(ctx, offer, true) {
		return fallback()
	}
	now := owner.clock.Now()
	if !pace.IsZero() && !now.Before(pace) {
		return fallback()
	}
	if offer.tier.Name != inferTierBatch {
		dispatch, capture := self.savingDispatch(ctx, offer, interactive, waited)
		err := self.dispatch(dispatch, offer)
		if err == nil && waited && ctx.Err() == nil {
			self.recordSaving(offer, interactive, capture)
		}
		return err
	}
	if offer.tier.WindowSeconds <= 0 || offer.tier.WindowSeconds > int64(time.Duration(math.MaxInt64)/time.Second) {
		return ErrInferModelCallInvalid
	}
	end := now.Add(time.Duration(offer.tier.WindowSeconds) * time.Second)
	if self.agent != nil && self.agent.run.schedule.deadline.Before(end) {
		end = self.agent.run.schedule.deadline
	}
	if !pace.IsZero() && pace.Before(end) {
		end = pace
	}
	dispatch, capture := self.savingDispatch(ctx, offer, interactive, true)
	batch, cancel := context.WithCancel(dispatch)
	var err error
	timedOut := false
	wait := &HarnessWait{Row: "K-138", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the scheduled batch call", Deadline: end, RunId: runId, AgentId: agentId, CallId: NewId().String()}
	closeWait := self.wait(wait.Row, wait.Deadline)
	ready := make(chan struct{})
	var group sync.WaitGroup
	group.Add(1)
	go func() {
		defer group.Done()
		if err = batch.Err(); err == nil {
			if eligible(batch, offer, true) && owner.clock.Now().Before(end) {
				err = self.dispatch(batch, offer)
			} else if err = batch.Err(); err == nil {
				err = ErrProgramScheduleRefused
			}
		}
		close(ready)
	}()
	waitErr := owner.Wait(ctx, wait, ready, func() error { timedOut = true; cancel(); return nil })
	cancel()
	group.Wait()
	closeWait()
	if waitErr != nil {
		return waitErr
	}

	if err == nil && !timedOut && ctx.Err() == nil && owner.clock.Now().Before(end) {
		self.recordSaving(offer, interactive, capture)
	}
	if err == nil || !timedOut || !errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return err
	}
	return fallback()
}
