//go:build !ios_extension && !sidecar_http

// A rendered turn has at most two live streams. The first content delta
// chooses one stream for the whole answer, including its tools, attestation,
// signed receipt and provider badge. No losing delta reaches the journal.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// One independently admitted provider dispatch.
type harnessTurnAttempt struct {
	charge                    *inferTurnCharge
	selection                 *InferCatalogResolution
	events                    <-chan *InferEvent
	cancel                    context.CancelFunc
	hold                      *harnessRunBudgetHold
	observed                  inferDispatchedCall
	cacheBody                 *inferCacheBodyWatch
	started                   time.Time
	key                       harnessTimingKey
	hedge                     bool
	teeRace                   *inferTeeRace
	start, attestation, usage *InferEvent
}

// The model and disclosed alternatives for one immutable rendered request.
type harnessTurnRoute struct {
	agent      *harnessAgent
	router     *inferRouter
	request    *InferRequest
	primary    *InferCatalogResolution
	tokens     int64
	tried      []string
	once       string
	moveReason string
	// Where the run chose another verified seller, and the one it went back from in this turn (harness_turn_seller.go).
	seller *inferTeeSellerMove
	left   string
	// An attempt that lost its race by failing may have been paid, so the turn makes no further one by itself.
	lost bool
}

// Start a separately charged attempt under its actual selection.
func (self *harnessTurnRoute) open(ctx context.Context, selection *InferCatalogResolution, hold *harnessRunBudgetHold, hedge bool) (*harnessTurnAttempt, error) {
	return self.openWithPair(ctx, selection, hold, hedge, nil)
}

// The second TEE instance receives its own hold and independent router admission.
func (self *harnessTurnRoute) openWithPair(ctx context.Context, selection *InferCatalogResolution, hold *harnessRunBudgetHold, hedge bool, target *inferTeeHedge) (*harnessTurnAttempt, error) {
	call := *self.request
	call.gatewayPlan, call.gatewayKey = nil, nil
	call.turnCharge = &inferTurnCharge{}
	if self.seller != nil && self.seller.selection.Name == selection.Name {
		call.alternate = self.seller.alternate()
	} else if self.primary.Name != selection.Name {
		call.alternate = &inferAlternate{name: selection.Name, once: selection.Name == self.once}
		self.tried = append(self.tried, selection.Name)
	}
	watched, cacheBody := harnessWatchCacheBody(ctx)
	child, cancel := context.WithCancel(self.agent.scheduledContext(watched))
	attempt := &harnessTurnAttempt{charge: call.turnCharge, selection: selection, hold: hold, hedge: hedge, cancel: cancel, cacheBody: cacheBody,
		key: harnessTiming(selection.Entry, self.tokens)}
	attempt.key.effort = selection.Effort
	if selection.Entry.Kind == InferCatalogKindTee {
		call.teeFirstToken = self.router.tokenTimes.delay(attempt.key, selection.Entry, self.agent.harness.settings)
		call.teeHedge = target
		if !hedge {
			attempt.teeRace = &inferTeeRace{}
			call.teeRace = attempt.teeRace
		}
	}
	call.cacheTaskType = self.agent.spec.Task
	call.programUse = nil
	if !hedge {
		call.programUse = self.agent.programUse()
	}
	call.cacheFirstTokenP95 = self.router.tokenTimes.delay(attempt.key, selection.Entry, self.agent.harness.settings)
	call.cacheBypassFanout = hedge
	if !hedge && self.agent.run != nil {
		call.cacheWait = self.agent.waitForCache
	}
	expected := selection
	if _, ok := self.agent.harness.router.(harnessSelectionRouter); !ok {
		expected = nil
	}
	// Check each actual destination, including an alternate or a hedge.
	checked := self.agent.liveCheckRequest(&call, selection)
	self.agent.noteRedactedHistory(child, &call, checked)
	events, err := self.router.inferObserved(child, checked, expected, &attempt.observed)
	if err != nil {
		cancel()
		hold.release()
		return nil, err
	}
	attempt.observed.maskedFrom(&call, checked)
	attempt.events = events
	attempt.started = self.agent.harness.clock.Now()
	if hedge {
		self.agent.noteHedge(nil, true)
	}
	return attempt, nil
}

// Read the next eligible choice before surrendering the previous attempt's hold.
func (self *harnessTurnRoute) other(ctx context.Context, hedge bool, before func()) (*harnessTurnAttempt, error) {
	if ctx.Err() != nil || 2 <= len(self.tried) {
		return nil, nil
	}
	var selection *InferCatalogResolution
	if self.once != "" && len(self.tried) == 0 {
		selection = self.router.alternateSelection(ctx, self.primary, &inferAlternate{name: self.once, once: true})
	} else {
		tried := self.tried
		if self.seller != nil {
			// the seller that is answering is no second one
			tried = append(slices.Clone(tried), self.seller.selection.Name)
		}
		selection = self.router.nextAlternate(ctx, self.primary, tried)
	}
	if selection == nil {
		return nil, nil
	}
	if before != nil {
		before()
	}
	hold, refused := self.agent.admitRunBudget(selection)
	if refused != nil {
		return nil, refused
	}
	return self.open(ctx, selection, hold, hedge)
}

// A start, attestation and usage can precede the first content. Keep just
// those fields available until we know which provider is answering.
func (self *harnessTurnAttempt) prefix(event *InferEvent) bool {
	switch event.Kind {
	case InferEventStart:
		self.start = event
	case InferEventAttestation:
		self.attestation = event
	case InferEventUsage:
		self.usage = event
	default:
		return false
	}
	return true
}

// Cancel the loser and settle only when its provider has finished reporting usage.
func (self *harnessTurnRoute) discard(attempt *harnessTurnAttempt, failure *InferError) {
	attempt.cancel()
	attempt.charge.discard(func(usage *InferUsage) {
		attempt.hold.end(usage, failure, attempt.start != nil)
		if usage != nil {
			if attempt.hedge {
				self.agent.noteHedge(usage, false)
			}
			spent := self.agent.countUsage(usage, false)
			self.agent.emitResponseUsage(attempt.selection.Name, &harnessResponseUsage{Call: usage, RunNanoUsd: spent}, nil)
		}
	})
}

// Resolve immediate admission failures before starting the first-token race.
func (self *harnessTurnRoute) choose(ctx context.Context, hold *harnessRunBudgetHold) (*harnessTurnAttempt, *InferEvent, error) {
	var first *harnessTurnAttempt
	var err error
	if self.once != "" {
		hold.release()
		first, err = self.other(ctx, false, nil)
		if first == nil && err == nil {
			return nil, nil, newInferError(InferErrorModelRefused, "the selected alternate is no longer available")
		}
	} else if self.seller != nil {
		var held bool
		if hold, held = self.agent.holdAtSeller(self.seller, hold); held {
			first, err = self.open(ctx, self.seller.selection, hold, false)
		}
		if !held || err != nil && ctx.Err() == nil {
			first, err = self.toPicked(ctx)
		}
		if err != nil {
			return nil, nil, err
		}
	} else {
		first, err = self.open(ctx, self.primary, hold, false)
	}
	if err != nil {
		if first, err = self.failOver(ctx, err); err != nil {
			return nil, nil, err
		}
	}
	return self.race(ctx, first)
}

// Another provider's attempt after a refusal that permits the move; else the refusal itself.
func (self *harnessTurnRoute) failOver(ctx context.Context, err error) (*harnessTurnAttempt, error) {
	if !inferCanFailOver(inferErrorOf(err)) {
		return nil, err
	}
	self.moveReason = inferErrorOf(err).Reason
	next, nextErr := self.other(ctx, false, nil)
	if nextErr != nil {
		return nil, nextErr
	}
	if next == nil {
		return nil, err
	}
	return next, nil
}

// Catalog and admission can touch storage. Never put those reads in front
// of a first token that is already arriving on the original stream.
// A pending launch owns its cancellation until it hands over the attempt.
func (self *harnessTurnRoute) startHedge(ctx context.Context, first *harnessTurnAttempt) (<-chan *harnessTurnAttempt, context.CancelFunc) {
	hedgeCtx, cancel := context.WithCancel(ctx)
	ready := make(chan *harnessTurnAttempt)
	go func() {
		var second *harnessTurnAttempt
		if target := first.teeRace.claim(); target != nil {
			if hold, refused := self.agent.admitRunBudget(first.selection); refused == nil {
				second, _ = self.openWithPair(hedgeCtx, first.selection, hold, true, target)
			}
		} else {
			second, _ = self.other(hedgeCtx, true, nil)
		}
		if second != nil {
			stop := second.cancel
			second.cancel = func() {
				stop()
				cancel()
			}
		}
		select {
		case ready <- second:
			if second == nil {
				cancel()
			}
		case <-hedgeCtx.Done():
			if second != nil {
				self.discard(second, nil)
			}
		}
	}()
	return ready, cancel
}

// Only the first content event chooses the stream. A failure leaves a live competitor running.
func (self *harnessTurnRoute) race(ctx context.Context, first *harnessTurnAttempt) (*harnessTurnAttempt, *InferEvent, error) {
	harness := self.agent.harness
	delay := self.router.tokenTimes.delay(first.key, first.selection.Entry, harness.settings)
	var alarm <-chan struct{}
	if 0 < delay && self.agent.spec.Hedge != HarnessHedgeOff {
		fired, answered := make(chan struct{}), make(chan struct{})
		alarm = fired
		defer close(answered)
		w := &HarnessWait{Row: "K-5", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsAgent, On: first.selection.Name, AgentId: self.agent.id, RunId: self.agent.run.Id(), Deadline: first.started.Add(delay)}
		go func() {
			_ = harness.Wait(ctx, w, answered, func() error { close(fired); return nil })
		}()
	}
	var second *harnessTurnAttempt
	var pending <-chan *harnessTurnAttempt
	var stopPending context.CancelFunc
	defer func() {
		if pending != nil {
			stopPending()
		}
	}()
	for {
		var competing <-chan *InferEvent
		if second != nil {
			competing = second.events
		}
		var event *InferEvent
		select {
		case <-ctx.Done():
			self.discard(first, nil)
			if second != nil {
				self.discard(second, nil)
			}
			return nil, nil, newInferError(InferErrorCanceled, "the turn ended before its first token")
		case <-alarm:
			alarm = nil
			if self.agent.spec.Hedge.enabled(harness.ui.Attached(self.agent.run.Id())) {
				// A hedge that cannot be admitted leaves the original call running.
				pending, stopPending = self.startHedge(ctx, first)
			}
			continue
		case second = <-pending:
			pending = nil
			continue
		case event = <-first.events:
		case event = <-competing:
			first, second = second, first
		}
		if event == nil {
			event = &InferEvent{Kind: InferEventError, Error: newInferError(InferErrorEngineFailed, "the provider closed the stream without an answer")}
		}
		if first.prefix(event) {
			continue
		}
		if event.Kind == InferEventError {
			if pending != nil {
				select {
				case second = <-pending:
					pending = nil
				case <-ctx.Done():
					self.discard(first, event.Error)
					return nil, nil, newInferError(InferErrorCanceled, "the turn ended during hedge admission")
				}
			}
			if second != nil {
				self.discard(first, event.Error)
				self.lost = self.lost || event.Error.taken
				first, second = second, nil
				continue
			}
			if self.lost && !event.Error.taken {
				// the hedge was refused, but the call it raced may have been paid: the turn ends as that one's does
				failure := event.Error.clone()
				failure.taken = true
				if self.seller != nil {
					self.seller.leave()
				}
				return first, &InferEvent{Kind: InferEventError, Error: failure}, nil
			}
			if self.seller != nil && harnessSellerCannot(event.Error) {
				self.discard(first, event.Error)
				next, err := self.toPicked(ctx)
				if err != nil {
					return nil, nil, err
				}
				first = next
				alarm = nil
				continue
			}
			if self.seller != nil && harnessSellerLost(event.Error) {
				self.seller.leave()
			}
			if inferCanFailOver(event.Error) {
				self.moveReason = event.Error.Reason
				// Settle the refused stream before the next budget hold.
				next, err := self.other(ctx, false, func() { self.discard(first, event.Error) })
				if err != nil {
					return nil, nil, err
				}
				if next != nil {
					first = next
					alarm = nil
					continue
				}
			}
		} else if event.Kind != InferEventEnd {
			self.router.tokenTimes.record(first.key, harness.clock.Now().Sub(first.started), harness.settings.HedgeHistoryCount)
		}
		if second != nil {
			self.discard(second, nil)
		}
		return first, event, nil
	}
}

// Keep the ordinary path for local engines and injected routers. The native
// remote path routes this one turn without changing the agent's next model.
func (self *harnessAgent) turnRoute(ctx context.Context, request *InferRequest, primary *InferCatalogResolution) *harnessTurnRoute {
	if !primary.Entry.remote() || primary.Entry.Kind.personal() {
		return nil
	}
	router := self.harness.turnRouter()
	if router == nil {
		return nil
	}
	route := &harnessTurnRoute{agent: self, router: router, primary: primary, request: request, once: self.takeProviderChoice(primary.Name)}
	route.tokens = self.harness.hedgePromptTokens(ctx, primary.Entry, request)
	if route.once == "" {
		route.seller = self.runSeller(ctx, router, primary, route.tokens)
	}
	return route
}

// Replay only the winner's preamble before joining its ordinary stream.
func (self *harnessTurnAttempt) relay(ctx context.Context, agent *harnessAgent, first *InferEvent, receive func(*InferEvent)) {
	agent.relayInferenceWork(ctx, self.events, "working on a turn", "K-6", receive, self.start, self.attestation, self.usage, first)
}

// Count dispatches independently of the charge that can arrive after cancellation.
func (self *harnessAgent) noteHedge(usage *InferUsage, opened bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if opened {
		self.meter.hedges += 1
	}
	if usage != nil {
		self.meter.hedgeNanoUsd += min(usage.ChargeNanoUsd, ^uint64(0)-self.meter.hedgeNanoUsd)
	}
}

// Distinguish a person's provider decision from capacity, a race and a
// one-time alternate. No signed decision is changed by this notification.
func (self *harnessTurnRoute) moveNotice(hedge bool, provider string, primary string) string {
	provider, primary = inferProviderWord(provider), inferProviderWord(primary)
	if hedge && provider == primary {
		return fmt.Sprintf("A second verified instance at %s answered", provider)
	}
	if hedge || self.once != "" {
		return fmt.Sprintf("%s answered instead of %s", provider, primary)
	}
	switch self.moveReason {
	case "provider_stopped":
		return fmt.Sprintf("%s answered: %s was stopped", provider, primary)
	case "provider_paused":
		return fmt.Sprintf("%s answered: %s was paused", provider, primary)
	default:
		return fmt.Sprintf("%s answered: %s was busy", provider, primary)
	}
}

// Only a follower enters K-140, before any provider dispatch. A deadline
// wakes the entire cohort and every call still confirms admission.
func (self *harnessAgent) waitForCache(ctx context.Context, deadline time.Time, done <-chan struct{}, release func()) error {
	wait := &HarnessWait{Row: "K-140", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "the first token for this shared prefix", Deadline: deadline, AgentId: self.id, RunId: self.run.Id(), CallId: NewId().String()}
	return self.harness.Wait(ctx, wait, done, func() error { release(); return nil })
}
