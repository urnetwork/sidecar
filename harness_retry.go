//go:build !ios_extension && !sidecar_http

// A call's recovery (DESIGN-COMPUTE §7.4's Retry and Model failure rows, R-INFER-3, §6.4, §6.6, §2.8): what the loop
// does when the router answers a call with an error, every wait on the Harness's clock, never a sleep.
//
//   - capacity and engine_failed, the router's codes for a provider at capacity and a transport or engine failure, are
//     retried HarnessSettings.RetryCount times from RetryBase, doubling, at the broker's time where it gives one,
//     always on the same model (R-INFER-3), with Pi's auto_retry_start and auto_retry_end.
//   - a time past RetryMaxWait, which a provider's host may name as it likes, is not waited for: the call ends as one
//     whose retries ran out, its error saying when it may be made again.
//   - context_length compacts the context (compaction_start's reason overflow) and calls again, once.
//   - insufficient_quota with reason held waits for the broker's time and calls again, HeldRetryCount times, offering
//     nothing, then reports. Where the network's own open calls hold it (InferHeldNetworkCalls), nothing was sent or
//     paid, so it calls again at each such time until one of them has ended, HeldCallsWait in all.
//   - disclosure_required: an attached run raises the disclosure request (§6.4's "the run the person is attached to
//     raises the request"), waits for the person's acknowledgment and calls again, a "Not now" taking it to the failure
//     choice; an unattached run stops, its stop reason naming the disclosure (§2.8). The yes to an own key's use on what
//     a Google calendar gave (limited_use_yes.go) is waited for without anyone attached, and a no to it takes
//     service_model to the failure choice, asking no more in the session until the person chooses the model again.
//   - a call that may have been paid (InferError.MaybeCharged) is never made again by itself, whatever its code: it goes
//     straight to the failure choice, where Retry is the person's yes. A lost summary counts as such a call. An answer
//     that the context is too long says that nothing ran, and what follows it is another, shorter call.
//   - a call on the device's own model that ended because the person left the phone's app (InferCanceledReasonBackgrounded)
//     asks nothing: the run settles backgrounded, and the call is made again once the app is back.
//   - anything else, and a retry or a held wait that ran out, goes to the failure choice (harness_failure.go).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Whether code is one a retry may cure: a provider at capacity, or a transport or engine failure.
func harnessRetryable(code InferErrorCode) bool {
	return code == InferErrorCapacity || code == InferErrorEngineFailed
}

// Whether err is of a call on the device's own model that ended because the person left the app.
func harnessLeftLocalCall(err error) bool {
	var failure *InferError
	return errors.As(err, &failure) && failure.Code == InferErrorCanceled && failure.Reason == InferCanceledReasonBackgrounded
}

// When retry attempt (1 for the first) goes, from now: RetryBase doubled per attempt on, or the broker's time where it
// gives a later one.
func (self *harnessAgent) retryTime(now time.Time, attempt int, failure *InferError) time.Time {
	retryTime := now
	if 0 < self.harness.settings.RetryBase {
		retryTime = now.Add(self.harness.settings.RetryBase << (attempt - 1))
	}
	if 0 < failure.RetryAtMs {
		retryTime = laterTime(retryTime, time.UnixMilli(failure.RetryAtMs))
	}
	return retryTime
}

// failure as a run may wait it out from now, and whether it may: not where the time it names is past RetryMaxWait, the
// error then saying that time, since the agent is not held for it.
func (self *harnessAgent) retryWithin(now time.Time, failure *InferError) (*InferError, bool) {
	if failure.RetryAtMs <= now.Add(max(0, self.harness.settings.RetryMaxWait)).UnixMilli() {
		return failure, true
	}
	late := *failure
	late.Message = fmt.Sprintf("%s; it takes calls again at %s", failure.Message,
		time.UnixMilli(failure.RetryAtMs).UTC().Format(time.RFC3339))
	return &late, false
}

// Waits on the Harness's clock until at, which a wait sets for that time itself (QD-1425), false where ctx or the run's
// own time ended first. An item's time is not its run's: a program with a deadline for each item (§35.12) and none of its
// own needs its model again to leave the item whose time is up, so the wait goes on past that.
func (self *harnessAgent) waitUntil(ctx context.Context, at time.Time, row string) bool {
	return self.waitUntilOn(ctx, at, row, harnessWaitRegister[row].wait)
}

// waitUntil, naming what it waits on where the row's own words are too wide.
func (self *harnessAgent) waitUntilOn(ctx context.Context, at time.Time, row string, on string) bool {
	if !self.harness.clock.Now().Before(at) {
		return ctx.Err() == nil
	}
	operation := self.beginWorkOperation("waiting to retry", true)
	defer operation.finish()
	if self.spec != nil && 0 < self.spec.programItemWindow && self.deadlineSnapshot(self.harness.clock.Now()).Due.IsZero() {
		ctx = context.WithValue(ctx, harnessPastRunLimitKey{}, true)
	}
	wait := &HarnessWait{Row: row, Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsAgent,
		On: on, RunId: self.run.Id(), AgentId: self.id, Deadline: at}
	return self.harness.Wait(ctx, wait, nil, func() error { return nil }) == nil
}

// Calls the model for one turn, recovering as the file header says. Answers the message, or the run's end.
func (self *harnessAgent) callWithRecovery(ctx context.Context) (*HarnessPiMessage, *harnessRunEnd) {
	retries := 0
	heldRetries := 0
	// when the network's own calls first held this one; zero while they don't
	var heldCallsSince time.Time
	compacted := false
	// the yes for this session that the person declined, empty for none
	declinedYesId := ""
	// one rebuild where the selection changed before admission, on the same model (harness_strength_dispatch.go)
	reselected := false
	keepModel := false
	for {
		if !self.foreground() {
			return nil, &harnessRunEnd{stopReason: HarnessStopBackgrounded}
		}
		message, failure, fatal := self.call(ctx, !keepModel)
		keepModel = false
		if fatal != nil {
			if errors.Is(fatal, errHarnessWaitRunLimit) {
				if end := self.cutEnd(ctx); end != nil {
					return nil, end
				}
			}
			return nil, self.fatalEnd(ctx, fatal)
		}
		if failure == nil {
			if 0 < retries {
				self.emit(NewHarnessAutoRetryEndEvent(true, retries, ""))
			}
			return message, nil
		}
		if ctx.Err() != nil {
			return nil, self.aborted()
		}
		if harnessLeftLocalCall(failure) {
			if 0 < retries {
				self.emit(NewHarnessAutoRetryEndEvent(false, retries, failure.Error()))
			}
			return nil, &harnessRunEnd{stopReason: HarnessStopBackgrounded}
		}
		if self.run != nil && self.run.schedule != nil {
			if stop := self.run.schedule.stopPlan(self.currentModel(), failure); stop != nil {
				return nil, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: stop.Error(), cause: stop}
			}
		}
		mayWait := true
		if harnessRetryable(failure.Code) || failure.Code == InferErrorInsufficientQuota && failure.Reason == InferQuotaReasonHeld {
			failure, mayWait = self.retryWithin(self.harness.clock.Now(), failure)
		}
		switch {
		case failure.Code == InferErrorModelRefused && failure.Reason == inferRefusedRuleSelectionChanged && !reselected:
			// nothing was sent: the context is built again once from the model's current verified record, a model
			// change asked since staying queued for the next call
			reselected = true
			keepModel = true
			continue
		case failure.MaybeCharged():
			if 0 < retries {
				self.emit(NewHarnessAutoRetryEndEvent(false, retries, failure.Error()))
			}
		case harnessRetryable(failure.Code) && mayWait && retries < self.harness.settings.RetryCount:
			retries += 1
			now := self.harness.clock.Now()
			retryTime := self.retryTime(now, retries, failure)
			self.emit(NewHarnessAutoRetryStartEvent(retries, self.harness.settings.RetryCount, retryTime.Sub(now).Milliseconds(), failure.Error()))
			if !self.waitUntil(ctx, retryTime, "K-7") {
				if end := self.cutEnd(ctx); end != nil {
					return nil, end
				}
			}
			continue
		case harnessRetryable(failure.Code) && 0 < retries:
			self.emit(NewHarnessAutoRetryEndEvent(false, retries, failure.Error()))
		case failure.Code == InferErrorContextLength && !compacted:
			compacted = true
			if err := self.compact(ctx, HarnessCompactionOverflow, ""); err == nil {
				continue
			} else if ctx.Err() != nil {
				return nil, self.aborted()
			} else if lost := inferMaybeChargedOf(err); lost != nil {
				failure = lost
			}
		case failure.Code == InferErrorInsufficientQuota && failure.Reason == InferQuotaReasonHeld && failure.HeldBy == InferHeldNetworkCalls:
			now := self.harness.clock.Now()
			if heldCallsSince.IsZero() {
				heldCallsSince = now
			}
			retryTime := self.retryTime(now, 1, failure)
			if heldCallsSince.Add(self.harness.settings.HeldCallsWait).Before(retryTime) {
				// a call whose end nobody saw may hold for a day: reported, nothing offered
				return nil, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: failure.Error(), cause: failure}
			}
			if !self.waitUntilOn(ctx, retryTime, "K-8", "another call to end") {
				if end := self.cutEnd(ctx); end != nil {
					return nil, end
				}
			}
			continue
		case failure.Code == InferErrorInsufficientQuota && failure.Reason == InferQuotaReasonHeld:
			if mayWait && heldRetries < self.harness.settings.HeldRetryCount {
				heldRetries += 1
				// the broker's time, none going again at once
				var retryTime time.Time
				if 0 < failure.RetryAtMs {
					retryTime = time.UnixMilli(failure.RetryAtMs)
				}
				if !self.waitUntil(ctx, retryTime, "K-8") {
					if end := self.cutEnd(ctx); end != nil {
						return nil, end
					}
				}
				continue
			}
			// held past its retries, or for longer than a run waits: reported, nothing offered
			return nil, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: failure.Error(), cause: failure}
		case failure.Code == InferErrorDisclosureRequired && self.harness.limitedUseDeclined(failure.DisclosureId):
			declinedYesId = failure.DisclosureId
			failure = inferLimitedUseRefused(failure.Model)
		case failure.Code == InferErrorDisclosureRequired && failure.Reason != InferDisclosureReasonDeclined:
			acknowledged, end := self.askDisclosure(ctx, failure)
			if end != nil {
				return nil, end
			}
			if acknowledged {
				continue
			}
			if limitedUseYes(failure.DisclosureId) {
				declinedYesId = failure.DisclosureId
				self.harness.declineLimitedUse(declinedYesId)
				failure = inferLimitedUseRefused(failure.Model)
				break
			}
			failure = &InferError{Code: InferErrorDisclosureRequired, Reason: InferDisclosureReasonDeclined, Model: failure.Model,
				Message: "the person declined the disclosure for now", DisclosureId: failure.DisclosureId,
				DisclosureVersion: failure.DisclosureVersion}
		}
		again, end := self.failureChoice(ctx, failure)
		if end != nil {
			return nil, end
		}
		if again {
			// the person's own choice, which may be the same model: it is asked for anew
			self.harness.askLimitedUseAgain(declinedYesId)
			declinedYesId = ""
			self.lostSummary = nil
			retries = 0
			heldRetries = 0
			heldCallsSince = time.Time{}
			compacted = false
			reselected = false
			continue
		}
	}
}

// Raises the disclosure the router named in an attached run and waits for the person's acknowledgment: true once it
// landed, false at "Not now"; the run's end where no person is attached, naming the disclosure (§2.8). The tiers' page and
// a yes for the session are waited for without one, but in a scheduled run (§59.4).
func (self *harnessAgent) askDisclosure(ctx context.Context, failure *InferError) (bool, *harnessRunEnd) {
	waits := harnessDisclosureWaits(failure.DisclosureId) && self.run.schedule == nil
	if !waits && !self.harness.ui.Attached(self.run.Id()) {
		return false, &harnessRunEnd{stopReason: HarnessStopDisclosureRequired,
			errorMessage: fmt.Sprintf("disclosure %s version %d is not acknowledged", failure.DisclosureId, failure.DisclosureVersion)}
	}
	var err error
	ask := func() {
		_, err = self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{Method: HarnessUiDisclosure,
			DisclosureId: failure.DisclosureId, DisclosureVersion: failure.DisclosureVersion})
	}
	if self.harness.ui.Attached(self.run.Id()) {
		ask()
	} else {
		// other agents work while nobody is here to answer
		self.yieldWorkSlot(ctx, ask)
	}
	switch {
	case err == nil:
		return true, nil
	case ctx.Err() != nil:
		return false, self.aborted()
	case errors.Is(err, errHarnessWaitRunLimit):
		if end := self.cutEnd(ctx); end != nil {
			return false, end
		}
	case InferErrorCodeOf(err) == InferErrorDisclosureRequired:
		required := &InferError{}
		if errors.As(err, &required) && required.Reason == InferDisclosureReasonDeclined {
			return false, nil
		}
		return false, &harnessRunEnd{stopReason: HarnessStopDisclosureRequired,
			errorMessage: fmt.Sprintf("disclosure %s version %d is not acknowledged", failure.DisclosureId, failure.DisclosureVersion)}
	}
	return false, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
}
