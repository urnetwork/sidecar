//go:build !ios_extension && !sidecar_http

// Child answers travel directly to their parent. They do not use the inbox,
// consume a mailbox wake, or acquire the parent's current turn (§34.8).

package sidecar

import (
	"context"
	"fmt"
)

// Install the origin's taint before the text becomes visible in any queue.
// When an idle receiver begins work here the sender is still the run that
// earned the answer, including its original identity in the journal.
func (self *harnessAgent) deliverRunMessage(ctx context.Context, origin *HarnessOrigin, text string) error {
	return self.deliverStepMessage(ctx, origin, text, nil)
}

// Queue a child result together with its optional graph receipt.
func (self *harnessAgent) deliverStepMessage(ctx context.Context, origin *HarnessOrigin, text string, step *harnessStepReceipt) error {
	return self.deliverResultMessage(ctx, origin, text, step, "")
}

// A job is acknowledged once its notice has reached the run's journal.
// Merely appending it to a busy turn's queue does not consume the result.
func (self *harnessAgent) deliverResultMessage(ctx context.Context, origin *HarnessOrigin, text string, step *harnessStepReceipt, job string) error {
	return self.deliverWake(ctx, &harnessQueued{origin: origin, text: text, wake: true, step: step, job: job})
}

// A wake keeps its private receipts through either the idle transition or the next steering read.
func (self *harnessAgent) deliverWake(ctx context.Context, item *harnessQueued) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := self.admit(ctx, item.origin); err != nil {
		return err
	}
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return ErrHarnessAgentClosed
	}
	if self.running || self.paused != nil || self.stopped {
		// after a stop it waits for a prompt: the work a person stopped starts nothing by itself
		self.steering = append(self.steering, item)
		self.stateLock.Unlock()
		steering, followUps := self.queues()
		self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
		return nil
	}
	runCtx, err := self.startRunWithLock()
	self.stateLock.Unlock()
	if err != nil {
		return err
	}
	go self.runPrompt(runCtx, item.wakeInput())
	return nil
}

// Carry the original run origin and its private receipts together.
func (self *harnessQueued) wakeInput() *harnessInput {
	return &harnessInput{wake: true, text: self.text, origin: self.origin, step: self.step, job: self.job, calendar: self.calendar, resultOf: self.resultOf}
}

// The preceding turn may have drained its queues just before a person wrote
// or a child replied. Claim the first undelivered text of the person, else
// the first wake, while ending that turn under the same lock. A paused prompt
// keeps the queue for Resume, and nothing starts after a stop.
func (self *harnessAgent) claimRunMessageWithLock() (context.Context, *harnessInput) {
	if self.closed || self.paused != nil || self.stopping {
		return nil, nil
	}
	if runCtx, input := self.claimPersonMessageWithLock(); input != nil {
		return runCtx, input
	}
	if self.lastStopReason == HarnessStopAborted {
		return nil, nil
	}
	for i, item := range self.steering {
		if !item.wake {
			continue
		}
		runCtx, err := self.startRunWithLock()
		if err != nil {
			return nil, nil
		}
		self.steering = append(self.steering[:i], self.steering[i+1:]...)
		return runCtx, item.wakeInput()
	}
	return nil, nil
}

// The person's text that starts the next run, in the order in which a turn
// would have taken it. What was queued while the run still worked waits for
// another prompt where that run didn't end well, as before.
func (self *harnessAgent) claimPersonMessageWithLock() (context.Context, *harnessInput) {
	if self.scheduleFailedWithLock() {
		return nil, nil
	}
	for _, queue := range []*[]*harnessQueued{&self.steering, &self.followUps} {
		for i, item := range *queue {
			if !item.person || !item.late && self.lastStopReason != HarnessStopEnded {
				continue
			}
			runCtx, err := self.startRunWithLock()
			if err != nil {
				return nil, nil
			}
			*queue = append((*queue)[:i:i], (*queue)[i+1:]...)
			return runCtx, &harnessInput{requested: item.requested, text: item.text, images: item.images, origin: item.origin}
		}
	}
	return nil, nil
}

// Use exactly the answer and access checks of agent_wait, including the
// child's marks. A refused answer never falls back to its raw text.
func (self *harnessAgent) tellParent() error {
	parent := self.parent
	// Internal attempts have a single consumer. The parent checks their
	// results and compares passing diffs before exposing any of their work.
	if self.spec.attemptDir != "" {
		return nil
	}
	if parent == nil || (!self.harness.settings.PushChildAnswers || !parent.controls.PushChildAnswers.enabled(true)) && self.step == nil {
		return nil
	}
	ctx := parent.lifeCtx
	if ctx == nil || ctx.Err() != nil {
		return nil
	}
	out, trust, err := harnessWaitAnswer(ctx, parent, self)
	if err != nil || self.step != nil && out.StopReason != HarnessStopEnded {
		if self.step == nil {
			return err
		}
		// No authored data can escape on refusal or an unsuccessful stop.
		origin := HarnessRunOrigin(self.run.Id(), self.id, false).workOf(self)
		return parent.deliverStepMessage(ctx, origin, "A plan child did not return a usable answer.", self.step.finish(AgentWorkFailed))
	}
	text, err := harnessJsonOf(out)
	if err != nil {
		return err
	}
	origin := HarnessRunOrigin(self.run.Id(), self.id, trust == HarnessToolUntrusted).workOf(self)
	return parent.deliverStepMessage(ctx, origin, fmt.Sprintf("Child answer\n%s", text), self.step.finish(AgentWorkDone))
}
