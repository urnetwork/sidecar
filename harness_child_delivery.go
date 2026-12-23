//go:build !ios_extension && !sidecar_http

// Child answers travel directly to their parent. They do not use the inbox,
// consume a mailbox wake, or acquire the parent's current turn (§34.8).

package sidecar

import (
	"context"
	"fmt"
	"slices"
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

// A wake keeps its private receipts through either the idle transition or the next steering read. An item that may not
// wake is queued alone, for the next turn.
func (self *harnessAgent) deliverWake(ctx context.Context, item *harnessQueued) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := self.admit(ctx, item.origin, item.text, nil); err != nil {
		return err
	}
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return ErrHarnessAgentClosed
	}
	if self.running || self.paused != nil || !item.wake {
		if item.followUp {
			self.followUps = append(self.followUps, item)
		} else {
			self.steering = append(self.steering, item)
		}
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
	return &harnessInput{requested: self.requested, wake: self.wake && !self.followUp, person: self.person, text: self.text, origin: self.origin, step: self.step, job: self.job, calendar: self.calendar, decisions: self.decisions,
		decided: self.decided, inbox: self.inbox}
}

// The preceding turn may have drained steering just before a child replied.
// Claim the first undelivered wake while ending that turn under the same
// lock, a follow-up's only after every other. A paused prompt keeps the queue for Resume.
// A steer or follow-up that came for the ending run counts as well once the
// run ended by itself. One that stopped for another reason keeps them for the person.
func (self *harnessAgent) claimRunMessageWithLock() (context.Context, *harnessInput) {
	if self.closed || self.paused != nil || self.lastStopReason == HarnessStopAborted {
		return nil, nil
	}
	for _, queue := range []*[]*harnessQueued{&self.steering, &self.followUps} {
		i := slices.IndexFunc(*queue, func(item *harnessQueued) bool {
			return item.wake || !item.requested.IsZero() && self.lastStopReason == HarnessStopEnded
		})
		if i < 0 {
			continue
		}
		runCtx, err := self.startRunWithLock()
		if err != nil {
			return nil, nil
		}
		item := (*queue)[i]
		*queue = slices.Delete(*queue, i, i+1)
		return runCtx, item.wakeInput()
	}
	return nil, nil
}

// Use exactly the answer and access checks of agent_wait, including the
// child's marks. A refused answer never falls back to its raw text. A child
// cut by its deadline has no answer, whatever it said last.
func (self *harnessAgent) tellParent(cut bool) error {
	parent := self.parent
	// Internal attempts have a single consumer. The parent checks their
	// results and compares passing diffs before exposing any of their work.
	if self.spec.attemptDir != "" {
		return nil
	}
	// Nor does an evaluation's writer hear of the runs beside it: the evaluation reads each one itself (§41.19).
	if self.template.isMeasured() {
		return nil
	}
	// The step goes on at another host, whose answer is the one it gets.
	if !self.place.settle() {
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
	if err == nil && cut {
		out.StopReason = harnessChildCut
	}
	if err != nil || self.step != nil && out.StopReason != HarnessStopEnded {
		if self.step == nil {
			return err
		}
		// No authored data can escape on refusal or an unsuccessful stop.
		origin := HarnessRunOrigin(self.run.Id(), self.id, false)
		reason := "its answer was withheld"
		if err == nil {
			reason = harnessStepStop(out.StopReason)
		}
		return parent.deliverStepMessage(ctx, origin, fmt.Sprintf("Step %q stopped: %s. The steps that need it cannot start.", self.step.Step, reason), self.step.finish(AgentWorkFailed))
	}
	text, err := harnessJsonOf(out)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	answers := &harnessAgentWaitTarget{agent: self, idle: self.idle}
	self.stateLock.Unlock()
	return parent.deliverWake(ctx, &harnessQueued{wake: true, origin: HarnessRunOrigin(self.run.Id(), self.id, trust == HarnessToolUntrusted),
		text: fmt.Sprintf("Child answer\n%s", text), step: self.step.finish(AgentWorkDone), answers: answers})
}

// Why a plan step's child stopped, in the host's own words.
func harnessStepStop(stopReason string) string {
	switch stopReason {
	case HarnessStopCheckFailed:
		return "its check failed"
	case HarnessStopAborted:
		return "it was stopped"
	case HarnessStopMaxTurns:
		return "it used every turn it had"
	}
	return "it ended with " + stopReason
}

// A child tells its parent before it turns idle, so an answer agent_wait returns is already queued here as a message
// too. Take that message back, or the answer reaches the context twice (D-PAR-6). A plan step's message stays without
// the answer, since its receipt ends the step.
func (self *harnessAgent) takeBackAnswers(returned []harnessAgentWaitTarget) {
	taken := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		kept := make([]*harnessQueued, 0, len(self.steering))
		changed := false
		for _, item := range self.steering {
			if item.answers == nil || !slices.Contains(returned, *item.answers) {
				kept = append(kept, item)
				continue
			}
			changed = true
			if item.step != nil {
				receipt := *item
				receipt.answers = nil
				receipt.text = fmt.Sprintf("Child %s finished its plan step. agent_wait returned its answer.", item.answers.agent.id)
				kept = append(kept, &receipt)
			}
		}
		self.steering = kept
		return changed
	}()
	if taken {
		steering, followUps := self.queues()
		self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
	}
}
