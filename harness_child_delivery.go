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
	// after a stop it waits for a prompt: the work a person stopped starts nothing by itself. What the person answers to
	// a question that the stopped run left open is no such work: the run goes on with it (DESIGN-COMPUTE §36.6)
	if self.running || self.paused != nil || self.stopped && !item.person || !item.wake {
		self.queueWithLock(item, !item.followUp)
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
	return &harnessInput{requested: self.requested, wake: self.wake && !self.followUp, person: self.person, text: self.text, images: self.images, material: self.material, origin: self.origin,
		step: self.step, job: self.job, calendar: self.calendar, resultOf: self.resultOf, decisions: self.decisions, decided: self.decided, inbox: self.inbox}
}

// The preceding turn may have drained its queues just before a person wrote
// or a child replied. Claim the first undelivered text of the person, else
// the first wake, a follow-up's only after every other, while ending that turn
// under the same lock. A paused prompt keeps the queue for Resume, and nothing
// starts after a stop. A steer or follow-up of anyone's that came for the
// ending run counts as well once the run ended by itself. One that stopped for
// another reason keeps them for the person.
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

// The person's text that starts the next run, in the order in which a turn
// would have taken it. What was queued while the run still worked waits for
// another prompt where that run didn't end well, as before.
func (self *harnessAgent) claimPersonMessageWithLock() (context.Context, *harnessInput) {
	if self.scheduleFailedWithLock() {
		return nil, nil
	}
	for _, queue := range []*[]*harnessQueued{&self.steering, &self.followUps} {
		for i, item := range *queue {
			if !item.typed || !item.late && self.lastStopReason != HarnessStopEnded {
				continue
			}
			runCtx, err := self.startRunWithLock()
			if err != nil {
				return nil, nil
			}
			*queue = append((*queue)[:i:i], (*queue)[i+1:]...)
			return runCtx, &harnessInput{requested: item.requested, text: item.text, images: item.images, material: item.material, origin: item.origin}
		}
	}
	return nil, nil
}

// Who had a child stopped, zero for the person, a deadline or the run around it.
type harnessStopper int

const (
	// The child's own parent, whose agent_stop answered it.
	harnessStoppedByParent harnessStopper = iota + 1
	// Another agent of the run.
	harnessStoppedByAgent
)

// Aborts the agent for caller's agent_stop, nil for a call from outside the agents.
func (self *harnessAgent) stopFor(caller *harnessAgent) {
	if caller != nil {
		by := harnessStoppedByAgent
		if caller == self.parent {
			by = harnessStoppedByParent
		}
		self.stateLock.Lock()
		self.stoppedBy = by
		self.stateLock.Unlock()
	}
	self.Abort()
}

// Tells the parent that this child's run ended: its answer, or why there is
// none (D-PAR-6). An answer passes exactly the checks of agent_wait, including
// the child's marks. A refused answer never falls back to its raw text: the
// parent then hears the host's own words. A child cut by its deadline has no
// answer, whatever it said last. spoke says whether this run wrote any message,
// since a run that wrote none still holds the last one of the run before.
func (self *harnessAgent) tellParent(cut bool, spoke bool) error {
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
	self.stateLock.Lock()
	stopReason, failure, stoppedBy := self.lastStopReason, self.lastFailure, self.stoppedBy
	answers := &harnessAgentWaitTarget{agent: self, idle: self.idle}
	self.stateLock.Unlock()
	out, trust, err := harnessWaitAnswer(ctx, parent, self)
	ended := stopReason
	if cut {
		ended = harnessChildCut
		if err == nil {
			out.StopReason = harnessChildCut
		}
	}
	if self.step != nil && (err != nil || out.StopReason != HarnessStopEnded) {
		// No authored data can escape on refusal or an unsuccessful stop.
		origin := HarnessRunOrigin(self.run.Id(), self.id, false).workOf(self)
		reason := "its answer was withheld"
		if err == nil {
			reason = harnessStepStop(out.StopReason)
		}
		return parent.deliverStepMessage(ctx, origin, fmt.Sprintf("Step %q stopped: %s. The steps that need it cannot start.", self.step.Step, reason), self.step.finish(AgentWorkFailed))
	}
	wake := true
	if self.step == nil && stopReason == HarnessStopAborted && !cut {
		if stoppedBy == harnessStoppedByParent {
			return nil
		}
		// The person may have stopped the whole run, its parent just before or after it. The parent then hears of this
		// child when it next runs, and nobody's stop starts it again.
		wake = stoppedBy == harnessStoppedByAgent
	}
	heading := "Child answer"
	switch {
	case err != nil:
		self.harness.log.Warningf("[harness]child answer withheld: %v", err)
		heading, trust = harnessChildNoAnswer, HarnessToolTrusted
		out = &harnessAgentOut{Agent: self.id.String(), Name: self.cardName(), Status: "settled", StopReason: ended, StopMessage: harnessChildStop(ended, failure)}
		if ended == HarnessStopEnded {
			out.StopMessage = "its answer was withheld, because it did not pass the checks its launch set"
		}
	case out.StopReason != HarnessStopEnded:
		heading = harnessChildNoAnswer
		if out.StopMessage == "" {
			out.StopMessage = harnessChildStop(out.StopReason, failure)
		}
		if !spoke {
			out.Message = ""
		}
	}
	text, err := harnessJsonOf(out)
	if err != nil {
		return err
	}
	step := self.step.finish(AgentWorkDone)
	if step != nil {
		step.Refused = self.refusedMakes()
	}
	return parent.deliverWake(ctx, &harnessQueued{wake: wake, origin: HarnessRunOrigin(self.run.Id(), self.id, trust == HarnessToolUntrusted).workOf(self),
		text: fmt.Sprintf("%s\n%s", heading, text), step: step, answers: answers})
}

// The first line of a message that says a child ended and brings no answer.
const harnessChildNoAnswer = "Child ended without an answer"

// Why a child ended, in the host's own words: nothing here is the child's or its model's text.
func harnessChildStop(stopReason string, failure *InferError) string {
	if stopReason == harnessChildCut {
		return "its deadline came before it was done"
	}
	if stopReason == HarnessStopError && failure != nil {
		if failure.Model == "" {
			return fmt.Sprintf("its model call failed: %s", failure.Code)
		}
		return fmt.Sprintf("its model call failed: %s from %s", failure.Code, failure.Model)
	}
	return harnessStepStop(stopReason)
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
		self.emitQueues()
	}
}
