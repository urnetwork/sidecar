//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// Whether the person's or their Team's current model policy, and nothing
// about the binding itself, stands against new work for this session.
func attachedPolicyRefusal(binary string, cause error) bool {
	refusal, blocked := errors.AsType[*AttachedModelRefusal](cause)
	return blocked && refusal.binary == binary
}

// A policy can close a session to new tasks and open it again while the
// harness stays open, so the session and its offer remain: the offer says what
// the session can run, and every reader and this daemon apply the current
// policy to it. What waits is refused now, including requests from older
// sending devices, and a run already started ends without a result, its stop
// reason naming the policy. Any other cause ends the binding. What the session
// held then ends with it, in words only while this device proves that it was
// the last to hold the session (tellEnd), so nothing is answered from a revoked
// registration or an unverified identity.
func (self *AttachedHarnessHost) closeIneligible(ctx context.Context, vault *attachedVault, row *attachedHostSession, cause error) error {
	if err := ctx.Err(); err != nil {
		// the check that gave cause may have ended with its caller
		return err
	}
	if !attachedPolicyRefusal(row.session.Harness, cause) || !vault.place.attachedWriter(vault.place.sidecarId, false) ||
		self.lostRegistration(ctx, vault, row) {
		self.forget(row.session.Session)
		return nil
	}
	cards, err := row.inbox(ctx, vault)
	if err != nil {
		return err
	}
	var failed error
	for _, held := range row.tasks {
		if held.extra != nil && held.extra.ending != nil {
			// it ended before the policy did, and its thread is still to say how
			continue
		}
		switch {
		case held.started && held.extra != nil && held.extra.session != nil:
			self.endWithLock(ctx, row, held, attachedPolicyEnding(cause))
		case held.started:
			failed = errors.Join(failed, self.endRefused(ctx, vault, row, held, cause))
			if held.extra == nil && row.codex != nil && row.session.Path == "app-server" {
				row.codex.leaving = true
			}
		}
	}
	for _, card := range cards {
		opening := card.opening
		held := row.tasks[opening.Message.Thread]
		if card.started || card.hostId != vault.place.sidecarId ||
			held != nil && (held.key != row.key() || held.opening.Message.Id != opening.Message.Id ||
				held.opening.PushId != opening.PushId || held.opening.SignerSidecarId != opening.SignerSidecarId) {
			continue
		}
		if _, err := vault.taskOrigin(opening); err != nil {
			continue
		}
		if !self.holdsRegistration(ctx, vault, row) {
			if ctx.Err() == nil {
				self.forget(row.session.Session)
			}
			return errors.Join(failed, errAttachedStale)
		}
		if card.withdrawing {
			if held != nil {
				failed = errors.Join(failed, self.withdraw(ctx, vault, row, card))
			}
			continue
		}
		failed = errors.Join(failed, self.refuse(ctx, vault, row, card, cause))
	}
	return failed
}

// A run already started keeps its turn in the harness. End its thread, where a
// policy is the cause, and forget it here, so that its asker waits on nothing
// and no later turn, begun under another policy, can answer for it.
func (self *AttachedHarnessHost) endRefused(ctx context.Context, vault *attachedVault, row *attachedHostSession, held *attachedReservation, cause error) error {
	var failed error
	if refusal, blocked := errors.AsType[*AttachedModelRefusal](cause); blocked {
		failed = held.end(ctx, vault, refusal.Error())
	}
	self.release(row, held.opening.Message.Thread)
	return failed
}

// Ends the thread of a run its session worked on, with no result and the
// reason it stopped. The thread is this device's own answer, so it is written
// even as the hook that brought the end gives up.
func (self *attachedReservation) end(ctx context.Context, vault *attachedVault, reason string) error {
	ctx = context.WithoutCancel(ctx)
	card, _, err := self.latest(ctx, vault)
	if err != nil || card.finished() || !card.started {
		return err
	}
	text := ""
	_, err = vault.reply(ctx, card, &AgentAttachedRun{Op: "result", Text: &text, StopReason: reason}, AgentMessageId{})
	return err
}

// A run that its session left behind, kept until its thread says how it ended.
type attachedEndedRun struct {
	session *attachedHostSession
	held    *attachedReservation
	// The one message that says so, whichever try lands it.
	endingId AgentMessageId
	// When the host stops trying: a closed session's offer has left the picker by
	// then. Set at the first try with a vault.
	until time.Time
}

// The session is over, so nothing later can answer for what it still holds: a
// run it worked on ends here without a result, and one that waited behind it is
// refused. The thread is this device's own answer even as the hook that brought
// the end gives up, and a session another device took over keeps its runs.
func (self *AttachedHarnessHost) endTasks(ctx context.Context, row *attachedHostSession) error {
	if !self.leaveTasks(row) {
		return nil
	}
	return self.tellLeft(ctx)
}

// Moves what the session holds to the runs whose threads are still to say how
// they ended, and answers whether it held any.
func (self *AttachedHarnessHost) leaveTasks(row *attachedHostSession) bool {
	left := len(row.tasks) != 0
	for id, held := range row.tasks {
		self.ended = append(self.ended, &attachedEndedRun{session: row, held: held})
		self.release(row, id)
	}
	return left
}

// Ends the runs that sessions left behind, now or, where the vault cannot be
// opened, once it can.
func (self *AttachedHarnessHost) tellLeft(ctx context.Context) error {
	vault, err := self.vault()
	if err != nil {
		self.retryEnded()
		return err
	}
	return self.tellEnded(ctx, vault)
}

// Asks again later while a run waits for its end. The settings are those of the
// last vault this host published in, which every session's offer goes through.
func (self *AttachedHarnessHost) retryEnded() {
	if self.settings != nil && len(self.ended) > 0 && self.endedStop == nil && self.settings.WatchRetryWait > 0 {
		self.endedStop = self.clock.AfterFunc(self.settings.WatchRetryWait, self.retellEnded)
	}
}

// Writes the end of each run that still waits for one. A word that does not
// land, as on a device that went offline with its session, is tried again later.
func (self *AttachedHarnessHost) tellEnded(ctx context.Context, vault *attachedVault) error {
	settings := vault.agents.settings
	self.settings = settings
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settings.Attached.WatchTimeout)
	defer cancel()
	var failed error
	reachable := true
	self.ended = slices.DeleteFunc(self.ended, func(run *attachedEndedRun) bool {
		if run.until.IsZero() {
			run.until = self.clock.Now().Add(settings.Attached.OfferExpiry)
		}
		if !self.clock.Now().Before(run.until) {
			return true
		}
		if !reachable {
			return false
		}
		err := self.tellEnd(ctx, vault, run)
		// a stale thread says nothing of the next one, and a store that did not answer does
		reachable = err == nil || errors.Is(err, errAttachedStale)
		failed = errors.Join(failed, err)
		return err == nil
	})
	self.retryEnded()
	return failed
}

// The next try.
func (self *AttachedHarnessHost) retellEnded() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.endedStop = nil
	self.tellLeft(context.Background())
}

// Nothing is left to say once the thread has ended, or another device holds the
// session. A session opened since under the same name finds a request that never
// started in its own inbox.
func (self *AttachedHarnessHost) tellEnd(ctx context.Context, vault *attachedVault, run *attachedEndedRun) error {
	if claim := run.session.claim; claim != nil {
		if ours, err := self.heldLast(ctx, claim); err != nil || !ours {
			return err
		}
	}
	card, _, err := run.held.latest(ctx, vault)
	if err != nil || card.finished() {
		return err
	}
	if next := self.sessions[run.session.session.Session]; !card.started && next != nil && next != run.session {
		return nil
	}
	if card.started && run.held.extra != nil && run.held.extra.ending != nil {
		// a run in a session of its own had ended before, and only its thread did not say so yet
		return vault.replyEnding(ctx, card, run.held.extra)
	}
	over := &AgentAttachedRun{Op: "refused", Code: attachedSessionClosed, Reason: "The session closed before it reached this task."}
	receipt := AgentMessageId{}
	if card.started {
		text := ""
		over = &AgentAttachedRun{Op: "result", Text: &text, StopReason: attachedSessionClosed}
	} else if card.withdrawing {
		over, receipt = run.held.withdrawn(card)
	}
	if receipt == (AgentMessageId{}) {
		if run.endingId == (AgentMessageId{}) {
			if run.endingId, err = NewAgentMessageId(); err != nil {
				return err
			}
		}
		receipt = run.endingId
	}
	if waiting, err := vault.agents.landWaiting(ctx, receipt, card.latest+1); waiting || err != nil {
		return err
	}
	_, err = vault.reply(ctx, card, over, receipt)
	return err
}
