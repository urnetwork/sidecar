//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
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
// reason naming the policy. Any other cause ends the binding, and nothing is
// answered from a revoked registration or an unverified identity.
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

// The session is over, so nothing later can answer for what it still holds: a
// run it worked on ends here without a result, and one that waited behind it is
// refused. The thread is this device's own answer even as the hook that brought
// the end gives up, and a session another registration took over keeps its runs.
func (self *AttachedHarnessHost) endTasks(ctx context.Context, row *attachedHostSession) {
	ctx = context.WithoutCancel(ctx)
	if len(row.tasks) == 0 || row.claim != nil && !row.claim.lease.verify(ctx) {
		return
	}
	vault, err := self.vault()
	if err != nil {
		return
	}
	for id, held := range row.tasks {
		card, _, err := held.latest(ctx, vault)
		if err != nil || card.finished() {
			continue
		}
		if card.withdrawing && !card.started {
			self.withdraw(ctx, vault, row, card)
			continue
		}
		over := &AgentAttachedRun{Op: "refused", Code: attachedSessionClosed, Reason: "The session closed before it reached this task."}
		if card.started {
			text := ""
			over = &AgentAttachedRun{Op: "result", Text: &text, StopReason: attachedSessionClosed}
		}
		vault.reply(ctx, card, over, AgentMessageId{})
		self.release(row, id)
	}
}
