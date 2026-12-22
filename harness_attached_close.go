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
// sending devices. Any other cause ends the binding, and nothing is answered
// from a revoked registration or an unverified identity.
func (self *AttachedHarnessHost) closeIneligible(ctx context.Context, vault *attachedVault, row *attachedHostSession, cause error) error {
	if !attachedPolicyRefusal(row.session.Harness, cause) || !vault.place.attachedWriter(vault.place.sidecarId, false) ||
		!self.holdsRegistration(ctx, vault, row) {
		self.forget(row.session.Session)
		return nil
	}
	cards, err := row.inbox(ctx, vault)
	if err != nil {
		return err
	}
	var failed error
	for id, held := range row.tasks {
		// A started run keeps its turn in the harness. Forget it here, so that
		// no later turn, begun under another policy, can answer for it.
		if held.started {
			self.release(row, id)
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
			self.forget(row.session.Session)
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
