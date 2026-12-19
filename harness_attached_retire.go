//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
)

// A refresh or a hook may see a stricter floor before the next idle
// notification. Close the matching waiting requests before retiring
// the local session, including requests from older sending devices.
// Never reply using a revoked registration or an unverified identity.
func (self *AttachedHarnessHost) retireIneligible(ctx context.Context, vault *attachedVault, row *attachedHostSession, cause error) error {
	defer self.forget(row.session.Session)
	refusal, blocked := errors.AsType[*AttachedModelRefusal](cause)
	if !blocked || refusal.binary != row.session.Harness || !vault.place.attachedWriter(vault.place.sidecarId, false) ||
		!self.holdsRegistration(ctx, vault, row) {
		return nil
	}
	cards, err := row.inbox(ctx, vault)
	if err != nil {
		return err
	}
	var failed error
	for _, card := range cards {
		opening := card.opening
		held := row.tasks[opening.Message.Thread]
		if card.started || card.hostId != vault.place.sidecarId ||
			held != nil && (held.started || held.key != row.key() || held.opening.Message.Id != opening.Message.Id ||
				held.opening.PushId != opening.PushId || held.opening.SignerSidecarId != opening.SignerSidecarId) {
			continue
		}
		if _, err := vault.taskOrigin(opening); err != nil {
			continue
		}
		if !self.holdsRegistration(ctx, vault, row) {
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
