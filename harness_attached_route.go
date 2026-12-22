//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
)

// A server-local description of a single live binding. There is no
// receipt, permission, or user-supplied route in this type.
type AttachedHarnessRoute struct {
	Session string
	Path    string
	Active  AgentThreadId
	Waiting bool
}

// Pin an existing hook, or a waiter's only unambiguous session, to the
// exact device, login, relay and live signed advertisement.
func (self *AttachedHarnessHost) Route(ctx context.Context, relay *AttachedHarnessRelay, session string) (*AttachedHarnessRoute, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if relay == nil || self.queue == nil {
		return nil, errAttachedSession
	}
	var row *attachedHostSession
	for id, candidate := range self.sessions {
		if candidate.relay != relay || session != "" && session != id {
			continue
		}
		if row != nil {
			return nil, errAttachedSession
		}
		row = candidate
	}
	if row == nil || row.hook.RecordStart == nil {
		return nil, errAttachedSession
	}
	vault, err := self.vault()
	if err != nil || !self.holdsRegistration(ctx, vault, row) {
		return nil, errAttachedSession
	}
	if err := self.eligible(ctx, vault, relay); err != nil {
		retired := self.retireIneligible(ctx, vault, row, err)
		return nil, errors.Join(err, retired, self.publish(ctx))
	}
	offers, err := vault.offers(ctx)
	if err != nil {
		return nil, err
	}
	for _, offer := range offers {
		if offer.stale || offer.hostId != vault.place.sidecarId || offer.session.Agent != row.session.Agent ||
			offer.session.Session != row.session.Session || offer.session.Harness != row.session.Harness ||
			offer.session.Version != row.session.Version || offer.session.Path != row.session.Path {
			continue
		}
		route := &AttachedHarnessRoute{Session: row.session.Session, Path: row.session.Path, Waiting: row.waiting() > 0}
		for id, held := range row.tasks {
			if held.started {
				if route.Active != (AgentThreadId{}) {
					return nil, errAttachedStale
				}
				route.Active = id
			}
		}
		if !self.holdsSession(ctx, vault, row) {
			return nil, errAttachedStale
		}
		return route, nil
	}
	return nil, errAttachedStale
}
