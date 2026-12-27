//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// How often a device writes its offers while the network keeps every version of
// a file (DESIGN §19.11's format2 gate closed). Each write stays for good then,
// so the file is written where it says something new, and before it reads stale:
//
//	sessions     one that opened, closed or changed is written at once,
//	             OfferKeptDayCount times in 24 hours, then once an OfferKeptInterval
//	their work   that one works, rests or has tasks waiting, once an
//	             OfferKeptWorkMinInterval, OfferKeptWorkDayCount times in 24 hours,
//	             then once an OfferKeptWorkInterval
//	nothing new  once an OfferKeptRefresh while a session is open
//
// So the file is behind by OfferKeptWorkInterval at most. Where the network holds
// versionless files, every pass writes.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// What the last write said and when, under the host's lock. A new daemon starts
// with none, and its first pass writes.
type attachedOfferPace struct {
	vaultId Id
	// the device's name and its sessions, whole and with nothing of their work; nil for no write yet
	whole    []byte
	sessions []byte
	at       time.Time
	// the last 24 hours' writes for changed sessions and for changed work, oldest first
	sessionTimes []time.Time
	workTimes    []time.Time
	// the file doesn't say the newest yet
	waiting bool
}

// The sessions as compared with the last write, whole and with nothing of their
// work.
func attachedOfferWords(device string, sessions []*attachedSession) (whole []byte, standing []byte, err error) {
	if whole, err = json.Marshal([]any{device, sessions}); err != nil {
		return nil, nil, err
	}
	resting := make([]*attachedSession, 0, len(sessions))
	for _, session := range sessions {
		copied := *session
		copied.Idle, copied.Queued = true, 0
		resting = append(resting, &copied)
	}
	standing, err = json.Marshal([]any{device, resting})
	return whole, standing, err
}

// Writes the file if it is due or a change of it has to be there now, and says
// after how long the next pass is.
func (self *attachedOfferPace) publish(ctx context.Context, vault *attachedVault, device string, sessions []*attachedSession, clock Clock, hurry bool) (time.Duration, error) {
	settings := &vault.agents.settings.Attached
	if !vault.keepsVersions() {
		*self = attachedOfferPace{}
		return settings.OfferRefresh, vault.publish(ctx, device, sessions)
	}
	whole, standing, err := attachedOfferWords(device, sessions)
	if err != nil {
		return 0, err
	}
	now := clock.Now()
	self.sessionTimes, self.workTimes = keptDayTimes(self.sessionTimes, now), keptDayTimes(self.workTimes, now)
	first := self.whole == nil || self.vaultId != vault.vaultId
	changed := first || !bytes.Equal(self.sessions, standing)
	worked := !changed && !bytes.Equal(self.whole, whole)
	due := self.at
	switch {
	case first || changed && len(self.sessionTimes) < settings.OfferKeptDayCount:
	case changed:
		due = due.Add(settings.OfferKeptInterval)
	case worked && len(self.workTimes) < settings.OfferKeptWorkDayCount:
		due = due.Add(settings.OfferKeptWorkMinInterval)
	case worked:
		due = due.Add(settings.OfferKeptWorkInterval)
	case len(sessions) == 0:
		self.waiting = false
		return 0, nil
	default:
		due = due.Add(settings.OfferKeptRefresh)
	}
	self.waiting = changed || worked
	if wait := due.Sub(now); 0 < wait && !(hurry && self.waiting) {
		// the sessions are looked at as often as ever
		return min(wait, settings.OfferRefresh), nil
	}
	if err := vault.publish(ctx, device, sessions); err != nil {
		return 0, err
	}
	self.vaultId, self.whole, self.sessions, self.at, self.waiting = vault.vaultId, whole, standing, now, false
	switch {
	case changed:
		self.sessionTimes = append(self.sessionTimes, now)
	case worked:
		self.workTimes = append(self.workTimes, now)
	}
	return settings.OfferRefresh, nil
}
