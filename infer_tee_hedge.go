//go:build !ios_extension && !sidecar_http

// Rendezvous for one unanswered TEE call (§34.9). Each side still takes
// its own gate, budget, verifier, nonce and sealed request. Neither sends
// an instance identifier from the prompt or trusts an id alone.
package sidecar

import "sync"

// The race lasts only until this turn receives its first content. Retain
// identities, never admission bytes that another attempt might replay.
type inferTeeRace struct {
	stateLock sync.Mutex
	primary   inferTeeTarget
	other     inferTeeTarget
	key       inferTeePinKey
	claimed   bool
}

// A secondary selection is immutable across its separate admission.
type inferTeeHedge struct {
	key     inferTeePinKey
	primary inferTeeTarget
	other   inferTeeTarget
}

// Publish only an actual send, not a discovery or an unselected plan.
// The primary cannot move to the other instance if the hedge took it.
func (self *inferTeeRace) sending(key inferTeePinKey, pair inferTeePair, attempt *inferTeeVerifiedInvocation) bool {
	if self == nil {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.claimed {
		return false
	}
	self.key = key
	self.primary = attempt.target()
	self.other = inferTeeTarget{}
	if attempt == pair.first && pair.second != nil {
		self.other = pair.second.target()
	}
	return true
}

// Stop advertising this target the moment a rate or capacity move begins.
// This races with the timer, but one of them alone may use the second.
func (self *inferTeeRace) ended() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.other = inferTeeTarget{}
	return self.claimed
}

// Only the timer for this dispatch can take the hedge. An absent second
// permits the Harness to consider its separately approved named alternate.
func (self *inferTeeRace) claim() *inferTeeHedge {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.claimed || self.key.runId == (Id{}) || self.primary.instance == "" || self.other.instance == "" ||
		self.primary.chip == self.other.chip || self.primary.instance == self.other.instance {
		return nil
	}
	self.claimed = true
	return &inferTeeHedge{key: self.key, primary: self.primary, other: self.other}
}

// The new evidence must still cover both targets of this exact draw.
// A new primary, key or holder leaves only the original dispatch running.
func (self *inferTeeHedge) resolve(pins *inferTeePins, key inferTeePinKey, verified []*inferTeeVerifiedInvocation) *inferTeeVerifiedInvocation {
	if self == nil || self.key != key {
		return nil
	}
	next := pins.hedge(key, self.primary, verified)
	if next == nil || next.target() != self.other {
		return nil
	}
	return next
}
