// §6.4's witness, stops and alarms rows as they read witnessed_at (D-TRUST-10): the refresh at the end of
// an exchange that counts, the bound the stop reads, and the 24 h alarm. A device never witnessed runs
// its clock from this state's first start, so a new device gets the bound's grace before its first
// HeadCheck, and not a stop at once. The bound and the alarm count the time a device slept, which its
// process's own clock leaves out, and a wall clock set back after a witness begins them again from there
// and never waits out the difference (headStopElapsed, settleTimesWithLock).
//
// HeadStopState's methods, with its rules (rpc_headcheck_stop.go). No connect type appears here.

package sidecar

import (
	"maps"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The stop's bound: ServiceSettings.witness_bound_hours as this device's newest state holds it, 72 h
// when the config leaves it unset. A value outside 24 to 168 h is refused, and so is a config head this
// device could not read: either way the stop reads the least the config may set, 24 h, the side that
// bounds exposure.
func (self *HeadStopState) witnessBound() time.Duration {
	hours, known := self.env.WitnessBoundHours()
	switch {
	case !known:
		return WitnessBoundMinHours * time.Hour
	case hours == 0:
		return WitnessBoundDefaultHours * time.Hour
	case hours < WitnessBoundMinHours || WitnessBoundMaxHours < hours:
		if self.env.Log.V(1).Enabled() {
			self.env.Log.Infof("[headcheck] witness_bound_hours %d refused, outside %d to %d", hours, WitnessBoundMinHours, WitnessBoundMaxHours)
		}
		return WitnessBoundMinHours * time.Hour
	}
	return time.Duration(hours) * time.Hour
}

// The newest consistent witness (§6.4), what Status shows as witnessed_at. Zero: none yet.
func (self *HeadStopState) WitnessedAt() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.witnessedAt
}

// When peerId last ended an exchange with this device, consistent or not, since this process started; false for none.
func (self *HeadStopState) PeerSeenAt(peerId Id) (time.Time, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at, ok := self.peerIdSeenAt[peerId]
	return at, ok
}

// The auth pin the newest consistent witness compared, the state witnessed_at names; nil while none has
// been. A copy.
func (self *HeadStopState) WitnessedPin() *bridge.AuthPin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return headCheckPinCopy(self.witnessPin)
}

// The withheld tip this device holds proof of withholding for, which its HeadCheck sends as proven and
// which stops sealing in shared groups until api serves it (§6.4's proven row); nil while it holds none.
// A copy.
func (self *HeadStopState) Withheld() *bridge.AuthPin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.state.withheld == nil {
		return nil
	}
	return headCheckPinCopy(self.state.withheld.pin)
}

// The UNVERIFIED auth pins held, as AuthPin bytes, highest first, what Status shows (§6.4's alarms row).
// Empty: none.
func (self *HeadStopState) Unverified() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.state.unverifiedPins()
}

// Where the unwitnessed clock runs from: the last consistent witness, or on a device never witnessed,
// this state's first start.
func (self *HeadStopState) lastWitnessWithLock() time.Time {
	if !self.witnessedAt.IsZero() {
		return self.witnessedAt
	}
	return self.unwitnessedSince
}

// How long since has been at now, by this process's own clock or by the wall clock, whichever shows more. The
// process's clock stops while the device sleeps, so alone it would let a laptop that sleeps most of the day seal for
// days past the bound, and the wall clock alone loses what it was set back by. Negative where both put since past now.
func headStopElapsed(since time.Time, now time.Time) time.Duration {
	return max(now.Sub(since), now.Round(0).Sub(since.Round(0)))
}

// Puts at now each time this state counts from that the clock now stands before: it was stamped by a clock that ran
// ahead and has been set back, and what it stamps came before now whatever that clock said. Without it a server could
// hide a Remove for as long as the clock had been ahead, the bound and the alarms beside it. Answers whether it moved
// one, which the caller persists.
func (self *HeadStopState) settleTimesWithLock(now time.Time) bool {
	settled := false
	settle := func(at *time.Time) {
		if !at.IsZero() && headStopElapsed(*at, now) < 0 {
			*at = now
			settled = true
		}
	}
	settle(&self.witnessedAt)
	settle(&self.unwitnessedSince)
	for _, revocation := range self.revocations {
		settle(&revocation.since)
	}
	return settled
}

// Ends one exchange with peerId, once its acts have run: refreshes witnessed_at when witnessDecision
// counts it, but only for this device's pin as it stands now, since a witness never refreshes a pin it
// did not reconcile; and lets the revoker see the pin the peer holds. message is what the peer sent and
// forked whether any of the exchange's steps found a fork. Answers the witness, nil for none.
func (self *HeadStopState) witness(peerId Id, message headCheckMessage, forked bool) *headCheckWitness {
	self.stepLock.Lock()
	defer self.stepLock.Unlock()
	mine := self.mine()
	state := func() headCheckState {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.peerIdSeenAt[peerId] = self.env.Clock.Now()
		return self.state
	}()
	witness := headCheckWitnessFor(state, mine, peerId, message, forked)
	auth := mine.sources.Auth
	myPin := auth.Pin()
	peerPin := message.GetAuth()
	// the revoker counts a peer that holds a pin on this device's chain, standing as a witness would: of
	// this device's current store, since another store's pin names another log (D-PROTO-26)
	var heldPin *bridge.AuthPin
	peer := headCheckPeerFor(mine, peerId, message)
	if headCheckPinValid(myPin) && headCheckPinValid(peerPin) && headCheckStanding(peer) && !peer.Suspended && !peer.OtherStore {
		switch headCheckRelate(auth, myPin, peerPin) {
		case headCheckRelationSame, headCheckRelationOnChain:
			heldPin = peerPin
		}
	}

	testHookBarrier("rpc.witness_refresh", peerId.String())
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		changed := false
		if witness != nil && headCheckPinEqual(witness.pin, myPin) {
			self.witnessedAt = witness.at
			self.witnessPin = headCheckPinCopy(witness.pin)
			self.unwitnessedAlarmed = false
			self.unwitnessedWake = time.Time{}
			changed = true
		}
		if heldPin != nil && self.clearRevocationsWithLock(heldPin) {
			changed = true
		}
		if changed {
			self.version += 1
		}
		return changed
	}()
	if changed {
		self.afterChange(nil)
	}
	if witness != nil && !headCheckPinEqual(witness.pin, myPin) {
		return nil
	}
	return witness
}

// What a round does about an own device that left its HeadCheck unanswered (rpc_headcheck_wake.go).
type headStopSummons int

const (
	// This device needs no witness of it, so it sleeps on.
	headStopSummonsUnneeded headStopSummons = iota
	// A witness is needed, and the device was summoned lately.
	headStopSummonsHeld
	// It is summoned now.
	headStopSummonsDue
)

// Whether the silent own device is summoned for a witness at now, and if so holds the next summons of it for
// HeadCheckWakeInterval. One is needed once the last consistent witness is HeadCheckWakeAge old, or while a revocation
// this device signed has been seen by no peer: a device asleep through an ordinary day is left alone, so the one wake an
// hour api lets it have stays free for a notice to the person (§6.4's Bound).
func (self *HeadStopState) takeSummons(sidecarId Id, now time.Time) headStopSummons {
	settings := self.env.Settings
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.revocations) == 0 && headStopElapsed(self.lastWitnessWithLock(), now) < settings.HeadCheckWakeAge {
		return headStopSummonsUnneeded
	}
	maps.DeleteFunc(self.summonsHolds, func(_ Id, until time.Time) bool { return !clockBeforeEnd(now, until) })
	if _, held := self.summonsHolds[sidecarId]; held {
		return headStopSummonsHeld
	}
	self.summonsHolds[sidecarId] = now.Add(settings.HeadCheckWakeInterval)
	return headStopSummonsDue
}

// The summons asked for at askedAt woke no one, refused or lost: the next may go once api's own hour since is up.
func (self *HeadStopState) summonsFailed(sidecarId Id, askedAt time.Time) {
	settings := self.env.Settings
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.summonsHolds[sidecarId] = askedAt.Add(min(settings.WakeInterval, settings.HeadCheckWakeInterval))
}

// The run loop's part for witnessed_at: the 24 h alarm, once per lapse, re-armed by the next witness. A device that was
// off or asleep as it came due, so sees it a HeadCheckInterval or more late, compares before it alarms: the alarm waits
// one HeadCheckInterval, in which a round runs, and a witness then ends the lapse. A lapse has one such wait, kept over
// a restart and a sleep, so a phone that never stays open for an interval still alarms at its next start past the wait.
// SealAllowed never waits.
// Answers its alarm, if due, its next deadline, zero for none, and whether it began a wait, which the caller persists.
func (self *HeadStopState) witnessTickWithLock(now time.Time, myPinBytes []byte) (alarms []SidecarEvent, next time.Time, waits bool) {
	if self.unwitnessedAlarmed {
		return nil, time.Time{}, false
	}
	interval := self.env.Settings.HeadCheckInterval
	alarmAt := now.Add(HeadCheckUnwitnessedAlarmTimeout - headStopElapsed(self.lastWitnessWithLock(), now))
	switch {
	case self.unwitnessedWake.IsZero():
		if 0 < interval && !now.Before(alarmAt.Add(interval)) {
			self.unwitnessedWake = now.Add(interval)
			return nil, self.unwitnessedWake, true
		}
	case now.Add(interval).Before(self.unwitnessedWake):
		// the clock went back since the wait began: it is never longer than one interval from now
		self.unwitnessedWake = now.Add(interval)
		return nil, self.unwitnessedWake, true
	case alarmAt.Before(self.unwitnessedWake):
		alarmAt = self.unwitnessedWake
	}
	if now.Before(alarmAt) {
		return nil, alarmAt, false
	}
	self.unwitnessedAlarmed = true
	var witnessPinBytes []byte
	if self.witnessPin != nil {
		witnessPinBytes = headCheckEvidence(self.witnessPin)
	}
	return []SidecarEvent{headStopAlarm(SidecarHeadAlarmUnwitnessed, nil, myPinBytes, witnessPinBytes)}, time.Time{}, false
}
