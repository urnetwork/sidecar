//go:build !ios_extension

// The app and daemon restore their enrolled sidecar identity before starting a client generation. On a leg whose
// generations run a connect client, the generation's connect identity comes with it (identity_connect.go): read with
// the identity at every pass, so a record that fails is Failed as the identity's would be, and drawn and kept at the
// generation's first start, before its client opens.

package sidecar

import (
	"bytes"
	"crypto/rand"
	"errors"
)

// The open instance's half: read this network's identity and token, and run its generation. bindingWaits says that a
// pending binding is still to be judged, since something else holds the enrollment: the pass started no client then and
// left the state as it was, and the loop wakes once the enrollment is free.
func (self *Sidecar) reconcileOpen() (bindingWaits bool) {
	foreground := self.foregroundOf()
	var networkId *Id
	var revoked bool
	var endedGeneration int64
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.networkId != nil {
			id := *self.networkId
			networkId = &id
		}
		revoked = self.lifecycle.state == SidecarStateRevoked
		endedGeneration = self.endedGeneration
	}()
	if revoked {
		self.stopGeneration()
		return
	}
	if networkId == nil {
		// not enrolled in any network yet
		self.stopGeneration()
		self.leaveForUnenrolled("")
		return
	}
	if self.instance.startOverPending(*networkId) {
		// An interrupted enrollment may already have written a new-looking keychain. Only the
		// committed network record and receipt can make it this Sidecar's identity.
		self.stopGeneration()
		if self.instance.startOverPending(*networkId) {
			self.leaveForStartOver()
		} else {
			self.wake()
		}
		return
	}
	if err := self.instance.settleStartOver(*networkId); err != nil {
		if errors.Is(err, ErrSidecarStoreLocked) {
			self.stopGeneration()
			self.enterLockedWithInstance()
		} else {
			self.lockFailedKeychain(err)
		}
		return
	}
	self.dropAdmittedStartOver(*networkId)
	runGeneration := true
	if foreground != nil {
		running := self.runningGeneration()
		if running == nil || running.generation <= endedGeneration {
			runGeneration = foreground.allowsItem()
			if !runGeneration && running != nil {
				self.stopGeneration()
			}
		} else {
			var stop bool
			runGeneration, stop = foreground.pauseGeneration()
			if !runGeneration {
				if !stop {
					return
				}
				self.stopGenerationAtPause()
				if self.lifecycleState() == SidecarStateOnline {
					self.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: running.generation})
				}
				foreground.generationStopped()
			}
		}
	}
	var observedRecord *SidecarNetworkRecord
	if record, ok := self.networkRecordOf(*networkId); ok {
		observedRecord = &record
	}
	secrets := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace)
	restored := self.instance.networkRestored(networkId)
	judges := runGeneration && self.runningGeneration() == nil
	if judges && !self.enrollLock.TryLock() {
		if pendingBindingKept(secrets) {
			// api may have bound it, which ended the client that the keychain still names, and no pass looks at it once
			// a client runs
			self.wakeOnceEnrollmentIsFree()
			return true
		}
		judges = false
	}
	if judges {
		bound, err := self.recoverBinding(networkId)
		unfinished := err != nil && !errors.Is(err, ErrSidecarStoreFailed) && !errors.Is(err, ErrSidecarKeystoreLost) &&
			!errors.Is(err, ErrSidecarStoreLocked) && !restored && !self.goesOnBeforeBinding(self.ctx, secrets, err)
		if unfinished {
			// under enrollLock still, so a logout that holds the identity again for its sign-out does not lose it here
			self.setIdentity(nil, nil)
		}
		self.enrollLock.Unlock()
		if bound != nil {
			// finishBinding woke the loop after installing every local record.
			return
		}
		if errors.Is(err, ErrSidecarStoreFailed) {
			self.lockFailedKeychain(err)
			return
		}
		if unfinished {
			self.log.Warningf("[identity]the pending binding did not finish: %s", err)
			self.leaveForUnenrolled("")
			if !errors.Is(err, ErrSidecarRestored) {
				// another machine's candidate is never this one's to finish
				self.retryPendingBinding()
			}
			return
		}
	}
	if restored {
		self.stopGeneration()
		self.setIdentity(nil, nil)
		self.leaveForUnenrolled("")
		return
	}
	record, err := loadSidecarIdentity(secrets)
	switch {
	case err == nil:
	case errors.Is(err, ErrSidecarNoIdentity):
		self.setIdentityOf(*networkId, secrets, nil)
		self.stopGeneration()
		self.leaveForUnenrolled("")
		return
	case errors.Is(err, ErrSidecarKeystoreLost):
		self.stopGeneration()
		self.leaveForLostNetwork(observedRecord)
		return
	case errors.Is(err, ErrSidecarStoreLocked):
		// the instance locked under us, which wakes the loop again
		self.stopGeneration()
		self.enterLockedWithInstance()
		return
	default:
		self.lockFailedKeychain(err)
		return
	}
	defer record.keys.erase()
	if self.instance.startOverPending(*networkId) {
		self.wake()
		return
	}
	keepsConnectIdentity := self.leg != nil && self.leg.keepsConnectIdentity()
	var connectIdentitySeed []byte
	if keepsConnectIdentity {
		connectIdentitySeed, err = loadSidecarConnectIdentitySeed(secrets, record.identity)
		if err != nil {
			self.connectIdentityFailed(err, observedRecord)
			return
		}
		defer clear(connectIdentitySeed)
	}
	if !self.setIdentityOf(*networkId, secrets, record.identity) {
		// a logout took the network away as this pass read its keychain: the next pass sees none
		self.wake()
		return
	}
	self.reconcileStoreIdentity(record.identity.SidecarId)
	self.raiseMissedAlarms()

	identity := record.identity
	if identity.Generation <= endedGeneration {
		// refused: only a re-enrollment, which binds the next generation, goes on (D-CORE-8)
		if state := self.lifecycleState(); state == SidecarStateLocked || state == SidecarStateUnenrolled {
			self.leaveForUnenrolled(self.expiredReason(identity.Generation))
		}
		self.stopGeneration()
		return
	}
	if running := self.runningGeneration(); running != nil && running.generation == identity.Generation {
		if running.leg != nil && (foreground == nil || foreground.allowsItem()) {
			running.leg.reconcileComponents()
		}
		return
	}
	byJwt, err := loadSidecarByJwt(secrets)
	if err != nil {
		if !errors.Is(err, ErrSidecarStoreAbsent) {
			self.log.Warningf("[sidecar]the client token did not load: %s", err)
		}
		self.stopGeneration()
		self.leaveForUnenrolled("")
		return
	}
	tokenNetworkId, tokenClientId, ok := sidecarJwtClient(byJwt)
	if !ok || tokenNetworkId != identity.NetworkId || tokenClientId != identity.ClientId {
		// the identity and its token are written one after the other, so an enrollment a kill cut short can leave
		// one generation's token beside another's binding: that runs no client
		self.log.Warningf("[sidecar]the client token is not generation %d's", identity.Generation)
		self.stopGeneration()
		self.leaveForUnenrolled("")
		return
	}
	networkRecord, ok := self.networkRecordOf(*networkId)
	if !ok || identity.NetworkId != *networkId || networkRecord.ClientId != identity.ClientId || networkRecord.SidecarId != identity.SidecarId ||
		(networkRecord.Generation != 0 && networkRecord.Generation != identity.Generation) {
		// The keychain and the network record must name the same committed client.
		self.log.Warningf("[sidecar]an identity with no matching network record does not start")
		self.stopGeneration()
		self.leaveForUnenrolled("")
		return
	}
	self.instance.finishStartOverReceipt(*networkId, secrets)
	if self.isSigningOut() {
		// the logout wakes the loop as it ends
		return
	}
	self.noteNetworkName(networkRecord, byJwt)
	if !runGeneration || (foreground != nil && !foreground.allowsItem()) {
		if self.runningGeneration() == nil {
			self.publishPausedEnrollment(identity.Generation)
		}
		return
	}
	if keepsConnectIdentity && connectIdentitySeed == nil {
		// the generation's first start, the keychain holding no record or a predecessor's: a connect identity of its own,
		// kept before its client opens, so a peer never holds a contract to material the keychain lacks
		connectIdentitySeed, err = newSidecarConnectIdentitySeed(rand.Reader)
		if err != nil {
			self.log.Errorf("[sidecar]generation %d has no connect identity: %s", identity.Generation, err)
			self.stopGeneration()
			return
		}
		defer clear(connectIdentitySeed)
		if err := persistSidecarConnectIdentitySeed(secrets, identity, connectIdentitySeed); err != nil {
			failed := errors.Is(err, ErrSidecarStoreFailed) && !storeDiskFull(err)
			if failed || errors.Is(err, ErrSidecarStoreLocked) || errors.Is(err, ErrSidecarKeystoreLost) {
				self.connectIdentityFailed(err, observedRecord)
				return
			}
			// the keychain is open and the write did not finish, as on a full disk: the client runs on the seed all the
			// same, and a later start that finds no record of it draws another, a restart costing its peers' contracts as
			// without one
			self.log.Warningf("[sidecar]generation %d's connect identity was not kept: %s", identity.Generation, err)
		}
	}
	self.stopGeneration()
	if foreground != nil && !foreground.allowsItem() {
		self.publishPausedEnrollment(identity.Generation)
		return
	}
	self.startGeneration(&sidecarGenerationArgs{
		identity:            identity.clone(),
		networkId:           *networkId,
		connectInstanceId:   networkRecord.ConnectInstanceId,
		byJwt:               byJwt,
		clientKeySeed:       record.keys.clientKeySeedCopy(),
		connectIdentitySeed: bytes.Clone(connectIdentitySeed),
		binding:             bytes.Clone(record.binding),
		secrets:             secrets,
		child:               networkRecord.Child,
		fromLocked:          self.lifecycleState() == SidecarStateLocked,
	})
	return false
}

// Reports the verified enrollment after the client stopped or before it starts. A cold paused instance moves
// directly from Locked to Offline, so its host never observes an apparent loss of enrollment.
func (self *Sidecar) publishPausedEnrollment(generation int64) {
	if self.lifecycleState() == SidecarStateOffline && self.lifecycleGeneration() == generation {
		return
	}
	self.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: generation, verifiedPausedEnrollment: true})
}

// The keychain answered err for the generation's connect identity, as it may for the identity record (D-CORE-15):
// Locked while it is locked, Unenrolled with keystore_lost for a lost one, and for a record that fails decoding or a
// keychain that fails, Locked with the alarm, the record left as it is.
func (self *Sidecar) connectIdentityFailed(err error, observedRecord *SidecarNetworkRecord) {
	switch {
	case errors.Is(err, ErrSidecarStoreLocked):
		self.stopGeneration()
		self.enterLockedWithInstance()
	case errors.Is(err, ErrSidecarKeystoreLost):
		self.stopGeneration()
		self.leaveForLostNetwork(observedRecord)
	default:
		self.lockFailedKeychain(err)
	}
}

// Publishes a network loss only while its observed enrollment is still the committed one.
func (self *Sidecar) leaveForLostNetwork(observedRecord *SidecarNetworkRecord) {
	generation := self.lifecycleGeneration()
	if self.lifecycleState() == SidecarStateOnline {
		self.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: generation, lostNetworkRecord: observedRecord})
	}
	self.applyTransition(sidecarTransition{
		to: SidecarStateUnenrolled, reason: SidecarReasonKeystoreLost,
		generation: generation, lostNetworkRecord: observedRecord,
	})
}

// A failed keychain read during binding recovery or identity loading locks this network and raises its alarm (D-CORE-15).
func (self *Sidecar) lockFailedKeychain(err error) {
	self.log.Warningf("[sidecar]the network's keychain failed: %s", err)
	self.stopGeneration()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.keychainFailed = true
	}()
	self.enterLocked()
	self.emitEvent(SidecarEvent{Kind: SidecarEventRefused})
}
