//go:build !ios_extension

// A confirmed local act starts a lost network over as a new device (QD-1764). The old device stays
// admitted until another device revokes it. Its sealed local files remain until the network's log shows
// the new device admitted, and until then the person can take the start over back
// (identity_start_over_back.go).

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// Starts over only for this Sidecar's lost network, and only for the person whose sidecar it is: signIn
// is the host's own (ErrSidecarOtherMember). The host must supply the person's app or
// terminal confirmation and refuse a caller with a harness ancestor. The answer names the old
// device for revocation elsewhere. Enroll can then enroll a new device for the same network.
func (self *Sidecar) StartOverAsNewDevice(ctx context.Context, signIn SidecarSignIn, origin SidecarActOrigin, harnessAncestor bool) (*SidecarStartOverResult, error) {
	if origin != SidecarActConfirmed || harnessAncestor {
		return nil, ErrSidecarActMode
	}
	if self.instance == nil || self.sidecarApi == nil {
		return nil, ErrSidecarClosed
	}
	result, err := self.startOverConfirmed(ctx, signIn)
	if err != nil {
		return nil, err
	}
	self.applyTransition(sidecarTransition{to: SidecarStateUnenrolled})
	self.wake()
	return result, nil
}

// The network waits for its new device: nothing of the device before is told of it, one a taken back start over ends
// while it was online included.
func (self *Sidecar) leaveForStartOver() {
	self.leaveForUnenrolled("")
	self.clearLostIdentity()
	self.applyTransition(sidecarTransition{to: SidecarStateUnenrolled})
}

// Serializes the person's confirmation and local reset with this Sidecar's enrollments.
func (self *Sidecar) startOverConfirmed(ctx context.Context, signIn SidecarSignIn) (*SidecarStartOverResult, error) {
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	networkId := self.enrolledNetworkId()
	check := func() error {
		if err := self.checkStartOverContext(ctx); err != nil {
			return err
		}
		self.stateLock.Lock()
		lifecycle := self.lifecycle
		self.stateLock.Unlock()
		if lifecycle.state == SidecarStateRevoked {
			return ErrSidecarRevoked
		}
		// the instance's own key may be what is lost
		if err := self.instance.stateError(); err != nil && !errors.Is(err, ErrSidecarKeystoreLost) {
			return err
		}
		if lifecycle.state == SidecarStateLocked {
			return ErrSidecarStoreLocked
		}
		if networkId == nil || lifecycle.state != SidecarStateUnenrolled ||
			lifecycle.reason != SidecarReasonKeystoreLost || self.runningGenerationNumber.Value() != 0 {
			return ErrSidecarStartOverNothingLost
		}
		return nil
	}
	if err := check(); err != nil {
		return nil, err
	}
	oldSidecarId, err := self.instance.confirmNewNetworkDevice(*networkId, signIn, check)
	if err != nil {
		return nil, err
	}
	self.clearLostIdentity()
	return &SidecarStartOverResult{NetworkId: *networkId, OldSidecarId: oldSidecarId}, nil
}

// Refuses an abandoned request or a Sidecar whose host is closing.
func (self *Sidecar) checkStartOverContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if self.isClosed() || self.ctx.Err() != nil || self.instance.ctx.Err() != nil {
		return ErrSidecarClosed
	}
	return nil
}

// The next identity starts its own generation count once the lost device's generation has stopped.
func (self *Sidecar) clearLostIdentity() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.identity = nil
	self.coreSecrets = nil
	self.endedGeneration = 0
	self.endedReason = sidecarEndedReason{}
	self.lifecycle.generation = 0
}

// A host's pinned network may be waiting for its replacement after the old record was removed.
func (self *Sidecar) isStartingOver(networkId *Id) bool {
	return networkId != nil && self.instance.startOverPending(*networkId)
}

// The verified binding and material shared by first auth-key and minted-client enrollments.
type sidecarFirstEnrollment struct {
	record         SidecarNetworkRecord
	keys           *sidecarIdentityKeys
	binding        []byte
	byJwt          string
	readerKeySeed  []byte
	anchor         *SidecarAnchor
	replace        bool
	knownNetwork   bool
	startingOver   bool
	allowStartOver bool
	holdsStart     bool
	// a pre-approved key's bundle and the admission it signed, nil for none; the admission is nil too on Community, whose
	// store join signs it (identity_bundle.go)
	bundle    *AuthKeyBundle
	admission *sidecarPendingStatement
}

// Drops what an enrollment that ended before it committed sidecar.json left in the network's keychain and the next one's
// own records would not replace: its anchor, whose head another key's bundle does not name; its Delegation's reader seed;
// the admission it signed for a sidecar that never was, which an admitted device would post; and its hold on the
// network's start (NetworkStartHeld). Only for a network this
// instance has no record of, so no device's own records are here.
func clearKilledEnrollment(secrets SidecarSecrets) error {
	for _, prefix := range []string{sidecarPendingStatementPrefix, sidecarPendingActPrefix} {
		names, err := secrets.List(prefix)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := secrets.Delete(name); err != nil {
				return err
			}
		}
	}
	for _, name := range []string{sidecarAnchorRecordName, sidecarDelegationReaderKeyRecordName, sidecarNetworkStartHeldName} {
		if err := secrets.Delete(name); err != nil {
			return err
		}
	}
	return nil
}

// Writes the keychain first and commits sidecar.json last. A partial replacement never becomes
// the next retry's identity. Neither it nor a finished one clears the retired device's files, which wait
// for the new device's admission.
func (self *Sidecar) persistFirstEnrollment(ctx context.Context, enrollment *sidecarFirstEnrollment) error {
	instance := self.instance
	instance.firstEnrollmentLock.Lock()
	defer instance.firstEnrollmentLock.Unlock()
	record := enrollment.record
	record.MemberId, _ = sidecarClientMemberId(enrollment.byJwt, record.NetworkId)
	startingOver := instance.startOverPending(record.NetworkId)
	if enrollment.startingOver && !startingOver {
		return ErrSidecarEnrolled
	}
	connectInstanceId, recorded := self.connectInstanceIdOf(record.NetworkId)
	if recorded {
		if !enrollment.knownNetwork {
			return ErrSidecarEnrolled
		}
		record.ConnectInstanceId = connectInstanceId
	} else {
		record.ConnectInstanceId = NewId()
	}
	var checkStartOver func() error
	if startingOver {
		if !enrollment.allowStartOver {
			return ErrSidecarStartOverPending
		}
		checkStartOver = func() error {
			if err := self.checkStartOverContext(ctx); err != nil {
				return err
			}
			if self.lifecycleState() == SidecarStateRevoked {
				return ErrSidecarRevoked
			}
			return nil
		}
		if err := checkStartOver(); err != nil {
			return err
		}
		if err := instance.resetStartOverCandidate(record.NetworkId); err != nil {
			return err
		}
	}
	if _, err := instance.createKeychain(record.NetworkId); err != nil {
		return err
	}
	secrets := instance.secrets(record.NetworkId, sidecarCoreSecretsNamespace)
	if !recorded && !startingOver {
		if err := clearKilledEnrollment(secrets); err != nil {
			return err
		}
	}
	if _, err := persistSidecarIdentity(secrets, enrollment.keys, enrollment.binding); err != nil {
		return err
	}
	if err := persistSidecarByJwt(secrets, enrollment.byJwt); err != nil {
		return err
	}
	if enrollment.readerKeySeed != nil {
		if err := secrets.Put(sidecarReaderKeyRecordName, enrollment.readerKeySeed); err != nil {
			return err
		}
	}
	if enrollment.anchor != nil {
		if err := persistSidecarAnchor(secrets, enrollment.anchor); err != nil {
			return err
		}
	}
	if enrollment.bundle != nil {
		if err := keepBundleAdmission(secrets, enrollment.bundle, enrollment.admission); err != nil {
			return err
		}
	}
	if enrollment.holdsStart {
		if err := secrets.Put(sidecarNetworkStartHeldName, []byte{1}); err != nil {
			return err
		}
	}
	return instance.commitEnrollment(record, enrollment.replace, checkStartOver)
}

// Removes what the network's start overs kept that goes with an admission, once the installed state names this device
// admitted. A storage that this device doesn't go on in is told apart first, and then stays with its keys.
func (self *Sidecar) dropAdmittedStartOver(networkId Id) {
	identity := self.currentIdentity()
	if !self.instance.keepsForAdmission(networkId) || identity == nil || identity.NetworkId != networkId ||
		!self.letInBy(self.authority()) {
		return
	}
	if err := self.keepOldStorageApart(networkId); err != nil {
		self.log.Warningf("[identity]retained network files stay until it is known whose the storage here is: %s", err)
		return
	}
	if err := self.instance.removeRetainedStartOvers(networkId, identity.SidecarId); err != nil {
		self.log.Warningf("[identity]retained network files could not be removed")
		return
	}
	// the generation that runs goes on, so its start, which looks for an earlier build's sealed receipt too, may be long off
	if secrets := self.currentCoreSecrets(); secrets != nil {
		self.instance.finishStartOverReceipt(networkId, secrets)
	}
}

// The last step of an enrollment: records a network whose keys this enrollment wrote before (commitNetworkRecord), only
// while they are still there. Between the two no lock is held, and another Sidecar of the instance may sign out of the
// network, or erase it once its account is deleted: the record would then name keys that are gone, and the next start
// would call them lost. The server doesn't rule that out, since it bound the device before the keys were written.
func (self *SidecarInstance) commitEnrollment(record SidecarNetworkRecord, replace bool, checkStartOver func() error) error {
	return self.commitCheckedNetworkRecord(record, replace, checkStartOver, func() error {
		return self.checkEnrolledKeysWithLock(record)
	})
}

// Whether the network's keychain stands and holds the identity that record names: ErrSidecarNoIdentity when not.
func (self *SidecarInstance) checkEnrolledKeysWithLock(record SidecarNetworkRecord) error {
	gone := fmt.Errorf("%w: this network's keys were removed while it enrolled", ErrSidecarNoIdentity)
	opened, err := self.keychainWithLock(record.NetworkId)
	if errors.Is(err, ErrSidecarStoreLocked) {
		// locked since the keys were written, which undoes no enrollment; a removal takes the wrap first
		_, err := self.readKeychainWrap(record.NetworkId)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			return gone
		}
		return err
	}
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return gone
	}
	if err != nil {
		return err
	}
	encoded, err := opened.getRecord(sidecarCoreSecretsNamespace + "/" + sidecarIdentityRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return gone
	}
	if err != nil {
		return err
	}
	defer clear(encoded)
	held, err := decodeSidecarIdentityRecord(encoded)
	if err != nil {
		return err
	}
	defer held.keys.erase()
	if held.identity.SidecarId != record.SidecarId || held.identity.ClientId != record.ClientId {
		return gone
	}
	return nil
}
