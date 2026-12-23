//go:build !ios_extension

// A confirmed local act starts a lost network over as a new device (QD-1764). The old device stays
// admitted until another device revokes it. Its sealed local files remain until replacement commits.

package sidecar

import "context"

// Starts over only for this Sidecar's lost network. The host must supply the person's app or
// terminal confirmation and refuse a caller with a harness ancestor. The answer names the old
// device for revocation elsewhere. Enroll can then enroll a new device for the same network.
func (self *Sidecar) StartOverAsNewDevice(ctx context.Context, origin SidecarActOrigin, harnessAncestor bool) (*SidecarStartOverResult, error) {
	if origin != SidecarActConfirmed || harnessAncestor {
		return nil, ErrSidecarActMode
	}
	if self.instance == nil || self.sidecarApi == nil {
		return nil, ErrSidecarClosed
	}
	result, err := self.startOverConfirmed(ctx)
	if err != nil {
		return nil, err
	}
	self.applyTransition(sidecarTransition{to: SidecarStateUnenrolled})
	self.wake()
	return result, nil
}

// Serializes the person's confirmation and local reset with this Sidecar's enrollments.
func (self *Sidecar) startOverConfirmed(ctx context.Context) (*SidecarStartOverResult, error) {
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
		if err := self.instance.stateError(); err != nil {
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
	oldSidecarId, err := self.instance.confirmNewNetworkDevice(*networkId, check)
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
	// a pre-approved key's bundle and the admission it signed, nil for none; the admission is nil too on Community, whose
	// store join signs it (identity_bundle.go)
	bundle    *AuthKeyBundle
	admission *sidecarPendingStatement
}

// Drops what an enrollment that ended before it committed sidecar.json left in the network's keychain and the next one's
// own records would not replace: its anchor, whose head another key's bundle does not name; its Delegation's reader seed;
// and the admission it signed for a sidecar that never was, which an admitted device would post. Only for a network this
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
	for _, name := range []string{sidecarAnchorRecordName, sidecarDelegationReaderKeyRecordName} {
		if err := secrets.Delete(name); err != nil {
			return err
		}
	}
	return nil
}

// Writes the keychain first and commits sidecar.json last. A partial replacement never becomes
// the next retry's identity and cannot authorize cleanup of the retired device.
func (self *Sidecar) persistFirstEnrollment(ctx context.Context, enrollment *sidecarFirstEnrollment) error {
	instance := self.instance
	instance.firstEnrollmentLock.Lock()
	defer instance.firstEnrollmentLock.Unlock()
	record := enrollment.record
	retained, hasReceipt := instance.retainedStartOverNetwork(record.NetworkId)
	startingOver := hasReceipt && !retained.ReplacementCommitted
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
	if startingOver {
		if err := secrets.Put(startOverReceiptName, retained.OldSidecarId[:]); err != nil {
			return err
		}
	}
	if err := instance.commitNetworkRecord(record, enrollment.replace, checkStartOver); err != nil {
		return err
	}
	if startingOver {
		if err := instance.finishRetainedStartOver(record.NetworkId); err != nil {
			self.log.Warningf("[identity]the enrolled replacement's retained files could not be removed")
		}
	}
	return nil
}
