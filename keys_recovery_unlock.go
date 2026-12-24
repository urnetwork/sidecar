//go:build !ios_extension && !js

// AN-30 recovers the recorded identity of one network after its store item was lost (§5.9).

package sidecar

import (
	"bytes"
	"errors"
	"slices"
)

// Recovery unlock requires a recorded network that is lost while its key store answers.
var ErrSidecarRecoveryUnlockUnavailable = errors.New("recovery unlock is unavailable for this sidecar")

// Restores access to this network's recorded sidecar with its recovery code after loss of the OS store item, for
// memberId, the person the app is signed in as (the sign-in's member_id, or its user_id in a personal network). A team is
// one network of several people, so the network alone never says whose code it is.
func (self *Sidecar) UnlockWithRecoveryCode(words string, memberId Id) error {
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	if self.instance == nil || self.isClosed() {
		return ErrSidecarClosed
	}
	networkId := self.enrolledNetworkId()
	if networkId == nil || memberId == (Id{}) || self.lifecycleState() == SidecarStateRevoked ||
		isSidecarAppInstanceName(self.settings.Instance) &&
			self.settings.Instance != SidecarInstanceForMember(*networkId, memberId) &&
			self.settings.Instance != SidecarInstanceForNetwork(*networkId) {
		return ErrSidecarRecoveryUnlockUnavailable
	}
	err := self.instance.unlockWithRecoveryCode(*networkId, memberId, words)
	self.wake()
	return err
}

// Checks the loss, authenticates the exact recorded keychain, and checks that it is memberId's, before writing anything.
// A try that opens no keychain of memberId's changes its count alone (§5.4). The keychain itself says whose it is: the
// code opens the roots in its recovery copy, and those open the client token sealed beside it, though the store item
// that opens both without a code is gone. It brings back this network alone: where U is lost with it, U is given up
// first (keys_lost.go), and every other network waits for its own code, the pass or its key.
func (self *SidecarInstance) unlockWithRecoveryCode(networkId Id, memberId Id, words string) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if self.ctx.Err() != nil {
		return ErrSidecarClosed
	}
	document := self.currentDocument()
	if document == nil {
		return self.settle(SidecarInstanceFailed, ErrSidecarStoreFailed)
	}
	index := slices.IndexFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool {
		return record.NetworkId == networkId
	})
	if self.keyStore == nil || index < 0 {
		return ErrSidecarRecoveryUnlockUnavailable
	}
	record := document.NetworkRecords[index]
	if record.ReplaceRequired {
		return ErrSidecarRestored
	}
	unlock, unlockLost, err := self.requireNetworkLostWithLock(networkId)
	if errors.Is(err, errNothingLost) {
		return ErrSidecarRecoveryUnlockUnavailable
	}
	if err != nil {
		return err
	}

	code, err := ParseRecoveryCode(words)
	if err != nil {
		return err
	}
	defer code.Erase()
	wrap, err := self.readKeychainWrap(networkId)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return ErrSidecarKeystoreLost
	}
	if err != nil {
		return err
	}
	if len(wrap.recovery) == 0 {
		return ErrRecoveryCopyAbsent
	}
	// a wrong code counts as a wrong pass does, on the disk before it is tried
	if err := self.countPassAttemptWithLock(); err != nil {
		return err
	}
	opened, err := self.recoveryKeychain(wrap, code)
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			opened.close()
		}
	}()
	if err := verifyRecoveredIdentity(opened, record); err != nil {
		return err
	}
	// a token that names nobody is nobody's match, and another person learns no more than from a wrong code
	boundId, _ := opened.boundMemberId()
	if !(sidecarIdentityOwner{memberId: boundId}).isPersonOf(SidecarSignIn{MemberId: memberId}) {
		return ErrRecoveryCopyKey
	}
	if err := self.clearPassAttemptsWithLock(); err != nil {
		return err
	}
	if unlockLost {
		// a stop after this leaves each network its loss, and the code opens this one again
		if err := self.giveUpUnlockKeyWithLock(unlock); err != nil {
			return err
		}
	}
	if _, err := self.rewrapRootsWithLock(wrap, opened.generationRoots); err != nil {
		return err
	}
	if err := opened.log.replay(); err != nil {
		return err
	}
	self.cacheKeychain(opened)
	keep = true
	self.forgetLostUnlocksWithLock()
	return nil
}

// Opens the HPKE copy through the existing network-bound reader and checks it against the wrap header.
func (self *SidecarInstance) recoveryKeychain(wrap *keychainWrap, code *RecoveryCode) (*keychain, error) {
	keys, err := code.Keys()
	if err != nil {
		return nil, err
	}
	defer keys.Erase()

	roots, newest, err := self.openRecoveryRoots(wrap.networkId, keys)
	if err != nil {
		return nil, err
	}
	opened := newKeychain(self, wrap.networkId, roots, newest)
	if err := checkRecoveryWrap(wrap, keys, roots, newest); err != nil {
		opened.close()
		return nil, err
	}
	return opened, nil
}

// A usable copy covers exactly the wrapped generations and carries the recipient key used to seal it.
func checkRecoveryWrap(wrap *keychainWrap, keys *RecoveryKeys, roots map[uint64][]byte, newest uint64) error {
	recoveryCopy, err := decodeKeychainRecoveryCopy(wrap.recovery)
	if err != nil {
		return err
	}
	if !bytes.Equal(recoveryCopy.xwingPublicKey, keys.XwingPublicKey()) ||
		len(roots) != len(wrap.roots) || newest != wrap.roots[0].generation {
		return errKeychainRecoveryFormat
	}
	for _, root := range wrap.roots {
		if len(roots[root.generation]) != localKeyByteCount {
			return errKeychainRecoveryFormat
		}
	}
	return nil
}

// Matches the signed binding and sealed keys to the committed enrollment while the instance is locked.
func verifyRecoveredIdentity(opened *keychain, record SidecarNetworkRecord) error {
	if err := opened.loadRecords(); err != nil {
		if errors.Is(err, ErrSidecarStoreAbsent) {
			return ErrSidecarKeystoreLost
		}
		return err
	}
	encoded, err := opened.getRecord(sidecarCoreSecretsNamespace + "/" + sidecarIdentityRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return ErrSidecarKeystoreLost
	}
	if err != nil {
		return err
	}
	defer clear(encoded)
	identityRecord, err := decodeSidecarIdentityRecord(encoded)
	if err != nil {
		return err
	}
	defer identityRecord.keys.erase()
	identity := identityRecord.identity
	if identity.NetworkId != record.NetworkId || identity.SidecarId != record.SidecarId ||
		identity.ClientId != record.ClientId || (record.Generation != 0 && identity.Generation != record.Generation) {
		return ErrSidecarStoreFailed
	}
	binding, err := VerifySidecarIdentityBinding(identityRecord.binding)
	if err != nil || binding.NetworkId != identity.NetworkId || binding.SidecarId != identity.SidecarId ||
		binding.ClientId != identity.ClientId || binding.Generation != identity.Generation ||
		!bytes.Equal(binding.IdentityPublicKey, identity.IdentityPublicKey) ||
		!bytes.Equal(binding.ClientPublicKey, identity.ClientPublicKey) {
		return ErrSidecarStoreFailed
	}
	return nil
}
