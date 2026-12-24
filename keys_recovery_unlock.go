//go:build !ios_extension && !js

// AN-30 recovers the recorded identity of a single app network after its store item was lost (§5.9).

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

var (
	// Recovery unlock requires a closed keychain for one recorded network and an absent store item.
	ErrSidecarRecoveryUnlockUnavailable = errors.New("recovery unlock is unavailable for this sidecar")
	// One key of the computer's keychain opened the keys of every network of ur's instance. A code opens its own network's
	// alone, and a new key over those would leave the other networks closed for good.
	ErrSidecarRecoveryUnlockSeveral = fmt.Errorf("%w: this computer is in several networks: use this network on another device, or start over in it here", ErrSidecarRecoveryUnlockUnavailable)
)

// Restores access to a local app network's recorded sidecar with its recovery code after loss of the OS store item, for
// memberId, the person the app is signed in as (the sign-in's member_id, or its user_id in a personal network). A team is
// one network of several people, so the network alone never says whose code it is.
func (self *Sidecar) UnlockWithRecoveryCode(words string, memberId Id) error {
	return self.unlockWithRecoveryCode(words, memberId, func(networkId Id) bool {
		return self.settings.Instance == SidecarInstanceForMember(networkId, memberId) ||
			self.settings.Instance == SidecarInstanceForNetwork(networkId)
	})
}

// The same for ur's own sidecar. Its instance is named for no network and no member, so only what the code opens says
// whose it is, as it does for an app.
func (self *Sidecar) unlockHostWithRecoveryCode(words string, memberId Id) error {
	return self.unlockWithRecoveryCode(words, memberId, func(networkId Id) bool { return true })
}

// ownInstance says whether this sidecar's instance may be opened for a network.
func (self *Sidecar) unlockWithRecoveryCode(words string, memberId Id, ownInstance func(networkId Id) bool) error {
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	if self.instance == nil || self.isClosed() {
		return ErrSidecarClosed
	}
	networkId := self.enrolledNetworkId()
	if networkId == nil || memberId == (Id{}) || self.lifecycleState() == SidecarStateRevoked || !ownInstance(*networkId) {
		return ErrSidecarRecoveryUnlockUnavailable
	}
	err := self.instance.unlockWithRecoveryCode(*networkId, memberId, words)
	self.wake()
	return err
}

// Checks the loss, authenticates the exact recorded keychain, and checks that it is memberId's, all in memory, before
// committing either wrap. The keychain itself says whose it is: the code opens the roots in its recovery copy, and those
// open the client token sealed beside it, though the store item that opens both without a code is gone.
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
	if self.keyStore == nil || self.state.Value() == SidecarInstanceOpen {
		return ErrSidecarRecoveryUnlockUnavailable
	}
	if 1 < len(document.NetworkRecords) {
		return ErrSidecarRecoveryUnlockSeveral
	}
	if len(document.NetworkRecords) != 1 || document.NetworkRecords[0].NetworkId != networkId {
		return ErrSidecarRecoveryUnlockUnavailable
	}
	record := document.NetworkRecords[0]
	if record.ReplaceRequired {
		return ErrSidecarRestored
	}

	unlock, err := self.readUnlockWrap()
	if err != nil {
		return self.settle(SidecarInstanceFailed, err)
	}
	if unlock == nil || unlock.store == nil || unlock.pass != nil {
		return ErrSidecarRecoveryUnlockUnavailable
	}
	item := unlockStoreItemName(document.InstanceId, unlock.store.generation)
	if err := self.requireRecoveryStoreAbsent(item, unlock); err != nil {
		return err
	}
	self.state.Set(SidecarInstanceLost)

	// An interrupted enrollment can have files without a network record. Those files also depend on U.
	entries, err := self.backend.List(networkTreeName + "/")
	if err != nil {
		return err
	}
	prefix := networkDirectoryPath(networkId) + "/"
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name, prefix) {
			return ErrSidecarRecoveryUnlockUnavailable
		}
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
	if err := self.commitRecoveryUnlockWithLock(document.InstanceId, unlock, wrap, opened.generationRoots); err != nil {
		return err
	}
	if err := opened.log.replay(); err != nil {
		return err
	}
	self.cacheKeychain(opened)
	keep = true
	return nil
}

// A recovery may only use an absent item. When current is set, a Present value may still fail AEAD.
func (self *SidecarInstance) requireRecoveryStoreAbsent(item string, current *unlockWrap) error {
	value, status := self.keyStore.GetSecret(item)
	defer clear(value)
	switch status {
	case SidecarKeyStoreAbsent:
		if len(value) == 0 {
			return nil
		}
	case SidecarKeyStorePresent:
		if current != nil {
			testHookSecret("W", value)
			key, err := current.store.wrapped.open(value, current.store.additionalData(current.generation))
			if err != nil {
				return self.settle(SidecarInstanceFailed, err)
			}
			testHookSecret("U", key)
			clear(key)
			return ErrSidecarRecoveryUnlockUnavailable
		}
	case SidecarKeyStoreLocked:
		return self.settle(SidecarInstanceLocked, ErrSidecarStoreLocked)
	}
	return self.settle(SidecarInstanceFailed, ErrSidecarStoreFailed)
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

// Writes the root wrap first and the unlock wrap second, then publishes the new store item. Until
// both wraps are durable the named item stays Absent, and the preserved recovery copy opens either
// version of the root wrap. After the item is published, ordinary Unlock can open both wraps.
func (self *SidecarInstance) commitRecoveryUnlockWithLock(instanceId Id, old *unlockWrap, wrap *keychainWrap, roots map[uint64][]byte) error {
	generation := old.generation
	for _, root := range wrap.roots {
		generation = max(generation, root.unlockGeneration)
	}
	// An interrupted recovery can leave either counter at its final generation. The old item was
	// Absent, so a retry can wrap every root under a fresh U and fill the vacant slot at that bound.
	if generation < math.MaxUint64 {
		generation++
	}
	storeGeneration := old.store.generation
	if storeGeneration < math.MaxUint64 {
		storeGeneration++
	}
	item := unlockStoreItemName(instanceId, storeGeneration)
	if err := self.requireRecoveryStoreAbsent(item, nil); err != nil {
		return err
	}

	unlockKey := make([]byte, localKeyByteCount)
	keep := false
	defer func() {
		if !keep {
			clear(unlockKey)
		}
	}()
	if _, err := io.ReadFull(self.random, unlockKey); err != nil {
		return storeFault(err)
	}
	testHookSecret("U", unlockKey)
	next := &unlockWrap{generation: generation}
	store, storeKey, err := newUnlockStoreWrap(unlockKey, next.generation, storeGeneration, self.random)
	if err != nil {
		return storeFault(err)
	}
	defer clear(storeKey)
	next.store = store
	for i, root := range wrap.roots {
		rewrapped, err := wrapKeychainRoot(wrap.networkId, root.generation, roots[root.generation], next.generation, unlockKey, self.random)
		if err != nil {
			return storeFault(err)
		}
		wrap.roots[i] = *rewrapped
	}
	if err := self.writeWrapWithLock(keychainWrapPath(wrap.networkId), wrap.encode()); err != nil {
		return err
	}
	if err := self.writeWrapWithLock(unlockWrapPath, next.encode()); err != nil {
		return err
	}
	switch self.keyStore.PutSecret(item, storeKey) {
	case SidecarKeyStoreOk:
		keep = true
		return self.openWithLock(next, unlockKey)
	case SidecarKeyStoreLocked:
		return self.settle(SidecarInstanceLocked, ErrSidecarStoreLocked)
	default:
		return self.settle(SidecarInstanceFailed, ErrSidecarStoreFailed)
	}
}
