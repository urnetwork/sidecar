// A lost U, one network at a time (§5.9, D-CORE-15). U opens every network of the instance, so losing it loses each of
// them, and only the person brings one back: by its recovery code, or as a new device. The first of those acts gives U
// up, which is what makes the loss each network's own:
//
//	1. sidecar.json's lost_unlock_generation marks every U up to the lost one as given up.
//	2. unlock.wrap is kept under a name of its own, unlock-lost/<generation>.wrap.
//	3. A new W goes into the key store under a new item, and then unlock.wrap names a new U, of a generation past every
//	   one a file here names. It has no pass until the person sets one.
//
// A kill before 1 leaves the loss as it was. After it the next unlock finishes 2 and 3 by itself. The act itself comes
// after them, so a kill in between leaves the same network lost and the person acts again.
//
// The mark says how a file reads and takes nothing away. A keychain.wrap naming a U that was given up reads as that
// network's loss and not as damage, each time it is read the key store is asked for the old item again, and if it is
// back the network opens as before, with no press. The pass still opens what was under it (UnlockLostNetworks). Either
// way the network's roots move under the new U, so memory never holds one that was given up. What was kept goes once no
// network's file names it, and then the mark. A tree that a start over moved aside counts as its network's file, for the
// person may take the start over back.

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
)

const (
	lostUnlockTreeName   = "unlock-lost"
	lostUnlockFileSuffix = ".wrap"
	// The items read for a free one where no file says which were used.
	lostUnlockItemMaxCount = 16
)

// Where unlock.wrap of a generation that was given up is kept.
func lostUnlockPath(generation uint64) string {
	return lostUnlockTreeName + "/" + strconv.FormatUint(generation, 10) + lostUnlockFileSuffix
}

// Whether this file opens U of generation, as its own or as an older one of a rotation in flight.
func (self *unlockWrap) holds(generation uint64) bool {
	return self.generation == generation || slices.ContainsFunc(self.previousKeys, func(previous unlockPreviousKey) bool {
		return previous.generation == generation
	})
}

// U by generation: unlockKey, which this takes, and each older one the file wraps under it.
func (self *unlockWrap) openKeys(unlockKey []byte) (map[uint64][]byte, error) {
	generationUnlockKeys := map[uint64][]byte{self.generation: unlockKey}
	if len(self.previousKeys) == 0 {
		return generationUnlockKeys, nil
	}
	fail := func(err error) (map[uint64][]byte, error) {
		clearUnlockKeys(generationUnlockKeys)
		return nil, err
	}
	chainKey, err := deriveLocalKey(unlockKey, unlockPreviousClass)
	if err != nil {
		return fail(storeFault(err))
	}
	defer clear(chainKey)
	testHookSecret("K_unlock_previous", chainKey)
	for i := range self.previousKeys {
		previous := &self.previousKeys[i]
		previousKey, err := previous.wrapped.open(chainKey, unlockPreviousAdditionalData(self.generation, previous.generation))
		if err != nil {
			return fail(err)
		}
		testHookSecret("U", previousKey)
		generationUnlockKeys[previous.generation] = previousKey
	}
	return generationUnlockKeys, nil
}

// Zeroes every unlock key in the map.
func clearUnlockKeys(generationUnlockKeys map[uint64][]byte) {
	for _, unlockKey := range generationUnlockKeys {
		clear(unlockKey)
	}
}

// nil if U is lost at this moment, the key store asked again: only then may a person's act give it up. errNothingLost if
// the item opens it after all, which opens the instance, and ErrSidecarStoreLocked where only the pass does.
func (self *SidecarInstance) requireUnlockKeyLostWithLock(wrap *unlockWrap) error {
	if wrap != nil && wrap.store == nil {
		// made with no key store, so nothing a key store says or lacks is about it
		return ErrSidecarStoreLocked
	}
	if self.keyStore == nil {
		if wrap == nil {
			return nil
		}
		return ErrSidecarStoreLocked
	}
	storeGeneration := uint64(unlockFirstStoreGeneration)
	if wrap != nil && wrap.store != nil {
		storeGeneration = wrap.store.generation
	}
	value, status := self.keyStore.GetSecret(unlockStoreItemName(self.currentDocument().InstanceId, storeGeneration))
	defer clear(value)
	switch status {
	case SidecarKeyStoreAbsent:
		return nil
	case SidecarKeyStorePresent:
		if wrap == nil {
			// W with nothing it wraps: U went with unlock.wrap
			return nil
		}
		testHookSecret("W", value)
		unlockKey, err := wrap.store.wrapped.open(value, wrap.store.additionalData(wrap.generation))
		if err != nil {
			return self.settle(SidecarInstanceFailed, err)
		}
		testHookSecret("U", unlockKey)
		if err := self.openWithLock(wrap, unlockKey); err != nil {
			return err
		}
		return errNothingLost
	case SidecarKeyStoreLocked, SidecarKeyStoreUnsure:
		return self.settle(SidecarInstanceLocked, ErrSidecarStoreLocked)
	}
	return self.settle(SidecarInstanceFailed, ErrSidecarStoreFailed)
}

// Whether a network a person acts on is lost at this moment, with nothing written. errNothingLost if it opens, and the
// fault if its keychain.wrap is damaged. unlockLost says that U itself is, so the act gives it up first
// (giveUpUnlockKeyWithLock) with unlock, which is unlock.wrap's content.
func (self *SidecarInstance) requireNetworkLostWithLock(networkId Id) (unlock *unlockWrap, unlockLost bool, err error) {
	if self.state.Value() != SidecarInstanceOpen {
		unlock, err = self.readUnlockWrap()
		if err != nil {
			return nil, false, self.settle(SidecarInstanceFailed, err)
		}
		switch err := self.requireUnlockKeyLostWithLock(unlock); {
		case err == nil:
			self.state.Set(SidecarInstanceLost)
			if _, err := self.readKeychainWrap(networkId); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
				return nil, false, err
			}
			return unlock, true, nil
		case !errors.Is(err, errNothingLost):
			return nil, false, err
		}
	}
	self.stateLock.Lock()
	opened := self.networkIdKeychains[networkId]
	self.stateLock.Unlock()
	if opened != nil {
		return nil, false, errNothingLost
	}
	opened, _, err = self.readNetworkKeychainWithLock(networkId)
	if err == nil {
		opened.close()
		return nil, false, errNothingLost
	}
	if !errors.Is(err, ErrSidecarKeystoreLost) {
		return nil, false, err
	}
	return nil, false, nil
}

// Gives a lost U up and opens the instance under a new one. The caller holds the person's checked act, and
// requireUnlockKeyLostWithLock has just answered nil for wrap, what unlock.wrap holds.
func (self *SidecarInstance) giveUpUnlockKeyWithLock(wrap *unlockWrap) error {
	highest, err := self.highestUnlockGenerationWithLock(wrap)
	if err != nil {
		return err
	}
	if self.currentDocument().LostUnlockGeneration < highest {
		err := self.editDocumentWithLock(func(document *sidecarStateDocument) error {
			document.LostUnlockGeneration = highest
			return nil
		})
		if err != nil {
			return err
		}
	}
	return self.renewUnlockKeyWithLock(wrap, nil)
}

// D-CORE-15's loss: Lost, or once the person gave that U up, the new one.
func (self *SidecarInstance) loseUnlockKeyWithLock(wrap *unlockWrap, passphrase []byte) error {
	highest, err := self.highestUnlockGenerationWithLock(wrap)
	if err != nil {
		return self.settle(SidecarInstanceFailed, err)
	}
	lost := self.currentDocument().LostUnlockGeneration
	if lost == 0 || lost < highest || self.onlyReads {
		return self.settle(SidecarInstanceLost, ErrSidecarKeystoreLost)
	}
	return self.renewUnlockKeyWithLock(wrap, passphrase)
}

// Steps 2 and 3 above. A kill leaves unlock.wrap whole, the old one or the new one. An item that a kill left with no file
// naming it is written over. Where a key store holds W, no typed pass is taken for the new U's: that is the person's to
// set. With no key store, passphrase is what it goes under, and with neither this waits for the pass a person sets.
func (self *SidecarInstance) renewUnlockKeyWithLock(wrap *unlockWrap, passphrase []byte) error {
	if self.keyStore == nil && len(passphrase) == 0 {
		return self.settle(SidecarInstanceLocked, ErrSidecarStoreLocked)
	}
	highest, err := self.highestUnlockGenerationWithLock(wrap)
	if err != nil {
		return self.settle(SidecarInstanceFailed, err)
	}
	if highest == math.MaxUint64 {
		return self.settle(SidecarInstanceFailed, ErrSidecarStoreFailed)
	}
	if wrap != nil {
		if err := writeBackendFile(self.backend, lostUnlockPath(wrap.generation), wrap.encode()); err != nil {
			return self.settle(SidecarInstanceFailed, err)
		}
	}
	unlockKey := make([]byte, localKeyByteCount)
	if _, err := io.ReadFull(self.random, unlockKey); err != nil {
		return self.settle(SidecarInstanceFailed, storeFault(err))
	}
	testHookSecret("U", unlockKey)
	keepKey := false
	defer func() {
		if !keepKey {
			clear(unlockKey)
		}
	}()
	next := &unlockWrap{generation: highest + 1}
	if self.keyStore != nil {
		storeGeneration, err := self.freeStoreGenerationWithLock(wrap)
		if errors.Is(err, ErrSidecarStoreLocked) {
			return self.settle(SidecarInstanceLocked, err)
		}
		if err != nil {
			return self.settle(SidecarInstanceFailed, err)
		}
		store, storeKey, err := newUnlockStoreWrap(unlockKey, next.generation, storeGeneration, self.random)
		if err != nil {
			return self.settle(SidecarInstanceFailed, storeFault(err))
		}
		defer clear(storeKey)
		next.store = store
		switch self.keyStore.PutSecret(unlockStoreItemName(self.currentDocument().InstanceId, storeGeneration), storeKey) {
		case SidecarKeyStoreOk:
		case SidecarKeyStoreLocked:
			return self.settle(SidecarInstanceLocked, ErrSidecarStoreLocked)
		default:
			return self.settle(SidecarInstanceFailed, ErrSidecarStoreFailed)
		}
	}
	if self.keyStore == nil {
		pass, err := newUnlockPassWrap(unlockKey, next.generation, passphrase, self.settings, self.random)
		if err != nil {
			return self.settle(SidecarInstanceFailed, err)
		}
		next.pass = pass
	}
	if err := self.writeWrapWithLock(unlockWrapPath, next.encode()); err != nil {
		return self.settle(SidecarInstanceFailed, err)
	}
	keepKey = true
	return self.openWithLock(next, unlockKey)
}

// The store generation of a new W: the one after unlock.wrap's, which only a killed step can have used, or where that
// file does not say, the first free item past every kept file's.
func (self *SidecarInstance) freeStoreGenerationWithLock(wrap *unlockWrap) (uint64, error) {
	if wrap != nil && wrap.store != nil {
		// the item of the last generation is Absent, so it is free too
		return min(wrap.store.generation, math.MaxUint64-1) + 1, nil
	}
	kept, err := self.lostUnlockWrapsWithLock()
	if err != nil {
		return 0, err
	}
	storeGeneration := uint64(unlockFirstStoreGeneration)
	for _, lost := range kept {
		if lost.store != nil {
			storeGeneration = max(storeGeneration, min(lost.store.generation, math.MaxUint64-lostUnlockItemMaxCount)+1)
		}
	}
	for range lostUnlockItemMaxCount {
		value, status := self.keyStore.GetSecret(unlockStoreItemName(self.currentDocument().InstanceId, storeGeneration))
		clear(value)
		switch status {
		case SidecarKeyStoreAbsent:
			return storeGeneration, nil
		case SidecarKeyStorePresent:
			storeGeneration += 1
		case SidecarKeyStoreLocked, SidecarKeyStoreUnsure:
			return 0, ErrSidecarStoreLocked
		default:
			return 0, ErrSidecarStoreFailed
		}
	}
	return 0, ErrSidecarStoreFailed
}

// Each kept unlock.wrap, the newest first. One that does not decode opens nothing and holds nothing up, so it is left out.
func (self *SidecarInstance) lostUnlockWrapsWithLock() ([]*unlockWrap, error) {
	entries, err := self.backend.List(lostUnlockTreeName + "/")
	if err != nil {
		return nil, err
	}
	var kept []*unlockWrap
	for _, entry := range entries {
		encoded, err := readBackendFile(self.backend, entry.Name, unlockWrapMaxByteCount)
		if err != nil {
			return nil, err
		}
		wrap, err := decodeUnlockWrap(encoded)
		if err != nil || entry.Name != lostUnlockPath(wrap.generation) {
			self.log.Warningf("[keys]a kept unlock file does not decode")
			continue
		}
		kept = append(kept, wrap)
	}
	slices.SortFunc(kept, func(a *unlockWrap, b *unlockWrap) int {
		if a.generation < b.generation {
			return 1
		}
		return -1
	})
	return kept, nil
}

// The networks with a keychain.wrap here, recorded or not, each with the generations of U its roots are under. nil for a
// wrap that does not read, which may name any.
func (self *SidecarInstance) networkUnlockGenerationsWithLock() (map[Id][]uint64, error) {
	entries, err := self.backend.List(networkTreeName + "/")
	if err != nil {
		return nil, err
	}
	networkIdGenerations := map[Id][]uint64{}
	for _, entry := range entries {
		networkId, ok := networkIdOfPath(entry.Name)
		if !ok || entry.Name != keychainWrapPath(networkId) {
			continue
		}
		var generations []uint64
		if wrap, err := self.readKeychainWrap(networkId); err == nil {
			for _, root := range wrap.roots {
				generations = append(generations, root.unlockGeneration)
			}
		}
		networkIdGenerations[networkId] = generations
	}
	return networkIdGenerations, nil
}

// The generations of U that the trees kept by a start over are under, and whether each of their wraps read: one that does
// not may name any.
func (self *SidecarInstance) retainedUnlockGenerationsWithLock() (generations []uint64, read bool) {
	read = true
	for _, retained := range self.currentDocument().RetainedNetworks {
		wrap, err := self.readRetainedWrap(retained)
		switch {
		case err == nil:
			for _, root := range wrap.roots {
				generations = append(generations, root.unlockGeneration)
			}
		case !errors.Is(err, ErrSidecarStoreAbsent):
			read = false
		}
		// one that is on its way back has its next wrap in the receipt
		read = read && !retained.Returning
	}
	return generations, read
}

// Reads the keychain.wrap of a tree that a start over keeps, as readKeychainWrap does.
func (self *SidecarInstance) readRetainedWrap(retained sidecarRetainedNetwork) (*keychainWrap, error) {
	encoded, err := readBackendFile(self.backend, retained.path()+"/"+keychainWrapName, keychainWrapMaxByteCount)
	if err != nil {
		return nil, err
	}
	wrap, err := decodeKeychainWrap(encoded)
	if err != nil || wrap.networkId != retained.NetworkId {
		return nil, errKeychainWrapFormat
	}
	return wrap, nil
}

// Whether this instance is open and each root of wrap is under a U it holds.
func (self *SidecarInstance) holdsKeysOf(wrap *keychainWrap) bool {
	return !slices.ContainsFunc(wrap.roots, func(root keychainRoot) bool {
		unlockKey, err := self.unlockKeyOf(root.unlockGeneration)
		clear(unlockKey)
		return err != nil
	})
}

// The newest U any file here names, zero for none.
func (self *SidecarInstance) highestUnlockGenerationWithLock(wrap *unlockWrap) (uint64, error) {
	networkIdGenerations, err := self.networkUnlockGenerationsWithLock()
	if err != nil {
		return 0, err
	}
	kept, err := self.lostUnlockWrapsWithLock()
	if err != nil {
		return 0, err
	}
	retained, _ := self.retainedUnlockGenerationsWithLock()
	highest := uint64(0)
	if wrap != nil {
		highest = wrap.generation
	}
	for _, generation := range retained {
		highest = max(highest, generation)
	}
	for _, generations := range networkIdGenerations {
		for _, generation := range generations {
			highest = max(highest, generation)
		}
	}
	for _, lost := range kept {
		highest = max(highest, lost.generation)
	}
	return highest, nil
}

// Whether U of generation was given up and this process does not hold it.
func (self *SidecarInstance) unlockKeyGivenUp(generation uint64) bool {
	document := self.currentDocument()
	if document == nil || document.LostUnlockGeneration < generation {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, held := self.generationUnlockKeys[generation]
	return !held
}

// A copy of U of a generation a file names: this process's, or one that was given up and whose item the key store has
// again. ErrSidecarKeystoreLost while it has not.
func (self *SidecarInstance) namedUnlockKeyWithLock(generation uint64) ([]byte, error) {
	if !self.unlockKeyGivenUp(generation) {
		return self.unlockKeyOf(generation)
	}
	if err := self.stateError(); err != nil {
		return nil, err
	}
	if self.keyStore == nil {
		return nil, ErrSidecarKeystoreLost
	}
	kept, err := self.lostUnlockWrapsWithLock()
	if err != nil {
		return nil, err
	}
	for _, wrap := range kept {
		if !wrap.holds(generation) || wrap.store == nil {
			continue
		}
		value, status := self.keyStore.GetSecret(unlockStoreItemName(self.currentDocument().InstanceId, wrap.store.generation))
		switch status {
		case SidecarKeyStoreAbsent:
			continue
		case SidecarKeyStorePresent:
		case SidecarKeyStoreLocked, SidecarKeyStoreUnsure:
			return nil, ErrSidecarStoreLocked
		default:
			return nil, ErrSidecarStoreFailed
		}
		testHookSecret("W", value)
		unlockKey, err := wrap.store.wrapped.open(value, wrap.store.additionalData(wrap.generation))
		clear(value)
		if err != nil {
			return nil, err
		}
		testHookSecret("U", unlockKey)
		generationUnlockKeys, err := wrap.openKeys(unlockKey)
		if err != nil {
			return nil, err
		}
		defer clearUnlockKeys(generationUnlockKeys)
		return bytes.Clone(generationUnlockKeys[generation]), nil
	}
	return nil, ErrSidecarKeystoreLost
}

// Writes wrap again with every root under the current U. roots are the ones it holds, by generation.
func (self *SidecarInstance) rewrapRootsWithLock(wrap *keychainWrap, roots map[uint64][]byte) (*keychainWrap, error) {
	next, err := self.rewrappedWithLock(wrap, roots)
	if err != nil {
		return nil, err
	}
	return next, self.writeWrapWithLock(keychainWrapPath(wrap.networkId), next.encode())
}

// wrap with every root under the current U, written nowhere.
func (self *SidecarInstance) rewrappedWithLock(wrap *keychainWrap, roots map[uint64][]byte) (*keychainWrap, error) {
	unlockKey, unlockGeneration, err := self.durableUnlockKeyWithLock()
	if err != nil {
		return nil, err
	}
	defer clear(unlockKey)
	next := &keychainWrap{networkId: wrap.networkId, recovery: wrap.recovery}
	for _, root := range wrap.roots {
		rewrapped, err := wrapKeychainRoot(wrap.networkId, root.generation, roots[root.generation], unlockGeneration, unlockKey, self.random)
		if err != nil {
			return nil, storeFault(err)
		}
		next.roots = append(next.roots, *rewrapped)
	}
	return next, nil
}

// Opens the networks a lost U left, by the pass that U had, while the instance is open under the new one. Every network
// under that U opens at once, and each moves under the new one. The tries are the pass's own, on its count. Answers
// ErrSidecarStartOverNothingLost where nothing kept has a pass, and ErrSidecarPassRefused for a wrong one.
func (self *SidecarInstance) UnlockLostNetworks(passphrase []byte) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if err := self.stateError(); err != nil {
		return err
	}
	kept, err := self.lostUnlockWrapsWithLock()
	if err != nil {
		return err
	}
	kept = slices.DeleteFunc(kept, func(wrap *unlockWrap) bool { return wrap.pass == nil })
	waiting, err := self.networksUnderLostWithLock(kept)
	if err != nil {
		return err
	}
	if len(waiting) == 0 {
		// what is kept for a start over alone opens as that is taken back
		return errNothingLost
	}
	if err := self.countPassAttemptWithLock(); err != nil {
		return err
	}
	right := false
	var failed error
	for _, wrap := range kept {
		unlockKey, err := wrap.pass.open(passphrase, wrap.generation)
		if err != nil {
			continue
		}
		right = true
		if err := self.adoptLostNetworksWithLock(wrap, unlockKey); err != nil && failed == nil {
			failed = err
		}
	}
	if !right {
		return ErrSidecarPassRefused
	}
	if err := self.clearPassAttemptsWithLock(); err != nil {
		return err
	}
	self.forgetLostUnlocksWithLock()
	return failed
}

// The networks whose keys are lost here and which a pass that the person set opens again, in the order they were enrolled:
// Unlock takes it while the instance is Lost, and UnlockLostNetworks once it is open under a new U.
func (self *SidecarInstance) PassOpensLostNetworks() []Id {
	document := self.currentDocument()
	if document == nil || self.state.Value() != SidecarInstanceLost && document.LostUnlockGeneration == 0 {
		// nothing is lost, and nothing is read for it
		return nil
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	var wraps []*unlockWrap
	switch self.state.Value() {
	case SidecarInstanceLost:
		if wrap, err := self.readUnlockWrap(); err == nil && wrap != nil {
			wraps = append(wraps, wrap)
		}
	case SidecarInstanceOpen:
		kept, err := self.lostUnlockWrapsWithLock()
		if err != nil {
			return nil
		}
		wraps = kept
	}
	wraps = slices.DeleteFunc(wraps, func(wrap *unlockWrap) bool { return wrap.pass == nil })
	if len(wraps) == 0 {
		return nil
	}
	networkIds, err := self.networksUnderLostWithLock(wraps)
	if err != nil {
		return nil
	}
	return networkIds
}

// The recorded networks that wait for a U that one of wraps holds.
func (self *SidecarInstance) networksUnderLostWithLock(wraps []*unlockWrap) ([]Id, error) {
	networkIdGenerations, err := self.networkUnlockGenerationsWithLock()
	if err != nil {
		return nil, err
	}
	var networkIds []Id
	for _, record := range self.currentDocument().NetworkRecords {
		opens := slices.ContainsFunc(networkIdGenerations[record.NetworkId], func(generation uint64) bool {
			// one that this process holds opens by itself
			return (self.state.Value() == SidecarInstanceLost || self.unlockKeyGivenUp(generation)) &&
				slices.ContainsFunc(wraps, func(wrap *unlockWrap) bool { return wrap.holds(generation) })
		})
		if opens {
			networkIds = append(networkIds, record.NetworkId)
		}
	}
	return networkIds, nil
}

// Opens this Sidecar's network, and every other one the same lost key left, by the pass that key had
// (SidecarInstance.UnlockLostNetworks).
func (self *Sidecar) UnlockLostNetworks(passphrase []byte) error {
	if self.instance == nil || self.isClosed() {
		return ErrSidecarClosed
	}
	err := self.instance.UnlockLostNetworks(passphrase)
	self.wake()
	return err
}

// Moves each network that names a U of wrap, which unlockKey opens and this takes, under the current one.
func (self *SidecarInstance) adoptLostNetworksWithLock(wrap *unlockWrap, unlockKey []byte) error {
	generationUnlockKeys, err := wrap.openKeys(unlockKey)
	if err != nil {
		return err
	}
	defer clearUnlockKeys(generationUnlockKeys)
	networkIdGenerations, err := self.networkUnlockGenerationsWithLock()
	if err != nil {
		return err
	}
	var failed error
	for networkId, generations := range networkIdGenerations {
		if !slices.ContainsFunc(generations, func(generation uint64) bool {
			return self.unlockKeyGivenUp(generation) && generationUnlockKeys[generation] != nil
		}) {
			continue
		}
		err := func() error {
			network, err := self.readKeychainWrap(networkId)
			if err != nil {
				return err
			}
			roots, err := self.openRootsUnder(network, func(generation uint64) ([]byte, error) {
				if key, ok := generationUnlockKeys[generation]; ok {
					return bytes.Clone(key), nil
				}
				return self.namedUnlockKeyWithLock(generation)
			})
			if err != nil {
				return err
			}
			defer clearUnlockKeys(roots)
			_, err = self.rewrapRootsWithLock(network, roots)
			return err
		}()
		if err != nil && failed == nil {
			failed = err
		}
	}
	return failed
}

// Drops each kept unlock.wrap no network's file names any more, with its item if the key store has it again, and lowers
// the mark to the newest U a network still waits for, one that a start over moved aside included. One that opened after
// all, by its item or its pass, is given up no longer. It frees what nothing needs, so a failure waits for the next call.
func (self *SidecarInstance) forgetLostUnlocksWithLock() {
	document := self.currentDocument()
	if document.LostUnlockGeneration == 0 || self.onlyReads {
		return
	}
	err := func() error {
		networkIdGenerations, err := self.networkUnlockGenerationsWithLock()
		if err != nil {
			return err
		}
		waiting := []uint64{0}
		for _, generations := range networkIdGenerations {
			if generations == nil {
				// it does not read, so it may name any
				return nil
			}
			for _, generation := range generations {
				if self.unlockKeyGivenUp(generation) {
					waiting = append(waiting, generation)
				}
			}
		}
		retained, read := self.retainedUnlockGenerationsWithLock()
		if !read {
			return nil
		}
		for _, generation := range retained {
			if self.unlockKeyGivenUp(generation) {
				waiting = append(waiting, generation)
			}
		}
		kept, err := self.lostUnlockWrapsWithLock()
		if err != nil {
			return err
		}
		for _, wrap := range kept {
			if slices.ContainsFunc(waiting, wrap.holds) {
				continue
			}
			// the item of the U in use is unlock.wrap's own
			if self.keyStore != nil && wrap.store != nil && wrap.generation != self.currentUnlockGeneration() {
				itemName := unlockStoreItemName(document.InstanceId, wrap.store.generation)
				value, status := self.keyStore.GetSecret(itemName)
				clear(value)
				if status == SidecarKeyStorePresent {
					self.keyStore.DeleteSecret(itemName)
				}
			}
			if err := self.removeTreeWithLock(lostUnlockPath(wrap.generation)); err != nil {
				return err
			}
		}
		lost := slices.Max(waiting)
		if lost == 0 {
			// one that does not decode goes too
			if err := self.removeTreeWithLock(lostUnlockTreeName + "/"); err != nil {
				return err
			}
		}
		if lost == document.LostUnlockGeneration {
			return nil
		}
		return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
			document.LostUnlockGeneration = lost
			return nil
		})
	}()
	if err != nil {
		self.log.Warningf("[keys]what was kept of a lost key was not dropped")
	}
}
