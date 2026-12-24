//go:build !ios_extension

// A confirmed loss retains one network outside the live tree, for the person whose it is alone: the
// receipt names them before anything moves, and only they enroll the new device. A process that stops
// before the old record is dropped still reads the loss, and the same person's next confirmation goes
// on from the receipt. Once sidecar.json drops that record, the network waits for a new enrollment.
//
// The retained tree outlives that enrollment. A new device that nobody let in can do nothing in the
// network, and on an account with one device nobody can let it in, so until the network's own log shows
// the device in place admitted, the old one's files are the way back (identity_start_over_back.go). Only
// that admission or the person's own act authorizes removal, and with the files go the receipts and what
// was kept of a lost U for them. The admission takes no device that has a storage of its own
// (goesWithAdmission). A device in place that loses its keys too is retained beside the first.

package sidecar

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Where an earlier build's replacement named the device it replaced, to authorize the removal at its enrollment.
const startOverReceiptName = "start_over_replaces"

// Retains ciphertext without opening or copying it. Each call is retriable after a process stops or a
// directory sync fails, and after some or all of it completed.
type sidecarStartOverBackend interface {
	retainStartOverNetwork(livePath string, retainedPath string) error
	// Puts the retained tree at livePath in place of whatever is there. With no retained tree the move was made
	// already, and livePath stays as it is.
	returnStartOverNetwork(retainedPath string, livePath string) error
	removeStartOverNetwork(retainedPath string) error
}

// Clears only an interrupted candidate's live tree. The retired device is held separately.
func (self *SidecarInstance) resetStartOverCandidate(networkId Id) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if err := self.stateError(); err != nil {
		return err
	}
	if !self.startOverPending(networkId) {
		return ErrSidecarEnrolled
	}
	self.closeNetworkFilesWithLock(networkId)
	return self.removeTreeWithLock(networkDirectoryPath(networkId) + "/")
}

// Forgets what this process has open of networkId's live tree, before another device's files take its place: nothing it
// holds is written there any more.
func (self *SidecarInstance) closeNetworkFilesWithLock(networkId Id) {
	var opened *keychain
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		opened = self.networkIdKeychains[networkId]
		delete(self.networkIdKeychains, networkId)
		maps.DeleteFunc(self.documentFolds, func(fold storeDocumentFold, _ func() error) bool { return fold.networkId == networkId })
	}()
	if opened != nil {
		opened.close()
	}
	self.forgetWrap(keychainWrapPath(networkId))
}

// Rechecks the one-network loss, whose sidecar it is and the caller's last checks before replacing the
// record with the receipt. Where the instance's own unlock key is lost, the act gives it up first
// (keys_lost.go), and every other network stays as it is, lost until its own act or its key comes back.
func (self *SidecarInstance) confirmNewNetworkDevice(networkId Id, signIn SidecarSignIn, check func() error) (Id, error) {
	var oldSidecarId Id
	err := self.withNetworkRecordChange(networkId, func() error {
		var err error
		oldSidecarId, err = self.confirmNewNetworkDeviceWithLock(networkId, signIn, check)
		return err
	})
	return oldSidecarId, err
}

// Verifies the recorded loss, writes the receipt with its person, durably moves the files and only then
// drops the record.
func (self *SidecarInstance) confirmNewNetworkDeviceWithLock(networkId Id, signIn SidecarSignIn, check func() error) (Id, error) {
	if err := check(); err != nil {
		return Id{}, err
	}
	if err := self.stateError(); err != nil && !errors.Is(err, ErrSidecarKeystoreLost) {
		return Id{}, err
	}
	if err := self.finishStartOverReturnWithLock(networkId); err != nil {
		return Id{}, err
	}
	document := self.currentDocument()
	index := slices.IndexFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool {
		return record.NetworkId == networkId
	})
	if index < 0 {
		return Id{}, errNothingLost
	}
	unlock, unlockLost, err := self.requireNetworkLostWithLock(networkId)
	if err != nil {
		return Id{}, err
	}
	backend, ok := self.backend.(sidecarStartOverBackend)
	if !ok {
		return Id{}, ErrSidecarStartOverStore
	}
	owner, ok := self.recordedOwner(networkId)
	if !ok || !owner.isPersonOf(signIn) {
		return Id{}, ErrSidecarOtherMember
	}
	if unlockLost {
		// its own write before the receipt's: a stop between them leaves each network its loss, to confirm again
		if err := self.giveUpUnlockKeyWithLock(unlock); err != nil {
			return Id{}, err
		}
		document = self.currentDocument()
	}
	// an earlier start over's receipt stands beside this one: its device is not the one now lost
	receiptIndex := document.retainedDeviceIndex(networkId, document.NetworkRecords[index].SidecarId)
	if receiptIndex < 0 {
		confirmed := document.clone()
		// a record that named nobody names the person its own client just proved
		confirmed.NetworkRecords[index].MemberId = signIn.MemberId
		receiptIndex = len(confirmed.RetainedNetworks)
		confirmed.RetainedNetworks = append(confirmed.RetainedNetworks, sidecarRetainedNetwork{
			NetworkId:        networkId,
			OldSidecarId:     confirmed.NetworkRecords[index].SidecarId,
			RetainedAtMillis: self.now().UnixMilli(),
			MemberId:         signIn.MemberId,
			Record:           confirmed.NetworkRecords[index],
		})
		if err := self.writeStartOverDocumentWithLock(confirmed, check); err != nil {
			return Id{}, err
		}
		document = confirmed
	}
	retained := document.RetainedNetworks[receiptIndex]
	if err := check(); err != nil {
		return Id{}, err
	}
	if err := backend.retainStartOverNetwork(networkDirectoryPath(networkId), retained.path()); err != nil {
		return Id{}, err
	}
	self.forgetWrap(keychainWrapPath(networkId))
	next := document.clone()
	next.NetworkRecords = slices.Delete(next.NetworkRecords, index, index+1)
	if err := self.writeStartOverDocumentWithLock(next, check); err != nil {
		return Id{}, err
	}
	return retained.OldSidecarId, nil
}

// Stops before rename on a late refusal or cancellation. If the rename landed but its directory
// sync failed, reopening settles the outcome. The caller preserves a possibly committed client.
func (self *SidecarInstance) writeStartOverDocumentWithLock(document *sidecarStateDocument, check func() error) error {
	if err := check(); err != nil {
		return err
	}
	encoded, err := document.encode()
	if err != nil {
		return storeFault(err)
	}
	file, err := self.backend.CreateTemp()
	if err != nil {
		return err
	}
	defer file.Discard()
	if _, err := file.Write(encoded); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	if err := file.Rename(stateJsonPath); err != nil {
		return err
	}
	if err := self.backend.SyncDirectory(stateJsonPath); err != nil {
		self.setDocument(nil)
		self.lockWithLock(false)
		return self.settle(SidecarInstanceFailed, fmt.Errorf("%w: %w", ErrSidecarStartOverCommitPending, err))
	}
	self.setDurableDocument(document)
	return nil
}

// Makes a replacement's local commit survive a power cut before its client starts, for a process that did not write it. A
// failed directory sync holds back launch.
func (self *SidecarInstance) settleStartOver(networkId Id) error {
	durable := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.documentDurable
	}
	if retained, ok := self.retainedStartOverNetwork(networkId); !ok || !retained.ReplacementCommitted || durable() {
		return nil
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if err := self.stateError(); err != nil {
		return err
	}
	if err := self.backend.SyncDirectory(stateJsonPath); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.documentDurable = true
	return nil
}

// Whether networkId keeps anything that goes with the admission of the device in place.
func (self *SidecarInstance) keepsForAdmission(networkId Id) bool {
	document := self.currentDocument()
	if document == nil {
		return false
	}
	record, recorded := document.networkRecord(networkId)
	return recorded && slices.ContainsFunc(document.RetainedNetworks, func(retained sidecarRetainedNetwork) bool {
		return retained.goesWithAdmission(record)
	})
}

// Removes what the start overs of networkId kept that goes with an admission, once the network's own log names admittedId,
// the device in place, admitted: the trees, then the receipts, then what was kept of a lost U for them. A failure leaves
// the receipts for a later wake or open.
func (self *SidecarInstance) removeRetainedStartOvers(networkId Id, admittedId Id) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if err := self.stateError(); err != nil {
		return err
	}
	if !self.keepsForAdmission(networkId) {
		return nil
	}
	opened, err := self.keychainWithLock(networkId)
	if err != nil {
		return err
	}
	record, recorded := self.currentDocument().networkRecord(networkId)
	if !recorded || record.SidecarId != admittedId {
		// another device is in place by now, and this admission says nothing of it
		return nil
	}
	if err := requireRecordedIdentity(opened.secrets(sidecarCoreSecretsNamespace), record); err != nil {
		return err
	}
	goes := func(retained sidecarRetainedNetwork) bool { return retained.goesWithAdmission(record) }
	if err := self.removeRetainedTreesWithLock(goes); err != nil {
		return err
	}
	if err := self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.RetainedNetworks = slices.DeleteFunc(document.RetainedNetworks, goes)
		return nil
	}); err != nil {
		return err
	}
	self.forgetLostUnlocksWithLock()
	return nil
}

// nil if the live keychain holds the identity and the token of the device that record names.
func requireRecordedIdentity(secrets SidecarSecrets, record SidecarNetworkRecord) error {
	identity, err := loadSidecarIdentity(secrets)
	if err != nil {
		return err
	}
	defer identity.keys.erase()
	byJwt, err := loadSidecarByJwt(secrets)
	if err != nil {
		return err
	}
	networkId, clientId, ok := sidecarJwtClient(byJwt)
	if !ok || networkId != record.NetworkId || clientId != record.ClientId ||
		identity.identity.NetworkId != networkId || identity.identity.ClientId != clientId ||
		identity.identity.SidecarId != record.SidecarId || identity.identity.Generation != record.Generation {
		return ErrSidecarStoreFailed
	}
	return nil
}

// Removes the kept tree of each device whose receipt goes. The receipts stand, so a removal cut short is made again.
func (self *SidecarInstance) removeRetainedTreesWithLock(goes func(retained sidecarRetainedNetwork) bool) error {
	for _, retained := range self.currentDocument().RetainedNetworks {
		if !goes(retained) {
			continue
		}
		backend, ok := self.backend.(sidecarStartOverBackend)
		if !ok {
			return ErrSidecarStartOverStore
		}
		if err := backend.removeStartOverNetwork(retained.path()); err != nil {
			return err
		}
	}
	return nil
}

// finishStartOverReturnWithLock for every network.
func (self *SidecarInstance) finishStartOverReturnsWithLock() error {
	var failed error
	if document := self.currentDocument(); document != nil {
		for _, retained := range document.RetainedNetworks {
			if err := self.finishStartOverReturnWithLock(retained.NetworkId); err != nil && failed == nil {
				failed = err
			}
		}
	}
	return failed
}

// Finishes a start over its person took back, whose record stands again (identity_start_over_back.go). A device that its
// person sets aside for it leaves the live place first, and its receipt says so before anything else moves. Then the old
// tree takes that place, over what a new device that is gone left there, its keychain.wrap goes under the U in use, and the
// receipt goes last. Each step may run again and none needs a key, so where a process stops in between, the next one
// finishes. Until then nothing reads the network.
func (self *SidecarInstance) finishStartOverReturnWithLock(networkId Id) error {
	document := self.currentDocument()
	if document == nil {
		return nil
	}
	i := slices.IndexFunc(document.RetainedNetworks, func(retained sidecarRetainedNetwork) bool {
		return retained.NetworkId == networkId && retained.Returning
	})
	if i < 0 {
		return nil
	}
	retained := document.RetainedNetworks[i]
	backend, ok := self.backend.(sidecarStartOverBackend)
	if !ok || self.onlyReads {
		// the instance that owns the files finishes it as it starts
		return ErrSidecarStoreFailed
	}
	self.closeNetworkFilesWithLock(networkId)
	for _, leaving := range document.RetainedNetworks {
		if leaving.NetworkId != networkId || !leaving.Leaving {
			continue
		}
		if err := backend.retainStartOverNetwork(networkDirectoryPath(networkId), leaving.path()); err != nil {
			return err
		}
		if err := self.editDocumentWithLock(func(document *sidecarStateDocument) error {
			document.RetainedNetworks[document.retainedDeviceIndex(networkId, leaving.OldSidecarId)].Leaving = false
			return nil
		}); err != nil {
			return err
		}
	}
	if err := backend.returnStartOverNetwork(retained.path(), networkDirectoryPath(networkId)); err != nil {
		return err
	}
	if err := self.writeWrapWithLock(keychainWrapPath(networkId), retained.Wrap); err != nil {
		return err
	}
	if err := self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		i := document.retainedDeviceIndex(networkId, retained.OldSidecarId)
		document.RetainedNetworks = slices.Delete(document.RetainedNetworks, i, i+1)
		return nil
	}); err != nil {
		return err
	}
	if self.state.Value() == SidecarInstanceOpen {
		self.forgetLostUnlocksWithLock()
	}
	return nil
}

// Removes the sealed receipt an earlier build's replacement holds, once the public receipts are gone.
func (self *SidecarInstance) finishStartOverReceipt(networkId Id, secrets SidecarSecrets) {
	if _, present := self.retainedStartOverNetwork(networkId); present {
		return
	}
	if _, err := secrets.Get(startOverReceiptName); err != nil {
		return
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if _, present := self.retainedStartOverNetwork(networkId); present || self.stateError() != nil {
		return
	}
	if _, err := self.keychainWithLock(networkId); err != nil {
		return
	}
	if err := secrets.Delete(startOverReceiptName); err != nil {
		self.log.Warningf("[identity]the completed start-over receipt could not be removed")
	}
}

// Moves the files in one locked update of the memory backend.
func (self *memoryStoreBackend) retainStartOverNetwork(livePath string, retainedPath string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	livePrefix, retainedPrefix := livePath+"/", retainedPath+"/"
	var live, retained bool
	for path := range self.pathContents {
		live = live || strings.HasPrefix(path, livePrefix)
		retained = retained || strings.HasPrefix(path, retainedPrefix)
	}
	if live && retained {
		return ErrSidecarStoreFailed
	}
	for path, content := range self.pathContents {
		if relative, ok := strings.CutPrefix(path, livePrefix); ok {
			self.pathContents[retainedPrefix+relative] = content
			delete(self.pathContents, path)
		}
	}
	return nil
}

// Puts the retained tree in the live one's place in one locked update of the memory backend.
func (self *memoryStoreBackend) returnStartOverNetwork(retainedPath string, livePath string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	livePrefix, retainedPrefix := livePath+"/", retainedPath+"/"
	returned := map[string][]byte{}
	for path, content := range self.pathContents {
		if relative, ok := strings.CutPrefix(path, retainedPrefix); ok {
			returned[livePrefix+relative] = content
		}
	}
	if len(returned) == 0 {
		return nil
	}
	for path := range self.pathContents {
		if strings.HasPrefix(path, livePrefix) || strings.HasPrefix(path, retainedPrefix) {
			delete(self.pathContents, path)
		}
	}
	for path, content := range returned {
		self.pathContents[path] = content
	}
	return nil
}

// Deletes the retained tree from the memory backend.
func (self *memoryStoreBackend) removeStartOverNetwork(retainedPath string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for path := range self.pathContents {
		if strings.HasPrefix(path, retainedPath+"/") {
			delete(self.pathContents, path)
		}
	}
	return nil
}
