//go:build !ios_extension

// A confirmed loss retains one network outside the live tree, for the person whose it is alone: the
// receipt names them before anything moves, and only they enroll the new device. A process that stops
// before the old record is dropped still reads the loss, and the same person's next confirmation goes
// on from the receipt. Once sidecar.json drops that record, the retained tree waits for a new
// enrollment. The enrollment's own commit authorizes removal.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	startOverTreeName    = "retained-net"
	startOverReceiptName = "start_over_replaces"
)

// Retains ciphertext without opening or copying it. The move is retriable after a process stops or a
// directory sync fails, and removal is retriable after some or all of it completed.
type sidecarStartOverBackend interface {
	retainStartOverNetwork(livePath string, retainedPath string) error
	removeStartOverNetwork(retainedPath string) error
}

// The retained path depends only on the network and old device ids. Store always addresses the live tree.
func (self sidecarRetainedNetwork) path() string {
	return startOverTreeName + "/" + self.NetworkId.String() + "/" + self.OldSidecarId.String()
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
	self.stateLock.Lock()
	opened := self.networkIdKeychains[networkId]
	delete(self.networkIdKeychains, networkId)
	self.stateLock.Unlock()
	if opened != nil {
		opened.close()
	}
	self.forgetWrap(keychainWrapPath(networkId))
	return self.removeTreeWithLock(networkDirectoryPath(networkId) + "/")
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
	retained, ok := self.retainedStartOverNetwork(networkId)
	if ok && retained.ReplacementCommitted {
		return Id{}, ErrSidecarStartOverPending
	}
	if unlockLost {
		// its own write before the receipt's: a stop between them leaves each network its loss, to confirm again
		if err := self.giveUpUnlockKeyWithLock(unlock); err != nil {
			return Id{}, err
		}
		document = self.currentDocument()
	}
	if !ok {
		retained = sidecarRetainedNetwork{
			NetworkId:        networkId,
			OldSidecarId:     document.NetworkRecords[index].SidecarId,
			RetainedAtMillis: self.now().UnixMilli(),
			MemberId:         signIn.MemberId,
		}
		confirmed := document.clone()
		// a record that named nobody names the person its own client just proved
		confirmed.NetworkRecords[index].MemberId = signIn.MemberId
		confirmed.RetainedNetworks = append(confirmed.RetainedNetworks, retained)
		if err := self.writeStartOverDocumentWithLock(confirmed, check); err != nil {
			return Id{}, err
		}
		document = confirmed
	}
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
	self.setDocument(document)
	return nil
}

// Checks the replacement's local commit before deletion. A failed directory sync holds back launch.
// A cleanup failure leaves the receipt for a later wake or open.
func (self *SidecarInstance) finishRetainedStartOver(networkId Id) error {
	if retained, ok := self.retainedStartOverNetwork(networkId); !ok || !retained.ReplacementCommitted {
		return nil
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if err := self.stateError(); err != nil {
		return err
	}
	retained, ok := self.retainedStartOverNetwork(networkId)
	if !ok || !retained.ReplacementCommitted {
		return nil
	}
	if err := self.backend.SyncDirectory(stateJsonPath); err != nil {
		return err
	}
	if err := self.removeRetainedStartOverWithLock(retained); err != nil {
		self.log.Warningf("[identity]retained network files could not be removed")
	}
	return nil
}

// The unsealed receipt locates the retained tree. A committed, matching live identity and its
// sealed replacement receipt authorize removing it.
func (self *SidecarInstance) removeRetainedStartOverWithLock(retained sidecarRetainedNetwork) error {
	document := self.currentDocument()
	index := slices.IndexFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool {
		return record.NetworkId == retained.NetworkId
	})
	if index < 0 {
		return ErrSidecarStoreFailed
	}
	record := document.NetworkRecords[index]
	if record.SidecarId == retained.OldSidecarId {
		return ErrSidecarStoreFailed
	}
	opened, err := self.keychainWithLock(retained.NetworkId)
	if err != nil {
		return err
	}
	secrets := opened.secrets(sidecarCoreSecretsNamespace)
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
	receipt, err := secrets.Get(startOverReceiptName)
	if err != nil || !bytes.Equal(receipt, retained.OldSidecarId[:]) {
		return ErrSidecarStoreFailed
	}
	backend, ok := self.backend.(sidecarStartOverBackend)
	if !ok {
		return ErrSidecarStartOverStore
	}
	if err := backend.removeStartOverNetwork(retained.path()); err != nil {
		return err
	}
	if err := self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		i := document.retainedNetworkIndex(retained.NetworkId)
		document.RetainedNetworks = slices.Delete(document.RetainedNetworks, i, i+1)
		return nil
	}); err != nil {
		return err
	}
	return secrets.Delete(startOverReceiptName)
}

// Retries removal of a sealed receipt left after both the retained files and public receipt were removed.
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
