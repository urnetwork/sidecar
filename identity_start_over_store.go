// A confirmed loss retains one network outside the live tree. A process that stops after the move
// still reads its old network record as lost. Once sidecar.json drops that record, the retained
// tree waits for a new enrollment. The enrollment's own commit authorizes removal.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
)

var (
	// No lost network can be started over in this state.
	ErrSidecarStartOverNothingLost = errNothingLost
	// The backend cannot move and durably isolate one network's tree.
	ErrSidecarStartOverStore = errors.New("the state store does not support retaining a lost network")
	// The network is waiting for a fresh enrollment after a confirmed loss.
	ErrSidecarStartOverPending = errors.New("this network needs a fresh enrollment after starting over")
	// A local commit reached rename, but its directory did not sync. Reopen the instance to read the outcome.
	ErrSidecarStartOverCommitPending = errors.New("the start-over commit needs the state store reopened")
	// Signing out would discard the proof needed to finish a previous replacement's cleanup.
	ErrSidecarStartOverCleanupPending = errors.New("the old network files must be removed before signing out")
)

const (
	startOverTreeName    = "retained-net"
	startOverReceiptName = "start_over_replaces"
)

// What the person can use to find the old device in the network's device list.
type SidecarStartOverResult struct {
	NetworkId    Id
	OldSidecarId Id
}

// PendingStartOverNetworks gives a host the networks waiting for replacement. A host reopening a
// Sidecar for one of them passes that network's id to Store, even though Networks no longer lists it.
func (self *SidecarInstance) PendingStartOverNetworks() []SidecarStartOverResult {
	var pending []SidecarStartOverResult
	if document := self.currentDocument(); document != nil {
		for _, retained := range document.RetainedNetworks {
			if !retained.ReplacementCommitted {
				pending = append(pending, SidecarStartOverResult{NetworkId: retained.NetworkId, OldSidecarId: retained.OldSidecarId})
			}
		}
	}
	return pending
}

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

// The receipt at the latest local commit, if one exists for the network.
func (self *SidecarInstance) retainedStartOverNetwork(networkId Id) (sidecarRetainedNetwork, bool) {
	if document := self.currentDocument(); document != nil {
		if i := document.retainedNetworkIndex(networkId); i >= 0 {
			return document.RetainedNetworks[i], true
		}
	}
	return sidecarRetainedNetwork{}, false
}

// Whether the live tree holds at most an interrupted enrollment.
func (self *SidecarInstance) startOverPending(networkId Id) bool {
	retained, ok := self.retainedStartOverNetwork(networkId)
	return ok && !retained.ReplacementCommitted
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

// Rechecks the one-network loss and caller's last checks before replacing the record with the
// receipt. A lost instance unlock key cannot confirm that an individual network's keychain is lost.
func (self *SidecarInstance) confirmNewNetworkDevice(networkId Id, check func() error) (Id, error) {
	var oldSidecarId Id
	err := self.withNetworkRecordChange(networkId, func() error {
		var err error
		oldSidecarId, err = self.confirmNewNetworkDeviceWithLock(networkId, check)
		return err
	})
	return oldSidecarId, err
}

// Verifies the recorded loss and durably moves its files before dropping the record.
func (self *SidecarInstance) confirmNewNetworkDeviceWithLock(networkId Id, check func() error) (Id, error) {
	if err := check(); err != nil {
		return Id{}, err
	}
	if err := self.stateError(); err != nil {
		return Id{}, err
	}
	document := self.currentDocument()
	index := slices.IndexFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool {
		return record.NetworkId == networkId
	})
	if index < 0 {
		return Id{}, errNothingLost
	}
	self.stateLock.Lock()
	opened := self.networkIdKeychains[networkId]
	self.stateLock.Unlock()
	if opened != nil {
		return Id{}, errNothingLost
	}
	opened, _, err := self.readNetworkKeychainWithLock(networkId)
	switch {
	case err == nil:
		opened.close()
		return Id{}, errNothingLost
	case !errors.Is(err, ErrSidecarKeystoreLost):
		return Id{}, err
	}
	backend, ok := self.backend.(sidecarStartOverBackend)
	if !ok {
		return Id{}, ErrSidecarStartOverStore
	}
	if _, ok := self.retainedStartOverNetwork(networkId); ok {
		return Id{}, ErrSidecarStartOverPending
	}
	retained := sidecarRetainedNetwork{
		NetworkId:        networkId,
		OldSidecarId:     document.NetworkRecords[index].SidecarId,
		RetainedAtMillis: self.now().UnixMilli(),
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
	next.RetainedNetworks = append(next.RetainedNetworks, retained)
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
		self.lockWithLock()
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
