//go:build !ios_extension

// A lost device's storage on a device that uses none of its own after the start over (owner decision 1245): the person's
// plan keeps what is new on the service, or another device holds the network's storage, while what was here before was never
// moved. The new device's opening chooses its place (storage_place.go), but this one opens no store. So the choice is made
// here, before an admission takes anything: the new device gets a place of its own, and the old storage stays with its keys
// and is listed (KeptStorage) until the person decides.

package sidecar

import (
	"errors"
	"slices"
)

// Nobody can say yet whether the device in place goes on in the old device's storage.
var errOldStorageUnsettled = errors.New("it isn't known yet whether this device goes on in the old one's storage")

// Whether a store of networkId's is at placeId's place on this device. An error where that can't be told. Nil on a leg
// without the storage component, whose stores are under the instance's directory.
var sidecarStoreIsAt func(sidecar *Sidecar, networkId Id, placeId Id) (bool, error)

// Whether there is a store at the place, asking the storage component where the build has one.
func (self *Sidecar) storeIsAt(networkId Id, placeId Id) (bool, error) {
	if sidecarStoreIsAt != nil {
		return sidecarStoreIsAt(self, networkId, placeId)
	}
	return self.instance.storeIsAt(networkId, placeId)
}

// The same under the instance's own directory.
func (self *SidecarInstance) storeIsAt(networkId Id, placeId Id) (bool, error) {
	backend, ok := self.backend.(sidecarEraseBackend)
	if !ok {
		return false, nil
	}
	return backend.hasNetworkStoreAt(networkId, placeId)
}

// Settles whose the storage at the place of the device in place is, where that device would else take the old one's with its
// admission. nil once whatever still goes with an admission may go: there is no storage, this device uses it itself, or it
// is the old device's alone by now. An error where that isn't known, and nothing that is kept may go then.
func (self *Sidecar) keepOldStorageApart(networkId Id) error {
	if self.instance == nil || !self.instance.keepsForAdmission(networkId) {
		return nil
	}
	record, recorded := self.networkRecordOf(networkId)
	identity := self.currentIdentity()
	if !recorded || identity == nil || identity.SidecarId != record.SidecarId {
		return errOldStorageUnsettled
	}
	there, err := self.storeIsAt(networkId, record.StorePlaceId)
	if err != nil || !there {
		return err
	}
	if !self.storageModeKnown() {
		return errOldStorageUnsettled
	}
	document := self.instance.currentDocument()
	if document == nil {
		return errOldStorageUnsettled
	}
	if mode, holderId, _ := self.storageModeAndHolder(); mode == StorageModeNetwork && holderId != nil &&
		0 <= document.retainedDeviceIndex(networkId, *holderId) {
		// the network's storage itself, which the next holder here goes on in
		return errOldStorageUnsettled
	}
	if _, own, err := self.ownStoreInUse(); err != nil || own {
		return err
	}
	return self.instance.setStorePlace(networkId, record.SidecarId, record.SidecarId)
}

// Writes where sidecarId, the device in place in networkId, has its storage: ErrSidecarNoIdentity once it is another.
func (self *SidecarInstance) setStorePlace(networkId Id, sidecarId Id, placeId Id) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		i := slices.IndexFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool {
			return record.NetworkId == networkId && record.SidecarId == sidecarId
		})
		if i < 0 {
			return ErrSidecarNoIdentity
		}
		document.NetworkRecords[i].StorePlaceId = placeId
		if left := document.leftStoresIndex(networkId); 0 <= left && document.LeftStores[left].StorePlaceId == placeId {
			// what a sign-out left is this device's again
			document.dropLeftStores(networkId)
		}
		return nil
	})
}
