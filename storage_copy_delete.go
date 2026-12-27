//go:build !sidecar_http && !ios_extension

// The person deletes this device's copy, though it holds what the network's storage doesn't have (storage_copy_ahead.go).
// Nothing else deletes such a copy: it may be the last of a storage that is lost.
//
//	who      the person at the copy's own device, with the page's question before it. No other device can ask for it. Theirs may be
//	         no Owner's device any more: nothing copies there then, and nothing else would ever take the copy away
//	when     only while the copy is ahead, and not while it's to take the storage's place
//	then     the copy's directory goes from what this device keeps into the list of those to delete, in one write. So a yes to
//	         have it take the storage over finds no copy any more. The keeper deletes the directory, also after a kill. A device
//	         that is still named for a copy begins a new one, of the storage in use

package sidecar

import (
	"bytes"
	"context"
	"slices"
)

var errStorageCopyKept = &StorageRefusalError{Code: StorageRefusalRefused, Message: "that copy can't be deleted from here now: look at it again"}

// Whether this device's person may delete its copy, which is ahead of the storage in use.
func (self *Sidecar) mayDeleteStorageCopy(record *storageCopiesRecord, thisId Id) bool {
	copies := self.storageCopies()
	copies.stateLock.Lock()
	ahead := copies.own != nil && copies.own.State == StorageCopyAhead
	copies.stateLock.Unlock()
	return ahead && record.deletesOwn(thisId)
}

// Whether this device is one that an Owner has a full copy on. True while that isn't known.
func (self *Sidecar) isStorageCopyOwner() bool {
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	return identity == nil || err != nil || state.OwnersConsentedDevice(identity.SidecarId, self.clock.Now())
}

// Whether there is a copy of thisId's own that nothing is about to use.
func (self *storageCopiesRecord) deletesOwn(thisId Id) bool {
	return self.Own != nil && (self.Take == nil || self.Take.Stage == storageTakeRefused) &&
		(self.Drive == nil || self.Drive.Stage == storageDriveDone || self.Drive.CopyId != thisId)
}

// StorageCopiesActDelete.
func (self *Sidecar) deleteStorageCopyAhead(sidecarId Id) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	record, err := self.storageCopiesRecord()
	if err != nil {
		return err
	}
	if sidecarId != identity.SidecarId || !self.mayDeleteStorageCopy(record, identity.SidecarId) {
		return errStorageCopyKept
	}
	directory := record.Own.Directory
	if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if !record.deletesOwn(identity.SidecarId) || !bytes.Equal(record.Own.Directory, directory) {
			return errStorageCopyKept
		}
		record.Deleted, record.Own = append(record.Deleted, directory), nil
		return nil
	}); err != nil {
		return err
	}
	copies := self.storageCopies()
	copies.stateLock.Lock()
	stop := copies.stop
	copies.own = nil
	copies.stateLock.Unlock()
	if stop != nil {
		stop()
	}
	copies.signal()
	self.StorageChanged()
	return nil
}

// Deletes the directories that of names in the record, each of a copy that this device keeps no more, and takes each out of
// the record after it. One that became a store of this device's (storage_take_over.go) stays.
func (self *Sidecar) removeStorageCopyDirectories(ctx context.Context, of func(record *storageCopiesRecord) *[][]byte) error {
	record, err := self.storageCopiesRecord()
	if err != nil || len(*of(record)) == 0 {
		return err
	}
	component, identity := self.storageComponent(), self.currentIdentity()
	if component == nil || !component.holdsStores() || identity == nil {
		return errStorageNoEngines
	}
	storageFs, err := component.storesFs()
	if err != nil {
		return err
	}
	kept, err := self.storageStateRecord()
	if err != nil {
		return err
	}
	for _, directory := range *of(record) {
		if !slices.ContainsFunc(kept.StoresOwn, func(own storageStateOwnStore) bool { return bytes.Equal(own.Directory, directory) }) {
			if err := removeStorageCopy(ctx, storageFs, StorageStoreDirectoryName(identity.NetworkId, directory)); err != nil {
				self.log.Warningf("[storage]an old full copy was not deleted: %s", err)
				return err
			}
		}
		if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
			directories := of(record)
			*directories = slices.DeleteFunc(*directories, func(left []byte) bool { return bytes.Equal(left, directory) })
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// Deletes the copies that a person gave up.
func (self *Sidecar) removeStorageCopiesDeleted(ctx context.Context) error {
	return self.removeStorageCopyDirectories(ctx, func(record *storageCopiesRecord) *[][]byte { return &record.Deleted })
}
