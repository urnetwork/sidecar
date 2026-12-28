//go:build !ios_extension

package sidecar

import (
	"slices"
	"time"
)

// How many stores left are kept: a network's storage doesn't move more often than its people's devices look.
const storageStoresLeftMaxCount = 8

// Keeps left as a store to look at once this device's clients go from it to inUse. An island has a merge of its own, a
// store that goes to our servers is followed, and a device that takes the storage itself has moved what it may.
func (self *StorageStateRecord) noteStoreLeft(left storageStateStoreRef, inUse storageStateStoreRef, thisId Id, now time.Time) {
	same := func(held storageStateStoreLeft) bool {
		return storageSameStore(StorageStoreRef(held.Store), StorageStoreRef(inUse))
	}
	self.StoresLeft = slices.DeleteFunc(self.StoresLeft, same)
	if !left.valid() || left.Mode == StorageModeIsland || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId == thisId ||
		left.HolderId != nil && *left.HolderId == thisId {
		return
	}
	self.StoresLeft = slices.DeleteFunc(self.StoresLeft, func(held storageStateStoreLeft) bool {
		return storageSameStore(StorageStoreRef(held.Store), StorageStoreRef(left))
	})
	self.StoresLeft = append(self.StoresLeft, storageStateStoreLeft{Store: *left.clone(), LeftMs: now.UnixMilli()})
	if over := len(self.StoresLeft) - storageStoresLeftMaxCount; 0 < over {
		self.StoresLeft = slices.Delete(self.StoresLeft, 0, over)
	}
}
