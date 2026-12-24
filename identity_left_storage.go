//go:build !ios_extension

// Storage that doesn't go with its network's erase (identity_erase.go; owner decision 1187). Under the instance's own
// directory a network's stores go with everything else of it, by the same mark and the same finish at the next start.
// Two kinds don't, and the write that sets the mark names each:
//
//	kept       nobody could read who uses them, and the person signed out all the same: they stay, whatever else goes.
//	           The next sign-in to that network here finds them, and only the person deletes them, by an act of its own
//	elsewhere  they are on a file system that only the host's settings reach, as a browser's. The Sidecar that ends the
//	           network removes them once it has closed the store. Cut short, the next Sidecar there does as it starts,
//	           since an instance opens before it knows that file system

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// No storage is kept here for the network named, or this device is in that network again.
var ErrSidecarNoKeptStorage = errors.New("no storage that a sign-out left is kept on this device for that network; nothing was deleted")

// The storage named is on a file system that only the host's Sidecar reaches. Nothing was removed.
var ErrSidecarStorageElsewhere = errors.New("this storage is kept outside the instance's directory, so only a running Sidecar of its host can remove it")

// Storage a sign-out left on this device because it couldn't be read.
type SidecarKeptStorage struct {
	NetworkId Id `json:"network_id"`
	// When this device signed out.
	KeptAtMs int64 `json:"kept_at_ms"`
	// What its files take, counted without opening it. Zero where this device can't tell, as in a browser.
	ByteCount int64 `json:"byte_count"`
}

// Removes the stores that sidecar's host keeps outside the instance's directory for networkId, once none is open, and nil
// from a host that keeps them under it.
var sidecarStoresElsewhere func(sidecar *Sidecar) func(networkId Id) error

// As sidecarStoresElsewhere, for the one store at a place (storePlaceName).
var sidecarStoreAtElsewhere func(sidecar *Sidecar) func(networkId Id, placeId Id) error

// Removes the store that this device keeps of networkId at placeId's place, durably, and nil where nothing is left. Only for
// one that no component has open. On a host that keeps its stores outside the instance's directory the instance alone can't:
// ErrSidecarStorageElsewhere from it, and the Sidecar's own answers there.
func (self *Sidecar) removeStoreAt(networkId Id, placeId Id) error {
	if sidecarStoreAtElsewhere != nil {
		if remove := sidecarStoreAtElsewhere(self); remove != nil {
			return remove(networkId, placeId)
		}
	}
	return self.instance.removeStoreAt(networkId, placeId)
}

// See Sidecar.removeStoreAt. Takes no lock of the instance's.
func (self *SidecarInstance) removeStoreAt(networkId Id, placeId Id) error {
	backend, ok := self.backend.(sidecarEraseBackend)
	if !ok {
		return ErrSidecarStorageElsewhere
	}
	return backend.eraseNetworkStoreAt(networkId, placeId)
}

func (self *Sidecar) storesElsewhere() func(networkId Id) error {
	if sidecarStoresElsewhere == nil {
		return nil
	}
	return sidecarStoresElsewhere(self)
}

// The storage that sign-outs left on this device, for networks it is in no more.
func (self *SidecarInstance) KeptStorage() []SidecarKeptStorage {
	kept := []SidecarKeptStorage{}
	document := self.currentDocument()
	if document == nil {
		return kept
	}
	for _, left := range document.LeftStores {
		if left.Kept && !document.recordsNetwork(left.NetworkId) {
			storage := SidecarKeptStorage{NetworkId: left.NetworkId, KeptAtMs: left.LeftAtMillis}
			if backend, ok := self.backend.(sidecarEraseBackend); ok && !left.Elsewhere {
				storage.ByteCount = backend.networkStoresByteCount(left.NetworkId)
			}
			kept = append(kept, storage)
		}
	}
	return kept
}

// See SidecarInstance.KeptStorage. None on a Sidecar without an instance.
func (self *Sidecar) KeptStorage() []SidecarKeptStorage {
	if self.instance == nil {
		return []SidecarKeptStorage{}
	}
	return self.instance.KeptStorage()
}

// Deletes the storage that a sign-out left here for networkId, for good: the person's own act, never an agent's. Other
// devices of that network may still need it. ErrSidecarNoKeptStorage where none is kept, or this device is in the network
// again; ErrSidecarActMode without the person's confirmation. One that fails goes on at the next start.
func (self *Sidecar) DeleteKeptStorage(ctx context.Context, networkId Id, origin SidecarActOrigin, harnessAncestor bool) error {
	if origin != SidecarActConfirmed || harnessAncestor {
		return ErrSidecarActMode
	}
	if self.instance == nil {
		return ErrSidecarClosed
	}
	// no enrollment of this Sidecar opens the store meanwhile
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	self.instance.operationLock.Lock()
	defer self.instance.operationLock.Unlock()
	left := sidecarLeftStores{}
	if err := self.instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
		i := document.leftStoresIndex(networkId)
		if i < 0 || !document.LeftStores[i].Kept || document.recordsNetwork(networkId) {
			return ErrSidecarNoKeptStorage
		}
		document.LeftStores[i].Kept = false
		left = document.LeftStores[i]
		return nil
	}); err != nil {
		return err
	}
	return self.instance.removeLeftStoresWithLock(left, self.storesElsewhere())
}

// Says what becomes of networkId's stores, over what an earlier sign-out said: they stay (keep), they are on a file system
// of the host's own (elsewhere), or, with neither, they go with everything else.
func (self *sidecarStateDocument) leaveStores(networkId Id, keep bool, elsewhere bool, now time.Time) {
	self.dropLeftStores(networkId)
	if keep || elsewhere {
		self.LeftStores = append(self.LeftStores, sidecarLeftStores{
			NetworkId: networkId, Kept: keep, Elsewhere: elsewhere, LeftAtMillis: now.UnixMilli(),
		})
	}
}

// Whether networkId's stores stay through its erase.
func (self *SidecarInstance) keepsStores(networkId Id) bool {
	document := self.currentDocument()
	i := document.leftStoresIndex(networkId)
	return 0 <= i && document.LeftStores[i].Kept
}

// Removes the stores that left names unless they are kept, and takes the word back. elsewhere is the host's removal of
// the ones outside the instance's directory; without it those wait.
func (self *SidecarInstance) removeLeftStoresWithLock(left sidecarLeftStores, elsewhere func(networkId Id) error) error {
	if left.Kept || left.Elsewhere && elsewhere == nil {
		return nil
	}
	if left.Elsewhere {
		if err := elsewhere(left.NetworkId); err != nil {
			return err
		}
	} else if backend, ok := self.backend.(sidecarEraseBackend); ok {
		if err := backend.eraseNetworkStores(left.NetworkId); err != nil {
			return err
		}
	}
	return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.dropLeftStores(left.NetworkId)
		return nil
	})
}

// Goes on, as the instance opens or a host brings its own file system, with each removal a kill or a failure cut short. A
// network this device is in keeps its stores, and so does one that waits for its new device after a start over: a note on
// either is from before.
func (self *SidecarInstance) resumeLeftStores(elsewhere func(networkId Id) error) {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	document := self.currentDocument()
	if document == nil {
		return
	}
	for _, left := range slices.Clone(document.LeftStores) {
		if document.recordsNetwork(left.NetworkId) || document.awaitsNewDevice(left.NetworkId) && !document.erasesNetwork(left.NetworkId) {
			continue
		}
		if err := self.removeLeftStoresWithLock(left, elsewhere); err != nil {
			self.log.Warningf("[identity]storage of a network that ended here is not all gone yet: %s", err)
		}
	}
}
