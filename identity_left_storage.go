//go:build !ios_extension

// Storage that doesn't go with its network's erase (identity_erase.go; owner decision 1187). Under the instance's own
// directory a network's stores go with everything else of it, by the same mark and the same finish at the next start.
// Two kinds don't, and sidecar.json names each before that mark:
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
)

// No storage is kept here for the network named, or this device is in that network again.
var ErrSidecarNoKeptStorage = errors.New("no storage that a sign-out left is kept on this device for that network; nothing was deleted")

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

// Names networkId's stores as ones that stay, or that are elsewhere, over what an earlier sign-out said; neither takes
// that back.
func (self *SidecarInstance) leaveStores(networkId Id, keep bool, elsewhere bool) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	document := self.currentDocument()
	if document == nil {
		return ErrSidecarStoreFailed
	}
	names := networkId != (Id{}) && (keep || elsewhere)
	if !names && document.leftStoresIndex(networkId) < 0 {
		return nil
	}
	return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.dropLeftStores(networkId)
		if names {
			document.LeftStores = append(document.LeftStores, sidecarLeftStores{
				NetworkId: networkId, Kept: keep, Elsewhere: elsewhere, LeftAtMillis: self.now().UnixMilli(),
			})
		}
		return nil
	})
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
// network this device is still in keeps its stores: its sign-out never got as far as the mark.
func (self *SidecarInstance) resumeLeftStores(elsewhere func(networkId Id) error) {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	document := self.currentDocument()
	if document == nil {
		return
	}
	for _, left := range slices.Clone(document.LeftStores) {
		if document.recordsNetwork(left.NetworkId) {
			continue
		}
		if err := self.removeLeftStoresWithLock(left, elsewhere); err != nil {
			self.log.Warningf("[identity]storage of a network that ended here is not all gone yet: %s", err)
		}
	}
}
