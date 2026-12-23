//go:build !sidecar_http && !ios_extension

// The two sides of a held store's format 2 (storage_format2.go) on the legs that hold or dial one: the person's act on
// the holder, and what this device knows of the store it uses.

package sidecar

import (
	"context"
)

// The refusals of storage.format2. None names an id or a path (I-13).
const (
	storageRefusedFormat2Hosted    = "a hosted network's storage format is URnetwork's to turn on: there is nothing to set here"
	storageRefusedFormat2NotHolder = "only the device that holds the store turns its format 2 on"
)

// An engine whose jobs follow the purge's turn-on in an open store: evs's local host queues the pass that deletes what
// observing kept, as `sidecarctl evs purge-turn-on` does for the hosted one. An engine without it runs that pass at the
// store's next open.
type StorageFormat2Engine interface {
	PurgeTurnedOn(ctx context.Context) error
}

// Turns storage format 2 on or off in the store this device holds, with the deletions it runs, kept in storage.state and
// in force at once. The person who holds the store is its operator, so it is their confirmed act alone: origin must be
// SidecarActConfirmed. ErrStorageChoice for a deletion with format 2 off. Refused, as a *StorageRefusalError, on a hosted
// network and on a device that does not hold the store, but for off while the store it held is still open here, as a
// move away from it runs: a deletion can always be stopped. Off stops new format-2 pushes and every deletion; what is
// written stays readable, since nothing lowers a repo's format.
func (self *Sidecar) SetStorageFormat2(ctx context.Context, format2 StorageFormat2, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActRefused
	}
	if !format2.On && (format2.Purge || format2.Drop) {
		return ErrStorageChoice
	}
	storage := self.storageComponent()
	network, open := false, false
	if storage != nil {
		network, open = storage.openKind()
	}
	state := self.StorageStatus()
	switch {
	case open && !format2.On:
	case state.Mode == string(StorageModeHosted):
		return &StorageRefusalError{Code: StorageRefusalRefused, Message: storageRefusedFormat2Hosted}
	case !state.HolderThis:
		return &StorageRefusalError{Code: StorageRefusalNotDriver, Message: storageRefusedFormat2NotHolder}
	default:
		network = state.Mode == string(StorageModeNetwork)
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.Format2 = &format2
		record.Format2Network = network
	}); err != nil {
		return err
	}
	if storage != nil {
		if err := storage.syncFormat2(ctx); err != nil {
			return err
		}
	}
	self.StorageChanged()
	return nil
}

// Whether a store is open here, and whether it is the network's, else this device's island.
func (self *storageComponent) openKind() (network bool, open bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.network, self.service != nil
}

// Brings the open store's format 2 to the person's choice as storage.state has it now: after each act of theirs, and as
// a store opens, which read the choice before it opened. The last to run reads the newest choice, so an act that meets
// another, or an opening, leaves no store on an older one.
func (self *storageComponent) syncFormat2(ctx context.Context) error {
	self.format2Lock.Lock()
	defer self.format2Lock.Unlock()
	self.stateLock.Lock()
	service, network := self.service, self.network
	self.stateLock.Unlock()
	if service == nil {
		return nil
	}
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return err
	}
	return service.SetFormat2(ctx, record.format2(self.sidecar.storageSettings(), network))
}

// What this device knows of format 2 in the held store its clients use: its own choice where it holds the store, else
// what the holder's newest answer said. known is false until the holder answered this process.
func (self *Sidecar) heldStoreFormat2() (format2 StorageFormat2, known bool) {
	if storage := self.storageComponent(); storage != nil {
		if service := storage.Service(); service != nil && self.storeInUseOwn() {
			return service.Format2(), true
		}
	}
	if remote := self.storageRemoteInUse(); remote != nil {
		return remote.format2()
	}
	return StorageFormat2{}, false
}

// Whether the store this device's clients use now is one it holds itself.
func (self *Sidecar) storeInUseOwn() bool {
	identity := self.currentIdentity()
	inUse := self.storeRefInUse()
	return identity != nil && inUse.HolderId != nil && *inUse.HolderId == identity.SidecarId
}
