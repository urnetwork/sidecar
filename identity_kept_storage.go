//go:build !ios_extension

// What a person can do with storage that KeptStorage lists, by its Key (owner decision 1245): see what is in it, and delete
// it for good. One that a sign-out left can't be read any more and goes as it stands. An old device's can be, so a delete
// reads it first and refuses while anybody else uses it, or while it can't tell; and since nothing could use the old device
// without it, its keys go with it (identity_start_over_kept.go).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

var (
	// Another device or person uses the old device's storage.
	ErrSidecarKeptStorageShared = errors.New("others use this storage, so it stays; nothing was deleted")
	// Who uses the old device's storage, or what is in it, can't be read now.
	ErrSidecarKeptStorageUnread = errors.New("this device can't read this storage now, so it stays; nothing was deleted")
)

// Reads what the store at placeId's place holds and who uses it: none where nothing is there. The device in place uses
// another one. Nil on a leg that can hold none.
var sidecarStorageAt func(ctx context.Context, sidecar *Sidecar, networkId Id, placeId Id) (*SidecarLogoutStorage, error)

// What is in the storage KeptStorage lists as key, to show before its person decides, and who else uses it. State is
// unknown for one that a sign-out left. ErrSidecarNoKeptStorage where none of that key is kept, ErrSidecarNoIdentity from
// another network's Sidecar, and ErrSidecarKeptStorageUnread where it can't be read now.
func (self *Sidecar) KeptStorageContents(ctx context.Context, key string) (*SidecarLogoutStorage, error) {
	kept, err := self.keptStorageOf(key)
	if err != nil {
		return nil, err
	}
	if kept.Reason != SidecarKeptStorageStartOver {
		return &SidecarLogoutStorage{State: SidecarLogoutStorageUnknown, StoreByteCount: kept.ByteCount}, nil
	}
	held, _, err := self.readOldStorage(ctx, kept)
	return held, err
}

// Deletes the storage KeptStorage lists as key, for good: the person's own act, never an agent's. ErrSidecarActMode without
// their confirmation, ErrSidecarNoKeptStorage where none of that key is kept, and for an old device's also
// ErrSidecarKeptStorageShared, ErrSidecarKeptStorageUnread and ErrSidecarNoIdentity from another network's Sidecar. One that
// is cut short goes on at the next start.
func (self *Sidecar) DeleteKeptStorageByKey(ctx context.Context, key string, origin SidecarActOrigin, harnessAncestor bool) error {
	if origin != SidecarActConfirmed || harnessAncestor {
		return ErrSidecarActMode
	}
	kept, err := self.keptStorageOf(key)
	if err != nil {
		return err
	}
	if kept.Reason != SidecarKeptStorageStartOver {
		return self.DeleteKeptStorage(ctx, kept.NetworkId, origin, harnessAncestor)
	}
	held, placeId, err := self.readOldStorage(ctx, kept)
	if err != nil {
		return err
	}
	switch held.State {
	case SidecarLogoutStorageNone, SidecarLogoutStorageOwn:
	case SidecarLogoutStorageShared:
		return ErrSidecarKeptStorageShared
	default:
		return ErrSidecarKeptStorageUnread
	}
	document := self.instance.currentDocument()
	if document == nil {
		// what this device recorded can't be read any more: a write of it failed meanwhile
		return ErrSidecarKeptStorageUnread
	}
	// two old devices may have gone on in one storage, which goes with the last of them
	for _, oldSidecarId := range document.keptDevicesAt(kept.NetworkId, placeId) {
		if err := self.removeKeptDevice(kept.NetworkId, oldSidecarId); err != nil {
			return err
		}
	}
	return nil
}

// The kept storage with this key.
func (self *Sidecar) keptStorageOf(key string) (SidecarKeptStorage, error) {
	if self.instance == nil {
		return SidecarKeptStorage{}, ErrSidecarClosed
	}
	kept := self.instance.KeptStorage()
	i := slices.IndexFunc(kept, func(storage SidecarKeptStorage) bool { return storage.Key == key })
	if i < 0 {
		return SidecarKeptStorage{}, ErrSidecarNoKeptStorage
	}
	return kept[i], nil
}

// An old device's storage by its own log, and its place.
func (self *Sidecar) readOldStorage(ctx context.Context, kept SidecarKeptStorage) (*SidecarLogoutStorage, Id, error) {
	if networkId := self.enrolledNetworkId(); networkId == nil || *networkId != kept.NetworkId {
		return nil, Id{}, ErrSidecarNoIdentity
	}
	document := self.instance.currentDocument()
	if document == nil {
		return nil, Id{}, ErrSidecarKeptStorageUnread
	}
	i := document.retainedDeviceIndex(kept.NetworkId, kept.OldSidecarId)
	if i < 0 {
		return nil, Id{}, ErrSidecarNoKeptStorage
	}
	placeId := document.RetainedNetworks[i].Record.StorePlaceId
	if sidecarStorageAt == nil {
		return nil, Id{}, ErrSidecarKeptStorageUnread
	}
	held, err := sidecarStorageAt(ctx, self, kept.NetworkId, placeId)
	switch {
	case ctx.Err() != nil:
		return nil, Id{}, ctx.Err()
	case err != nil:
		return nil, Id{}, fmt.Errorf("%w: %w", ErrSidecarKeptStorageUnread, err)
	}
	return held, placeId, nil
}

// The devices kept of networkId whose storage is at placeId's place, oldest first, without those being removed.
func (self *sidecarStateDocument) keptDevicesAt(networkId Id, placeId Id) []Id {
	oldSidecarIds := []Id{}
	for _, retained := range self.RetainedNetworks {
		if retained.NetworkId == networkId && retained.Record.StorePlaceId == placeId && !retained.Removing {
			oldSidecarIds = append(oldSidecarIds, retained.OldSidecarId)
		}
	}
	return oldSidecarIds
}
