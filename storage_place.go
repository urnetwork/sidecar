//go:build !sidecar_http && !ios_extension

// Which place under store/ this device's storage has after a start over (owner decision 1245). The old device's storage
// stays there with its log, which names nobody whose keys are still here:
//
//	stays      another device stands in that log: it still uses the storage, and it can let the new device in, so this
//	           one goes on there. So does a storage whose log knows this device already, and one that never began
//	own place  nobody but devices that a start over keeps here stands in it, or it doesn't read: no one could ever let
//	           the new device in. It starts a storage of its own beside the old one, which it neither opens nor writes
//
// The choice is made as the store opens and written to the network's record before that, so a kill between the two asks
// again and answers the same. A process that holds no store, as a login beside a daemon, chooses nothing.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// Where networkId's storage of this device is, by its record.
func (self *storageComponent) storePlaceId(networkId Id) Id {
	if self.sidecar.instance == nil {
		return Id{}
	}
	record, _ := self.sidecar.networkRecordOf(networkId)
	return record.StorePlaceId
}

// The place to open networkId's store at, chosen first where a start over left another device's storage there. The network
// store is its holder's, and every device of the network stands in its log.
func (self *storageComponent) openingPlace(ctx context.Context, networkId Id, network bool) (Id, error) {
	if self.sidecar.instance == nil {
		return Id{}, nil
	}
	document := self.sidecar.instance.currentDocument()
	record, recorded := self.sidecar.networkRecordOf(networkId)
	if document == nil || !recorded || network || record.StorePlaceId != (Id{}) {
		return record.StorePlaceId, nil
	}
	keptIds := document.retainedDeviceIds(networkId)
	if len(keptIds) == 0 || slices.Contains(keptIds, record.SidecarId) {
		return record.StorePlaceId, nil
	}
	// what the newest old device used last
	placeId := document.RetainedNetworks[document.retainedDeviceIndex(networkId, keptIds[len(keptIds)-1])].Record.StorePlaceId
	joins, err := self.canJoinStoreAt(ctx, networkId, placeId, record.SidecarId, keptIds)
	if err != nil {
		return Id{}, err
	}
	if !joins {
		placeId = record.SidecarId
	}
	if placeId == record.StorePlaceId {
		return placeId, nil
	}
	if err := self.sidecar.instance.setStorePlace(networkId, record.SidecarId, placeId); err != nil {
		return Id{}, err
	}
	return placeId, nil
}

// Whether the store at placeId's place is one that sidecarId is in or can be let into, or that never began. An error only
// where another opening may answer otherwise.
func (self *storageComponent) canJoinStoreAt(ctx context.Context, networkId Id, placeId Id, sidecarId Id, keptIds []Id) (bool, error) {
	names, err := self.heldStoreNames(networkId)
	if err != nil {
		return false, err
	}
	if !slices.Contains(names, storePlaceName(networkId, placeId)) {
		return true, nil
	}
	service, err := self.openStoreToRead(networkId, placeId)
	if errors.Is(err, ErrStorageHeld) {
		return false, err
	}
	if err != nil {
		self.sidecar.log.Warningf("[storage]the old device's store doesn't open, so this device starts its own: %s", err)
		return false, nil
	}
	state, err := service.ConfigSequencer().State(ctx, networkId)
	if err := errors.Join(ctx.Err(), service.Close()); err != nil {
		return false, err
	}
	if err != nil {
		self.sidecar.log.Warningf("[storage]the old device's store doesn't read, so this device starts its own: %s", err)
		return false, nil
	}
	return storeTakesDevice(state, sidecarId, keptIds), nil
}

// Whether sidecarId can go on in the store whose log stands at state, nil for one that never began: it is in it, or a
// person's device other than keptIds' is and can let it in. A cloud computer or a server lets nobody in.
func storeTakesDevice(state *ConfigState, sidecarId Id, keptIds []Id) bool {
	if state == nil || slices.Contains(state.SidecarIds(), sidecarId) {
		return true
	}
	return slices.ContainsFunc(storageLogoutOthers(state, keptIds), func(other SidecarLogoutOther) bool {
		return other.SidecarId != (Id{}) && other.MemberId != (Id{})
	})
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
		return nil
	})
}
