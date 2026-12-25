//go:build !sidecar_http && !ios_extension

// Which place under store/ this device's storage has after a start over (owner decision 1245), or after a sign-out that left
// a storage here (1187). The old device's storage stays there with its log:
//
//	stays      another device stands in that log: it still uses the storage, and it can let the new device in, so this
//	           one goes on there. So does a storage whose log knows this device already, and one that never began. A
//	           restore alone that stopped there goes on or is given up by this device, and one that waits locked for
//	           another device takes this one by the 12 words (storage_recover_alone_act.go)
//	own place  nobody stands in it but devices that a start over keeps here, or whose keys the sign-out took, or it
//	           doesn't read: no one could ever let the new device in. It starts a storage of its own beside the old
//	           one, which it neither serves nor writes, and which KeptStorage lists until the person deletes it
//
// A device that came back at a take-back goes on in its own storage, and the one its person set aside for it keeps its own.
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
	oldIds, lost := document.retainedDeviceIds(networkId), document.lostDevices(networkId)
	left := document.leftStoresIndex(networkId)
	placeId, looks := Id{}, true
	switch {
	case slices.Contains(oldIds, record.SidecarId):
		return record.StorePlaceId, nil
	case 0 < len(lost):
		// what the newest old device used last
		placeId = lost[len(lost)-1].Record.StorePlaceId
	case document.setsAsideAt(networkId, record.StorePlaceId):
		// this device came back without a storage of its own, and the one here is that of the device it was set aside for
		looks = false
	case 0 <= left:
		placeId, oldIds = document.LeftStores[left].StorePlaceId, document.LeftStores[left].SidecarIds
	default:
		return record.StorePlaceId, nil
	}
	joins := false
	if looks {
		var err error
		if joins, err = self.canJoinStoreAt(ctx, networkId, placeId, record.SidecarId, oldIds); err != nil {
			return Id{}, err
		}
	}
	if !joins {
		placeId = record.SidecarId
	}
	if placeId == record.StorePlaceId && left < 0 {
		return placeId, nil
	}
	if err := self.sidecar.instance.setStorePlace(networkId, record.SidecarId, placeId); err != nil {
		return Id{}, err
	}
	return placeId, nil
}

// Whether the store at placeId's place is one that sidecarId is in or can be let into, or that never began. An error only
// where another opening may answer otherwise.
func (self *storageComponent) canJoinStoreAt(ctx context.Context, networkId Id, placeId Id, sidecarId Id, oldIds []Id) (bool, error) {
	names, err := self.heldStoreNames(networkId)
	if err != nil {
		return false, err
	}
	if !slices.Contains(names, storePlaceName(networkId, placeId)) {
		return true, nil
	}
	service, err := self.openStoreToRead(networkId, placeId)
	switch {
	case errors.Is(err, ErrStorageHeld):
		return false, err
	case errors.Is(err, errStorageRecoveryAloneUnfinished):
		// a restore stopped there, and nobody used the store before it
		return true, nil
	case err != nil:
		self.sidecar.log.Warningf("[storage]the old device's store doesn't open, so this device starts its own: %s", err)
		return false, nil
	}
	if service.alone.isOn() {
		return true, service.Close()
	}
	state, err := service.ConfigSequencer().State(ctx, networkId)
	if err := errors.Join(ctx.Err(), service.Close()); err != nil {
		return false, err
	}
	if err != nil {
		self.sidecar.log.Warningf("[storage]the old device's store doesn't read, so this device starts its own: %s", err)
		return false, nil
	}
	return storeTakesDevice(state, sidecarId, oldIds), nil
}

// Whether sidecarId can go on in the store whose log stands at state, nil for one that never began: it is in it, or a
// person's device other than oldIds' is and can let it in. A cloud computer or a server lets nobody in.
func storeTakesDevice(state *ConfigState, sidecarId Id, oldIds []Id) bool {
	if state == nil || slices.Contains(state.SidecarIds(), sidecarId) {
		return true
	}
	return slices.ContainsFunc(storageLogoutOthers(state, oldIds), func(other SidecarLogoutOther) bool {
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
		if left := document.leftStoresIndex(networkId); 0 <= left && document.LeftStores[left].StorePlaceId == placeId {
			// what a sign-out left is this device's again
			document.dropLeftStores(networkId)
		}
		return nil
	})
}
