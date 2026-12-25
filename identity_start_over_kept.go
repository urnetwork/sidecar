//go:build !ios_extension

// The removal of one device that is kept beside the one in place, by its person (owner decision 1245). Its receipt says so
// first, so nothing brings it back any more, and a removal cut short goes on at the next start: its files, with its keys
// among them, then its storage, then the receipt. A storage that another device here uses too stays.

package sidecar

import (
	"errors"
	"slices"
)

// Removes the device oldSidecarId that is kept in networkId beside the one in place, its keys and its storage, for good.
// The caller has the person's confirmation. ErrSidecarStartOverNothingKept where none of that id is kept here, and
// ErrSidecarStartOverPending while the network waits for a new device, when this one is all there is of it. An error past
// the receipt's mark leaves the rest to the next start; the device can't come back by then.
func (self *Sidecar) removeKeptDevice(networkId Id, oldSidecarId Id) error {
	if self.instance == nil {
		return ErrSidecarClosed
	}
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	if err := self.instance.markKeptRemoval(networkId, oldSidecarId); err != nil {
		return err
	}
	return self.instance.finishKeptRemovals(self.removeStoreAt)
}

// Says in the receipt that its person had the device removed.
func (self *SidecarInstance) markKeptRemoval(networkId Id, oldSidecarId Id) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	// a store that didn't open yet has said nothing of whose storage the new device goes on in
	if err := self.stateError(); err != nil {
		return err
	}
	if err := self.finishStartOverReturnWithLock(networkId); err != nil {
		return err
	}
	return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		i := document.retainedDeviceIndex(networkId, oldSidecarId)
		if i < 0 {
			return ErrSidecarStartOverNothingKept
		}
		if !document.recordsNetwork(networkId) {
			return ErrSidecarStartOverPending
		}
		if record, _ := document.networkRecord(networkId); record.SidecarId == oldSidecarId {
			// a start over that stopped halfway: the device is still the one in place
			return ErrSidecarStartOverPending
		}
		document.RetainedNetworks[i].Removing = true
		return nil
	})
}

// Goes on with each removal that a kill or a failure cut short, as the instance opens or a host brings its own file system:
// elsewhere is the host's removal of a store that is outside the instance's directory, nil for none.
func (self *SidecarInstance) resumeKeptRemovals(elsewhere func(networkId Id, placeId Id) error) {
	if elsewhere == nil {
		elsewhere = self.removeStoreAt
	}
	if err := self.finishKeptRemovals(elsewhere); err != nil {
		self.log.Warningf("[identity]a kept device that was removed is not all gone yet: %s", err)
	}
}

// Finishes the removals that receipts name, each step one that may run again. One whose storage only the host's Sidecar
// reaches keeps its receipt until that one goes on with it.
func (self *SidecarInstance) finishKeptRemovals(removeStoreAt func(networkId Id, placeId Id) error) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	document := self.currentDocument()
	if document == nil {
		return nil
	}
	var failed error
	for _, retained := range document.RetainedNetworks {
		if !retained.Removing {
			continue
		}
		err := self.finishKeptRemovalWithLock(retained, removeStoreAt)
		if err != nil && !errors.Is(err, ErrSidecarStorageElsewhere) {
			failed = errors.Join(failed, err)
		}
	}
	return failed
}

// Removes what was kept for an old device: its keys first, then its store unless another uses the place.
func (self *SidecarInstance) finishKeptRemovalWithLock(removed sidecarRetainedNetwork, removeStoreAt func(networkId Id, placeId Id) error) error {
	same := func(retained sidecarRetainedNetwork) bool {
		return retained.NetworkId == removed.NetworkId && retained.OldSidecarId == removed.OldSidecarId
	}
	// the keys first: whatever a kill leaves of the rest, nothing here opens it
	if err := self.removeRetainedTreesWithLock(same); err != nil {
		return err
	}
	if !self.currentDocument().placeOfAnother(removed) {
		if err := removeStoreAt(removed.NetworkId, removed.Record.StorePlaceId); err != nil {
			return err
		}
	}
	if err := self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.RetainedNetworks = slices.DeleteFunc(document.RetainedNetworks, same)
		return nil
	}); err != nil {
		return err
	}
	if self.state.Value() == SidecarInstanceOpen {
		self.forgetLostUnlocksWithLock()
	}
	return nil
}

// Whether the place of removed's storage is another device's here too: the one's in place, or one's that is kept.
func (self *sidecarStateDocument) placeOfAnother(removed sidecarRetainedNetwork) bool {
	placeId := removed.Record.StorePlaceId
	record, recorded := self.networkRecord(removed.NetworkId)
	return recorded && record.StorePlaceId == placeId || slices.ContainsFunc(self.RetainedNetworks, func(retained sidecarRetainedNetwork) bool {
		return retained.NetworkId == removed.NetworkId && retained.OldSidecarId != removed.OldSidecarId && !retained.Removing &&
			retained.Record.StorePlaceId == placeId
	})
}
