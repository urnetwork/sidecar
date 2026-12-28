//go:build !sidecar_http && !ios_extension

// Two copies of one storage don't both take the lost holder's place, though two Owners press at the same moment, each on
// another copy: it would leave the network two storages, each with a log that names its own device.
//
//	served   a device that lists the network's log, serves it and is named by it has taken it over already. The asking device
//	         looks before its person signs, and the copy's device before its log takes anything
//	asked    the copy's device then asks each other device that is named for a copy, or had the storage before
//	         (storage_take_left.go). It kept its own yes before (storage.copies),
//	         so of two that ask, at least one hears of the other. One that is past this step goes first, and of two that
//	         aren't the one whose yes has the smaller id
//	again    a yes can come to another copy after this one asked it, and be past the question before this one said that it is.
//	         So once this device's record says so, and before its log takes anything, it asks once more, and there the smaller id
//	         goes first however far each is. One with the larger id that is past this second question can't be there: it was past
//	         the first one before this device's yes came, so the first question met it
//
// A device that answers neither the listing nor the question can't be heard of: of two copies that don't reach each other, each
// with an Owner beside it, both take over, as nothing between them could say so.

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"sync"
)

// The devices but sidecarId that list the log of inUse, serve it and are named by it, one after another until visit answers
// false. The holder of inUse is none of them.
func (self *Sidecar) visitStoresTakenOver(
	ctx context.Context, networkId Id, sidecarId Id, inUse StorageStoreRef, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings,
	visit func(holderId Id, verified *storageJoinVerified) bool,
) error {
	readCtx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	defer cancel()
	listing, release, err := self.storageJoinListedApart(readCtx, networkId, sidecarId)
	if err != nil {
		return err
	}
	defer release()
	for holderId, listed := range listing.entries {
		if holderId == *inUse.HolderId || holderId == sidecarId || !bytes.Equal(listed.genesis[:], inUse.GenesisSha256) {
			continue
		}
		entry, err := listed.listener()
		if err != nil || entry.AppMode != SocketStoreAppModeNetwork {
			continue
		}
		verified, err := self.storageJoinRead(readCtx, networkId, entry, settings, device)
		if err != nil {
			if ctx.Err() == nil {
				self.log.Infof("[storage]a device that serves the network's storage in a silent one's place was not read: %s", err)
			}
			continue
		}
		if indexer, named := verified.state.StoreIndexer(); !named || indexer.SidecarId != holderId {
			continue
		}
		if !visit(holderId, verified) {
			return nil
		}
	}
	return nil
}

// Whether another device than its holder serves the network's storage in use, inUse, by now.
func (self *Sidecar) storageTakenOverBy(ctx context.Context, inUse StorageStoreRef) (bool, error) {
	identity, networkId := self.currentIdentity(), self.enrolledNetworkId()
	if identity == nil || networkId == nil {
		return false, ErrSidecarNoIdentity
	}
	settings, device := self.storageJoinSettings()
	taken := false
	err := self.visitStoresTakenOver(ctx, *networkId, identity.SidecarId, inUse, settings, device, func(Id, *storageJoinVerified) bool {
		taken = true
		return false
	})
	return taken, err
}

// Refuses take where another copy took the same log over, or is to do it before this one. again is the second question. Any
// other error is no answer yet.
func (self *Sidecar) checkStorageTakeAlone(ctx context.Context, take *storageTake, again bool) error {
	inUse, network := self.storageCopiesOf()
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	switch {
	case err != nil:
		return err
	case identity == nil:
		return ErrSidecarNoIdentity
	case !network || !bytes.Equal(inUse.GenesisSha256, take.Ask.GenesisSha256) || *inUse.HolderId != take.Ask.HolderId:
		// this device went over to another one since
		return errStorageTakenAlready
	}
	taken, err := self.storageTakenOverBy(ctx, inUse)
	if err != nil {
		return err
	}
	if taken {
		return errStorageTakenAlready
	}
	designated := self.storageTakeRivals(state, inUse)
	group, firstLock, first := sync.WaitGroup{}, sync.Mutex{}, false
	turns := make(chan struct{}, storageCopyAskCount)
	for _, sidecarId := range slices.DeleteFunc(designated, func(sidecarId Id) bool { return sidecarId == identity.SidecarId }) {
		group.Add(1)
		go func() {
			defer group.Done()
			turns <- struct{}{}
			defer func() { <-turns }()
			answer, err := self.askStorageCopy(ctx, sidecarId, &storageCopyAsk{Ask: storageCopyAskPart})
			if err != nil || answer.TakeOverId == nil || !bytes.Equal(answer.GenesisSha256, take.Ask.GenesisSha256) {
				return
			}
			if answer.TakeOverAlone && !again || answer.TakeOverId.Cmp(take.Ask.TakeOverId) < 0 {
				firstLock.Lock()
				defer firstLock.Unlock()
				first = true
			}
		}()
	}
	group.Wait()
	if first {
		// that one may be refused too, so nobody is told that it took over
		return errStorageTakeSecond
	}
	return ctx.Err()
}

// The devices that could take the place of inUse's holder: those that are named for a copy, and those that had the storage
// before, as far as this device knows them. One that never saw a move asks the first ones alone, and hears of the others as
// they serve the log.
func (self *Sidecar) storageTakeRivals(state *ConfigState, inUse StorageStoreRef) []Id {
	rivals, _ := self.storageCopyDevices(state)
	add := func(sidecarId Id) {
		if sidecarId != *inUse.HolderId && !slices.Contains(rivals, sidecarId) && state.OwnersConsentedDevice(sidecarId, self.clock.Now()) {
			rivals = append(rivals, sidecarId)
		}
	}
	if record, err := self.storageStateRecord(); err == nil {
		for _, left := range record.StoresLeft {
			if left.Store.HolderId != nil && bytes.Equal(left.Store.GenesisSha256, inUse.GenesisSha256) {
				add(*left.Store.HolderId)
			}
		}
	}
	if record, err := self.storageCopiesRecord(); err == nil {
		for key, heard := range record.Heard {
			if sidecarId, err := ParseId(key); err == nil && heard.Answer.left() {
				add(sidecarId)
			}
		}
	}
	return rivals
}
