//go:build !ios_extension

// The end of a network on this device once its account is deleted (owner decisions 1170, 1172): everything this instance
// keeps of it, the store this device holds included, is erased for good. A sign-out (identity_logout.go; owner decision
// 1187) ends its network here the same way from the mark on, once api has removed the client. It is another act: it takes
// a store only where nobody else uses it, and leaves one that can't be read.
//
//	who      a person's confirmed act, never an agent and never the server's word alone. The app that deleted the account
//	         erases once it has read the server's answer, with the network id that answer names. Another device learns of
//	         it from its own token's refusal (SidecarReasonNetworkDeleted), shows it, and erases only when the person
//	         says so there: whoever got into the account and deleted it must not reach the copies on every device
//	mark     first, in one write of sidecar.json, the network's record goes and erasing_networks names it, with the device
//	         this instance was in it, and left_stores says which of its stores don't go with it (identity_left_storage.go).
//	         From there no start opens the network again, and each start of the instance goes on with what is left. An
//	         enrollment that was cut off before its record left keys and no device: it is marked without one, and it has no
//	         sessions' folders, which only a recorded device makes
//	stop     the network's generation, the store this device serves and its open sessions end, and nothing of them writes
//	         again. The sessions' folders go here, what isn't saved in them included: workspaces.json says first that the
//	         person had this device's erased, and those of the old devices its start overs kept (state_workspaces.go; owner
//	         decision 1177)
//	files    each keychain.wrap first, the old devices' included, so what a kill leaves is ciphertext without its key; then
//	         everything a sign-out takes, the way it takes it (forgetNetworkWithLock), the old devices' folders before the
//	         live one; then the network's own directories outside net/, each by the network's exact id, so another network
//	         of the instance is never touched
//	unmark   last, once every directory is gone durably
//
// The folders a person chose to keep the network's files in are theirs, outside the instance's state, and stay.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// The network asked for is not the one this Sidecar holds. Nothing was erased.
var ErrSidecarEraseOtherNetwork = errors.New("this device holds another network than the deleted one; nothing was erased")

// A folder that a session of the network worked in couldn't be removed. Its path is nobody's to read in a log (I-13).
var errSessionFolderLeft = errors.New("the folder of a session here couldn't be removed")

// A backend that can erase the directories a network has outside net/, its stores among them unless keepStores is set,
// or the stores alone. One without it, as the memory backend and a browser's, keeps none there.
type sidecarEraseBackend interface {
	eraseNetworkDirectories(networkId Id, keepStores bool) error
	// but those at inUse's places
	eraseNetworkStores(networkId Id, inUse []Id) error
	// the one at placeId's place (storePlaceName), and nil where there is none
	eraseNetworkStoreAt(networkId Id, placeId Id) error
	// whether the one at placeId's place holds a byte, and an error where that can't be read
	hasNetworkStoreAt(networkId Id, placeId Id) (bool, error)
	// what the files of its stores take, those that can't be read left out
	networkStoresByteCount(networkId Id, inUse []Id) int64
	networkStoreByteCountAt(networkId Id, placeId Id) int64
	// when a file of its stores was written last, zero where there is none
	networkStoresChangedAt(networkId Id) time.Time
}

// Erases everything this device keeps of its network, whose account is deleted: BeginNetworkErase, then
// SidecarInstance.FinishNetworkErase, for a host that runs nothing else of the network. nil once all of it is gone.
func (self *Sidecar) EraseDeletedNetwork(ctx context.Context, deletedNetworkId Id, origin SidecarActOrigin, harnessAncestor bool) error {
	if err := self.BeginNetworkErase(ctx, deletedNetworkId, origin, harnessAncestor); err != nil {
		return err
	}
	return self.instance.FinishNetworkErase(deletedNetworkId)
}

// Marks this Sidecar's network for erasing and ends everything the Sidecar runs of it, keeping the instance's other
// networks running. The host then ends what it runs of the network itself, and calls FinishNetworkErase.
//
// deletedNetworkId is the network the server's answer to the account's deletion named, which the host has read, or this
// Sidecar's own while its state says SidecarReasonNetworkDeleted. A Sidecar in no network marks what an enrollment that
// was cut off, or a start-over waiting for its new device, left of it, and nothing left is nothing to do.
// ErrSidecarActMode without the person's confirmation, ErrSidecarEraseOtherNetwork for a network that this Sidecar isn't
// in while it is in another, or another Sidecar of the instance is in it: each changes nothing. ErrSidecarErasePending
// when the mark stands and the wait for the network's end was cut short.
func (self *Sidecar) BeginNetworkErase(ctx context.Context, deletedNetworkId Id, origin SidecarActOrigin, harnessAncestor bool) error {
	if origin != SidecarActConfirmed || harnessAncestor {
		return ErrSidecarActMode
	}
	if self.instance == nil {
		return ErrSidecarClosed
	}
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	networkId := self.enrolledNetworkId()
	if networkId != nil && *networkId != deletedNetworkId {
		return ErrSidecarEraseOtherNetwork
	}
	if networkId == nil {
		// storage an earlier sign-out left goes with the account too
		storesElsewhere := self.storesElsewhere()
		if err := self.instance.markNetworkEraseLeaving(deletedNetworkId, false, false, storesElsewhere != nil); err != nil {
			return err
		}
		if storesElsewhere != nil {
			self.instance.resumeLeftStores(storesElsewhere)
		}
		return nil
	}
	return self.endNetwork(ctx, deletedNetworkId, false)
}

// Marks networkId, which this Sidecar is in, for erasing, and ends everything the Sidecar runs of it: what a deleted
// account's erase and a sign-out have in common. Its stores go with it unless keepStores is set. Called with enrollLock
// held. ErrSidecarErasePending once the mark stands and the wait for the network's end was cut short; any other error
// comes before the mark.
func (self *Sidecar) endNetwork(ctx context.Context, networkId Id, keepStores bool) error {
	identity := self.Identity()
	storesElsewhere := self.storesElsewhere()
	if err := self.instance.markNetworkEraseLeaving(networkId, true, keepStores, storesElsewhere != nil); err != nil {
		return err
	}
	// before a session ends, since one that ends with no such word keeps what isn't saved in its folder
	if err := self.instance.eraseWorkspaces(networkId); err != nil {
		// FinishNetworkErase says it again, and the folders go at the next start
		self.log.Warningf("[identity]the sessions' folders of a network that ended here wait for the next start: %s", err)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.networkId = nil
		self.identity = nil
		self.coreSecrets = nil
		self.endedGeneration = 0
		self.endedReason = sidecarEndedReason{}
	}()
	// what writes files of its own for the network stops before they are erased
	ends := func() []func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		ends := self.networkEnds
		self.networkEnds = nil
		return ends
	}()
	for _, end := range ends {
		end()
	}
	// a pass of the run loop that saw no network has closed the store this device serves and ended the generation
	self.wake()
	self.closeRecordPinSession()
	if !self.awaitRunLoop(ctx, self.wakes.Value()) {
		return ErrSidecarErasePending
	}
	self.forgetEndedClient()
	err := self.endErasedSessions(ctx)
	self.instance.leaveSessionFolders(networkId, errors.Is(err, errSessionFolderLeft))
	if err != nil && !errors.Is(err, errSessionFolderLeft) {
		return ErrSidecarErasePending
	}
	if storesElsewhere != nil {
		// the store is closed now; one that doesn't go here goes as the next Sidecar starts
		self.instance.resumeLeftStores(storesElsewhere)
	}
	event := sidecarQueuedEvent{
		SidecarEvent: SidecarEvent{Kind: SidecarEventState, State: SidecarStateUnenrolled},
		networkId:    &networkId,
		loggedOut:    true,
	}
	if identity != nil {
		sidecarId := identity.SidecarId
		event.originSidecarId = &sidecarId
		event.Generation = identity.Generation
	}
	self.enqueueEvent(event)
	self.log.Infof("[identity]the network ended here and is being erased")
	return nil
}

// Has end run once, as this Sidecar's network ends here for good, before anything of it is erased: for what writes
// files of the network outside net/ by itself, as a phone's file links do (socket_share_app.go). Nothing of it may write
// once end returned.
func (self *Sidecar) onNetworkEnd(end func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.networkEnds = append(self.networkEnds, end)
}

// Waits until the run loop has finished a pass that began at wake number or later, or has ended, or never ran. False when
// ctx ends first.
func (self *Sidecar) awaitRunLoop(ctx context.Context, number uint64) bool {
	for self.done != nil {
		pass, changed := self.passes.Get()
		if number <= pass.wakeCount {
			return true
		}
		select {
		case <-changed:
		case <-self.done:
			return true
		case <-ctx.Done():
			return false
		}
	}
	return true
}

// Drops networkId's record and marks it for erasing, in one write. held is false from a Sidecar that is in no network:
// a network with a record is then another Sidecar's, and stays. Its stores go too, one that a sign-out kept included.
func (self *SidecarInstance) markNetworkErase(networkId Id, held bool) error {
	return self.markNetworkEraseLeaving(networkId, held, false, false)
}

// markNetworkErase for a network whose stores stay (keep) or are on a file system of the host's own (elsewhere). The same
// write says so: from the mark on the next start finishes and asks nobody, and before it nothing is taken back.
func (self *SidecarInstance) markNetworkEraseLeaving(networkId Id, held bool, keep bool, elsewhere bool) error {
	return self.markNetworkEraseOnce(networkId, func(document *sidecarStateDocument) error {
		if !held && document.recordsNetwork(networkId) {
			return ErrSidecarEraseOtherNetwork
		}
		document.leaveStores(networkId, keep, elsewhere, self.now())
		return nil
	})
}

// markNetworkErase for a network that no Sidecar here is in, whose stores an earlier sign-out may have left: what it said
// of them stands. ErrSidecarNoIdentity for a network that is recorded, and ErrSidecarStartOverPending for one that waits
// for its new device.
func (self *SidecarInstance) markCutOffEnrollment(networkId Id) error {
	return self.markNetworkEraseOnce(networkId, func(document *sidecarStateDocument) error {
		if document.recordsNetwork(networkId) {
			return ErrSidecarNoIdentity
		}
		if document.awaitsNewDevice(networkId) {
			return ErrSidecarStartOverPending
		}
		return nil
	})
}

// Marks networkId once allow, which may say more in the same write, has let it.
func (self *SidecarInstance) markNetworkEraseOnce(networkId Id, allow func(document *sidecarStateDocument) error) error {
	if networkId == (Id{}) {
		return ErrSidecarEraseOtherNetwork
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		if err := allow(document); err != nil {
			return err
		}
		if document.erasesNetwork(networkId) {
			return nil
		}
		erasing := sidecarErasingNetwork{NetworkId: networkId, NetworkName: document.networkName(networkId)}
		if i := document.retainedNetworkIndex(networkId); 0 <= i {
			// a network that waits for its replacement device has no record of its own
			erasing.SidecarId = document.RetainedNetworks[i].OldSidecarId
		}
		document.NetworkRecords = slices.DeleteFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool {
			if record.NetworkId != networkId {
				return false
			}
			erasing.SidecarId = record.SidecarId
			return true
		})
		document.ErasingNetworks = append(document.ErasingNetworks, erasing)
		for i := range document.RetainedNetworks {
			// the receipts stand until the folders they name are gone, and nothing waits for a new device or comes back
			if retained := &document.RetainedNetworks[i]; retained.NetworkId == networkId {
				retained.ReplacementCommitted, retained.Returning, retained.Wrap = true, false, nil
				retained.Leaving, retained.Removing = false, false
			}
		}
		return nil
	})
}

// Erases what this instance still holds of networkId, which BeginNetworkErase or BeginLogout marked, and takes the mark
// back. Nothing to do for a network with no mark. ErrSidecarErasePending, wrapping what failed, while something is left, a
// session's folder that didn't go included.
func (self *SidecarInstance) FinishNetworkErase(networkId Id) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	err := self.finishNetworkEraseWithLock(networkId)
	if self.leavesSessionFolders(networkId) {
		return errors.Join(ErrSidecarErasePending, errSessionFolderLeft, err)
	}
	return err
}

// Notes whether a session's folder of a network that ended here didn't go. workspaces.json names it as erased, so the next
// start that looks takes it; until then the erase isn't done.
func (self *SidecarInstance) leaveSessionFolders(networkId Id, left bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !left {
		delete(self.leftFolderNetworkIds, networkId)
		return
	}
	if self.leftFolderNetworkIds == nil {
		self.leftFolderNetworkIds = map[Id]bool{}
	}
	self.leftFolderNetworkIds[networkId] = true
}

// Whether session folders were left behind for the network.
func (self *SidecarInstance) leavesSessionFolders(networkId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.leftFolderNetworkIds[networkId]
}

// Finishes a pending erase of the network, if there is one.
func (self *SidecarInstance) finishNetworkEraseWithLock(networkId Id) error {
	if !self.networkErasePending(networkId) {
		return nil
	}
	if err := self.eraseNetworkWithLock(networkId); err != nil {
		return errors.Join(ErrSidecarErasePending, err)
	}
	return nil
}

// Erases a network from this instance, its key wraps first.
func (self *SidecarInstance) eraseNetworkWithLock(networkId Id) error {
	// the keys first: whatever a kill leaves of the rest, nothing here opens it
	wrapPaths := []string{keychainWrapPath(networkId)}
	for _, retained := range self.currentDocument().RetainedNetworks {
		if retained.NetworkId == networkId {
			wrapPaths = append(wrapPaths, retained.path()+"/"+keychainWrapName)
		}
	}
	self.forgetWrap(keychainWrapPath(networkId))
	for _, wrapPath := range wrapPaths {
		if err := self.backend.Remove(wrapPath); err != nil {
			return err
		}
		if err := self.backend.SyncDirectory(wrapPath); err != nil {
			return err
		}
	}
	if err := self.forgetNetworkWithLock(networkId); err != nil {
		return err
	}
	if backend, ok := self.backend.(sidecarEraseBackend); ok {
		if err := backend.eraseNetworkDirectories(networkId, self.keepsStores(networkId)); err != nil {
			return err
		}
	}
	return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.ErasingNetworks = slices.DeleteFunc(document.ErasingNetworks, func(erasing sidecarErasingNetwork) bool {
			return erasing.NetworkId == networkId
		})
		document.setLogged(slices.DeleteFunc(document.LoggedNetworkIds, func(id Id) bool { return id == networkId }))
		return nil
	})
}

// Goes on, as the instance opens and before anything of it runs, with each erase a kill or a failure cut short. One
// that fails again keeps its mark for the next start.
func (self *SidecarInstance) resumeNetworkErases() {
	document := self.currentDocument()
	if document == nil {
		return
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	for _, erasing := range slices.Clone(document.ErasingNetworks) {
		if err := self.finishNetworkEraseWithLock(erasing.NetworkId); err != nil {
			self.log.Warningf("[identity]a network that ended here is not all erased yet: %s", err)
		}
	}
}
