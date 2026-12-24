//go:build !ios_extension

// The end of a network on this device once its account is deleted (owner decisions 1170, 1172): everything this instance
// keeps of it, the store this device holds included, is erased for good. ur logout is another act: it leaves the store,
// which the network's other devices may still read.
//
//	who      a person's confirmed act, never an agent and never the server's word alone. The app that deleted the account
//	         erases once it has read the server's answer, with the network id that answer names. Another device learns of
//	         it from its own token's refusal (SidecarReasonNetworkDeleted), shows it, and erases only when the person
//	         says so there: whoever got into the account and deleted it must not reach the copies on every device
//	mark     first, in one write of sidecar.json, the network's record goes and erasing_networks names it, with the device
//	         this instance was in it. From there no start opens the network again, and each start of the instance goes on
//	         with what is left. An enrollment that was cut off before its record left keys and no device: it is marked
//	         without one, and it has no sessions' folders, which only a recorded device makes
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
)

// The network asked for is not the one this Sidecar holds. Nothing was erased.
var ErrSidecarEraseOtherNetwork = errors.New("this device holds another network than the deleted one; nothing was erased")

// A backend that can erase the directories a network has outside net/. One without it, as the memory backend and a
// browser's, keeps none there.
type sidecarEraseBackend interface {
	eraseNetworkDirectories(networkId Id) error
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
	identity := self.Identity()
	if err := self.instance.markNetworkErase(deletedNetworkId, networkId != nil); err != nil || networkId == nil {
		return err
	}
	// before a session ends, since one that ends with no such word keeps what isn't saved in its folder
	if err := self.instance.eraseWorkspaces(deletedNetworkId); err != nil {
		// FinishNetworkErase says it again, and the folders go at the next start
		self.log.Warningf("[identity]the sessions' folders of a deleted account's network wait for the next start: %s", err)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.networkId = nil
		self.identity = nil
		self.coreSecrets = nil
		self.endedGeneration = 0
	}()
	// a pass of the run loop that saw no network has closed the store this device serves and ended the generation
	self.wake()
	self.closeRecordPinSession()
	if !self.awaitRunLoop(ctx, self.wakes.Value()) || !self.endErasedSessions(ctx) {
		return ErrSidecarErasePending
	}
	event := sidecarQueuedEvent{
		SidecarEvent: SidecarEvent{Kind: SidecarEventState, State: SidecarStateUnenrolled},
		networkId:    &deletedNetworkId,
		loggedOut:    true,
	}
	if identity != nil {
		sidecarId := identity.SidecarId
		event.originSidecarId = &sidecarId
		event.Generation = identity.Generation
	}
	self.enqueueEvent(event)
	self.log.Infof("[identity]the network of a deleted account is being erased")
	return nil
}

// Waits until the run loop has finished a pass that began at wake number or later, or has ended. False when ctx ends
// first.
func (self *Sidecar) awaitRunLoop(ctx context.Context, number uint64) bool {
	for {
		reconciled, changed := self.reconciledWakes.Get()
		if number <= reconciled {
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
}

// Drops networkId's record and marks it for erasing, in one write. held is false from a Sidecar that is in no network:
// a network with a record is then another Sidecar's, and stays.
func (self *SidecarInstance) markNetworkErase(networkId Id, held bool) error {
	if networkId == (Id{}) {
		return ErrSidecarEraseOtherNetwork
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		if document.erasesNetwork(networkId) {
			return nil
		}
		if !held && document.recordsNetwork(networkId) {
			return ErrSidecarEraseOtherNetwork
		}
		erasing := sidecarErasingNetwork{NetworkId: networkId}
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
			}
		}
		return nil
	})
}

// Erases what this instance still holds of networkId, which BeginNetworkErase marked, and takes the mark back. Nothing
// to do for a network with no mark. ErrSidecarErasePending, wrapping what failed, while something is left.
func (self *SidecarInstance) FinishNetworkErase(networkId Id) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	return self.finishNetworkEraseWithLock(networkId)
}

func (self *SidecarInstance) finishNetworkEraseWithLock(networkId Id) error {
	if !self.networkErasePending(networkId) {
		return nil
	}
	if err := self.eraseNetworkWithLock(networkId); err != nil {
		return errors.Join(ErrSidecarErasePending, err)
	}
	return nil
}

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
		if err := backend.eraseNetworkDirectories(networkId); err != nil {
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
			self.log.Warningf("[identity]a deleted account's network is not all erased yet: %s", err)
		}
	}
}
