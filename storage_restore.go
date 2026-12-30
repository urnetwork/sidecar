//go:build !sidecar_http && !ios_extension

// An export read back in (D-EVS-79, D-EVS-81; §11.13.1's export and lost holder paragraphs; HOME-6, START-5): a person
// whose devices and store are gone signs in on a new device, which founds an island of its own at its first use, and
// brings the old store back from the disk with the 12 words. The export is whole and sealed, so the store it was taken
// from goes on here: its log, its repos under their own ids, and its history.
//
//	import    a person's confirmed act: the export checked whole before any
//	          write (storage_import.go). One of the log this device follows is a copy of the store in use, which comes
//	          back only once that store's holder is given up, and is refused here. One of another log of this network's
//	          is taken by a device that uses an island of its own, and is restored beside it (RestoreStorageRecovery)
//	          into store/<network_id>-<g8>/. storage.state names the restore before the first object, so a kill leaves
//	          the island in use and the next import of the same export goes on; giving it up deletes what was written
//	          and changes nothing else. A device that uses the network's store takes one the same way, and what
//	          follows there is storage_restore_merge.go's: its repos move into the store in use
//	words     nothing of the restored store is read or used until the member's 12 words are typed: RecoverWithCode goes
//	          to that store (storage_join_recover.go), whose log must bind the code, and files this device's admission
//	          there by the code's key. In a personal network it waits out Recovery's window (72 h, §7.9), which this
//	          store's own ticks end. The statement ends the restore's wait for other devices' later entries: a person
//	          who still has a device that is admitted there admits this one from it instead, and needs no export
//	switch    once that log admits this device, at the words' own statement, the restored store becomes the one in use, as
//	          a join's store does (storage_join_transition.go): one write of storage.state, then the clients rebuilt on
//	          it. The island this device founded stays where it is, and its repos move into the restored store by the
//	          same merge a join proposes (proposeIslandMerge)
//	anchor    the next RecoverWithCode checks the export's Genesis against the words' genesis_sig before this device
//	          seals anything (identity_recover.go), so an export another made up stops there with the fork alarm
//
// An export is a copy outside erasure's reach, so a residual the export predates comes back with it, and the devices
// that hold a later ERASE send it again (storage_import_residual.go).

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"
)

var (
	// The device's clients use neither an island of its own nor the network's store that they know, or follow the export's
	// log, so an export of another log has no place here.
	ErrStorageRestoreElsewhere = errors.New("storage: an export comes back to a device that keeps a store of its own, or into the network's own store")
	// Another export's restore stands on this device, whole or part way.
	ErrStorageRestoreOther = errors.New("storage: another export was brought back here first: give that one up, or finish it")
	// The restored store is the one in use, so nothing gives it up.
	ErrStorageRestoreInUse = errors.New("storage: the store the export brought back is in use")
	// Nothing was brought back, or it was given up.
	ErrStorageRestoreAbsent = errors.New("storage: no export was brought back here")
	// The copy was ended part way, by this device's lock or close, or by the store's giving up.
	ErrStorageRestoreStopped = errors.New("storage: the import was stopped part way")
)

// The import row: restores a checked export of another log beside the island in use. No app, command or method of the daemon calls
// it: what it restores beside an island comes into use with the words alone, and nobody asks our servers whether another device has
// the storage by now, as a restore into empty storage does (storage_recover_alone_holder.go). An export comes into a storage in use
// by the page "Bring files back" (storage_back_other.go).
//
// ErrStorageRefused for an act no person confirmed; ErrStorageRestoreElsewhere where this device uses neither an island of its own
// nor the network's store, or follows the export's log; ErrStorageRestoreOther while another export's restore stands; and into the
// network's store ErrStorageRestoreMoving and ErrStorageRestoreHere. A repeat after a kill goes on, and one of a store restored
// already changes nothing.
func (self *Sidecar) storageRestoreExport(ctx context.Context, offer *StorageImportOffer, origin SidecarActOrigin) error {
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	component := self.storageComponent()
	if component == nil || !component.holdsStores() {
		return errStorageNoEngines
	}
	merge := !self.storageJoinHoldsIsland()
	if offer == nil || offer.Reader == nil || !offer.AnotherLog || merge && !self.storageImportsIntoUse() {
		return ErrStorageRestoreElsewhere
	}
	if merge {
		if err := self.checkImportMoves(offer.Reader.Manifest().GetGenesisSha256(), nil); err != nil {
			return err
		}
	}
	err := component.restoreExport(ctx, offer, merge, origin)
	// a look that came beside the copy was left to this one, however the copy ended
	component.reconcile()
	if err != nil {
		return err
	}
	self.StorageChanged()
	return nil
}

// The restore itself, one at a time and never beside an open restored store: the record, then the export whole.
func (self *storageComponent) restoreExport(ctx context.Context, offer *StorageImportOffer, merge bool, origin SidecarActOrigin) error {
	manifest, networkId := offer.Reader.Manifest(), offer.Reader.NetworkId()
	exportId, err := IdFromBytes(manifest.GetExportId())
	if err != nil {
		return fmt.Errorf("%w: the export names no id", ErrStorageExportInvalid)
	}
	copyCtx, stop := context.WithCancel(ctx)
	defer stop()
	copying := self.beginRestoreCopy(stop)
	if copying == nil {
		return ErrStorageRestoreStopped
	}
	defer self.endRestoreCopy(copying)
	self.restored.openLock.Lock()
	defer self.restored.openLock.Unlock()
	if copyCtx.Err() != nil {
		// ended before it wrote anything
		return cmp.Or(ctx.Err(), ErrStorageRestoreStopped)
	}
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return err
	}
	restored := record.StoreRestored
	switch {
	case restored == nil:
		restored = &storageStateRestored{
			RecoveryId: NewId(), ExportId: exportId, ExportTimeMs: manifest.GetTimeMs(),
			GenesisSha256: bytes.Clone(manifest.GetGenesisSha256()), Merge: merge,
		}
		if err := self.sidecar.updateStorageStateRecordFor(&networkId, func(record *StorageStateRecord) {
			record.StoreRestored = restored.clone()
		}); err != nil {
			return err
		}
	case restored.ExportId != exportId || !bytes.Equal(restored.GenesisSha256, manifest.GetGenesisSha256()):
		return ErrStorageRestoreOther
	case restored.Restored:
		return nil
	}
	storageFs, err := self.storesFs()
	if err != nil {
		return err
	}
	directory := StorageStoreDirectoryName(networkId, restored.GenesisSha256)
	backend, err := OpenStorageBackend(storageFs, directory, self.sidecar.clock, nil)
	if err != nil {
		return err
	}
	_, err = RestoreStorageRecovery(copyCtx, &StorageRecoverRestoreArgs{
		Backend: backend, Offer: offer, RecoveryId: restored.RecoveryId, Origin: origin,
		Barrier: func(barrier StorageRecoverBarrier, recoveryId Id) error {
			// each under its own name, which the barriers' inventory reads
			switch barrier {
			case StorageRecoverBarrierRecord:
				testHookBarrier("storage_restore.record", recoveryId.String())
			case StorageRecoverBarrierRestore:
				testHookBarrier("storage_restore.restore", recoveryId.String())
			}
			return nil
		},
	})
	if err := errors.Join(err, backend.Close()); err != nil {
		if copyCtx.Err() != nil && ctx.Err() == nil {
			return ErrStorageRestoreStopped
		}
		return err
	}
	return self.sidecar.updateStorageStateRecordFor(&networkId, func(record *StorageStateRecord) {
		if record.StoreRestored != nil && record.StoreRestored.RecoveryId == restored.RecoveryId {
			record.StoreRestored.Restored = true
		}
	})
}

// Gives up the store an export brought back, whole or part way: its files deleted, then storage.state's record of it,
// so a kill between the two leaves an empty restore that the next call ends. The words' statement filed there goes with
// it. ErrStorageRestoreInUse once its log admitted this device; the export itself is never touched.
func (self *Sidecar) StorageRestoreGiveUp(ctx context.Context, origin SidecarActOrigin) error {
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	component, networkId := self.storageComponent(), self.enrolledNetworkId()
	if component == nil || networkId == nil {
		return ErrStorageRestoreAbsent
	}
	// no recovery files at the store meanwhile, and no join pass takes it into use
	self.recoveries.flowLock.Lock()
	defer self.recoveries.flowLock.Unlock()
	join := self.storageJoin()
	join.passLock.Lock()
	defer join.passLock.Unlock()
	// an import still copying ends first: what it brought back is what goes
	component.lockRestored()
	defer component.restored.openLock.Unlock()
	record, err := self.storageStateRecord()
	if err != nil {
		return err
	}
	switch {
	case record.StoreRestored == nil:
		return ErrStorageRestoreAbsent
	case self.storageRestoredInUse(record) || join.transition != nil && join.transition.candidate.restored:
		return ErrStorageRestoreInUse
	case record.StoreRestored.Merge:
		// a kill can fall between the move's record and storage.state's: the store is that move's source from the first
		if proposed, err := self.importProposed(record.StoreRestored); err != nil {
			return err
		} else if proposed {
			return ErrStorageRestoreInUse
		}
	}
	component.closeRestoredInLock()
	storageFs, err := component.storesFs()
	if err != nil {
		return err
	}
	if err := removeStorageStore(ctx, storageFs, StorageStoreDirectoryName(*networkId, record.StoreRestored.GenesisSha256)); err != nil {
		return err
	}
	if record.StoreRestored.Merge {
		if err := self.forgetImported(record.StoreRestored); err != nil {
			return err
		}
	} else if secrets := self.currentCoreSecrets(); secrets != nil && record.StoreRestored.Filed {
		filed, err := loadSidecarRecoveryRecord(secrets)
		if err != nil {
			return err
		}
		if filed != nil && filed.Phase == SidecarRecoveryPending && len(filed.StoreSigned) != 0 {
			if err := secrets.Delete(sidecarRecoveryRecordName); err != nil {
				return err
			}
		}
	}
	if err := self.updateStorageStateRecordFor(networkId, func(record *StorageStateRecord) { record.StoreRestored = nil }); err != nil {
		return err
	}
	self.StorageChanged()
	return nil
}

// Deletes the store in directory: every file of it under its lock, the format file last, so that a kill part way leaves a
// store that opens as one, damaged and named by storage.state for the next call. Then the directory itself where the host
// can (StorageFsStores): one that stays counts as a store that can't be read, which a sign-out takes for a move's second
// one and refuses (storage_logout.go). Nothing of the store left is done.
func removeStorageStore(ctx context.Context, storageFs StorageFs, directory string) error {
	if err := removeStorageStoreFiles(ctx, storageFs, directory); err != nil {
		return err
	}
	stores, ok := storageFs.(StorageFsStores)
	if !ok {
		return nil
	}
	return stores.RemoveStorageRoot(directory)
}

// Deletes all that the store in directory holds, under its lock, which is given back at the end. The lock's own file stays.
func removeStorageStoreFiles(ctx context.Context, storageFs StorageFs, directory string) error {
	root, err := storageFs.OpenStorageRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	held, err := root.Lock(storageLockName)
	if err != nil {
		return err
	}
	defer held.Close()
	names, err := storageDirectoryNames(root, ".")
	if err != nil {
		return err
	}
	for _, entry := range names {
		if entry.Name == storageLockName || entry.Name == storageFormatName {
			continue
		}
		if err := removeStorageTree(ctx, root, entry.Name, entry.Kind == StorageFileDirectory); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(names, func(entry StorageDirectoryEntry) bool { return entry.Name == storageFormatName }) {
		if err := root.Remove(storageFormatName); err != nil {
			return err
		}
	}
	return root.SyncDirectory(".")
}

// Deletes name and all it holds.
func removeStorageTree(ctx context.Context, root StorageRoot, name string, isDirectory bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !isDirectory {
		return root.Remove(name)
	}
	names, err := storageDirectoryNames(root, name)
	if err != nil {
		return err
	}
	for _, entry := range names {
		if err := removeStorageTree(ctx, root, name+"/"+entry.Name, entry.Kind == StorageFileDirectory); err != nil {
			return err
		}
	}
	return root.RemoveDirectory(name)
}

// Every name of a store's directory.
func storageDirectoryNames(root StorageRoot, name string) ([]StorageDirectoryEntry, error) {
	directory, err := root.OpenDirectory(name)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	names := []StorageDirectoryEntry{}
	for {
		page, err := directory.Next(256)
		names = append(names, page...)
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// The words row: the restored store's log as a recovery reads, judges and posts to it; nil for none.
func (self *Sidecar) storageRestoredRecovery(ctx context.Context) (sidecarRecoveryStore, error) {
	identity := self.currentIdentity()
	record, err := self.storageStateRecord()
	if errors.Is(err, errStorageStateNoNetwork) || identity == nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if record.StoreRestored == nil || !record.StoreRestored.Restored || record.StoreRestored.Merge || self.storageRestoredInUse(record) {
		return nil, nil
	}
	opened := &storageJoinRecoveryStore{sidecar: self, entry: storageRestoredEntry(identity.SidecarId, record.StoreRestored)}
	if err := opened.CatchUp(ctx); err != nil {
		return nil, fmt.Errorf("the store the export brought back: %w", err)
	}
	return opened, nil
}

// The restored store as the join's readers name a store: this device its holder, marked island.
func storageRestoredEntry(sidecarId Id, restored *storageStateRestored) *SocketListenerInfo {
	return &SocketListenerInfo{SidecarId: sidecarId, AppMode: SocketStoreAppModeIsland, StoreGenesis: bytes.Clone(restored.GenesisSha256)}
}

// Before the words' statement goes to the restored store: storage.state says it was filed, and the restore's wait for
// other devices' entries ends, both before the log can take it, so a kill repeats the post alone.
func (self *Sidecar) fileAtRestoredStore(ctx context.Context) error {
	component := self.storageComponent()
	if component == nil {
		return ErrStorageStoreUnreachable
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		if record.StoreRestored != nil {
			record.StoreRestored.Filed = true
		}
	}); err != nil {
		return err
	}
	return component.finishRestored(ctx)
}

// The switch row, from the join's pass: the restored store whose log admits this device at the words' statement becomes
// the one in use, as a join's does. False with nothing due, or while it waits.
func (self *Sidecar) storageRestoredPass(ctx context.Context, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) bool {
	identity, networkId := self.currentIdentity(), self.enrolledNetworkId()
	record, err := self.storageStateRecord()
	if err != nil || identity == nil || networkId == nil || record.StoreRestored == nil || !record.StoreRestored.Filed ||
		self.storageRestoredInUse(record) {
		return false
	}
	merge := record.StoreRestored.Merge
	if merge && record.StoreRestored.Admitted || !merge && !self.storageJoinHoldsIsland() {
		return false
	}
	entry := storageRestoredEntry(identity.SidecarId, record.StoreRestored)
	readCtx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	defer cancel()
	verified, err := self.storageJoinRead(readCtx, *networkId, entry, settings, device)
	if err != nil {
		if ctx.Err() == nil {
			self.log.Infof("[storage]the store an export brought back was not read: %s", err)
		}
		return false
	}
	if !storageJoinAdmits(verified.state, identity, self.clock.Now()) {
		return false
	}
	if merge {
		// the words open it now, and the store in use stays (storage_restore_merge.go)
		self.importAdmitted(record.StoreRestored)
		return false
	}
	return self.storageJoinComplete(ctx, &StorageJoinCandidate{
		HolderId: identity.SidecarId, GenesisSha256: bytes.Clone(verified.genesisSha256[:]), Verified: true, Confirmed: true, Admitted: true,
		head: proto.CloneOf(verified.state.Pin()), networkId: *networkId, joiningSidecarId: identity.SidecarId,
		joiningKeySha256: sha256.Sum256(identity.IdentityPublicKey), restored: true,
	})
}

// Takes the restored store into use: its service beside the island closes, storage.state's store in use becomes it in
// one write, and the component opens it at its own directory in the island's place.
func (self *Sidecar) completeStoreRestore(genesisSha256 []byte) error {
	component, identity := self.storageComponent(), self.currentIdentity()
	if component == nil || identity == nil {
		return ErrStorageStoreUnreachable
	}
	component.closeRestored()
	if err := func() error {
		tracker := self.storeTracker()
		tracker.notifyLock.Lock()
		defer tracker.notifyLock.Unlock()
		known := self.storageModeKnown()
		current := self.currentStoreRef()
		if len(genesisSha256) != sha256.Size || !known || current.Mode != StorageModeIsland || current.HolderId == nil || *current.HolderId != identity.SidecarId {
			return fmt.Errorf("%w: an export's store comes into use on a device that keeps its own", ErrStorageMoveUnnamed)
		}
		_, atCurrent, err := tracker.moveWithNotifyLock(&current, genesisSha256, storageSwitchNamed, known)
		if err != nil {
			return err
		}
		if !atCurrent {
			return ErrStorageMoveOpen
		}
		return nil
	}(); err != nil {
		// the island stays in use, and the restored store opens beside it again
		component.syncRestored()
		return err
	}
	component.reconcile()
	return nil
}
