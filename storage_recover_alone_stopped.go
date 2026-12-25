//go:build !sidecar_http && !ios_extension

// A restore alone that stopped on the way (storage_recover_alone_act.go), and the room it needs before it begins.
//
// A stopped restore leaves a store that opens for nobody. The same export goes on with it. Where that export is gone or
// broke, nothing else would: so a person can give the restore up, which leaves this device's store empty again.
//
//	mark    the recovery's record in the store, which goes in before the export's first object, and only into a store that
//	        holds nothing (RestoreStorageRecovery). While it says that the restore runs, the store serves nothing and takes
//	        nothing else, so every object beside it is the restore's own. A give-up needs the record of a restore alone in
//	        that phase, and never goes by the folder alone. Which device of the person's began it doesn't matter: one that
//	        signed in anew is another device to the store
//	order   the objects first, the record last: a give-up that is cut leaves a stopped restore with less in it, which goes on
//	        or is given up again
//	never   a restored store, which is the person's only one, whatever it still waits for; and the export, which is only read

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// What a restored object takes on the disk beside its own bytes, at most on average: its header and the rest of a block.
const storageRestoreObjectOverheadByteCount = 4 * 1024

// The room an export needs on this device's disk.
type StorageRestoreAloneRoom struct {
	// What is still to be written.
	NeedByteCount int64
	// What the disk has free, -1 where the system doesn't say.
	FreeByteCount int64
}

// Whether the export fits, as far as anybody can say.
func (self *StorageRestoreAloneRoom) Fits() bool {
	return self.FreeByteCount < 0 || self.NeedByteCount <= self.FreeByteCount
}

// What the restore of a checked export still needs, writtenByteCount being there already, and what the disk of this device's
// stores has free. Nothing is written.
func (self *Sidecar) storageRestoreAloneRoom(offer *StorageImportOffer, writtenByteCount int64) (*StorageRestoreAloneRoom, error) {
	identity, storage := self.currentIdentity(), self.storageComponent()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if storage == nil {
		return nil, ErrStorageStoreUnreachable
	}
	storageFs, err := storage.disk()
	if err != nil {
		return nil, err
	}
	root, err := storageFs.OpenStorageRoot(storePlaceName(identity.NetworkId, storage.storePlaceId(identity.NetworkId)))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return storageRestoreRoom(offer, writtenByteCount, root.DiskSpace), nil
}

// The bytes a restore of the offer still needs, with what its objects add, and the bytes free where the disk says.
func storageRestoreRoom(offer *StorageImportOffer, writtenByteCount int64, diskSpace func() (*StorageDiskSpace, error)) *StorageRestoreAloneRoom {
	reader := offer.Reader
	room := &StorageRestoreAloneRoom{NeedByteCount: max(0, reader.byteCount-writtenByteCount), FreeByteCount: -1}
	if 0 < room.NeedByteCount {
		// the objects still to come, as many as their share of the bytes
		share := float64(room.NeedByteCount) / float64(reader.byteCount)
		room.NeedByteCount += int64(share * float64(reader.manifest.GetObjectCount()) * storageRestoreObjectOverheadByteCount)
	}
	if space, err := diskSpace(); err == nil && 0 < space.ByteCount {
		room.FreeByteCount = space.FreeByteCount
	}
	return room
}

// ErrStorageDiskFull where the store's disk has no room for what offer still brings. Nothing is written.
func checkStorageRestoreRoom(ctx context.Context, backend *StorageBackend, offer *StorageImportOffer) error {
	writtenByteCount, err := backend.CountBytes(ctx)
	if err != nil {
		return err
	}
	if room := storageRestoreRoom(offer, writtenByteCount, backend.DiskSpace); !room.Fits() {
		return fmt.Errorf("%w: the export needs %d bytes, and %d are free", ErrStorageDiskFull, room.NeedByteCount, room.FreeByteCount)
	}
	return nil
}

// A restore that stopped on the way.
type StorageRestoreAloneUnfinished struct {
	// When the export was made that goes on with it, zero where the record doesn't say.
	ExportTime time.Time
	// What lies in the store of it, and is removed when it is given up.
	WrittenByteCount int64
}

// What a stopped restore left here. ErrStorageRecoveryAbsent where none stopped.
func (self *Sidecar) StorageRestoreAloneUnfinished(ctx context.Context) (*StorageRestoreAloneUnfinished, error) {
	unfinished := &StorageRestoreAloneUnfinished{}
	err := self.withStoppedRestore(ctx, func(ctx context.Context, backend *StorageBackend, record *StorageRecoveryRecord) error {
		if record.ExportTimeMs != 0 {
			unfinished.ExportTime = time.UnixMilli(record.ExportTimeMs).UTC()
		}
		var err error
		unfinished.WrittenByteCount, err = backend.CountBytes(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return unfinished, nil
}

// Gives up a restore that stopped on the way: what it wrote goes, and this device's store is empty again, for another export
// or a set-up. See the file header. ErrStorageRecoveryAbsent where none stopped, with nothing removed.
func (self *Sidecar) StorageRestoreAloneGiveUp(ctx context.Context, origin SidecarActOrigin) error {
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	return self.withStoppedRestore(ctx, func(ctx context.Context, backend *StorageBackend, record *StorageRecoveryRecord) error {
		return removeStoppedRestore(ctx, backend, record)
	})
}

// Runs act over the store of a restore alone that stopped here, with nobody else at the store.
func (self *Sidecar) withStoppedRestore(ctx context.Context, act func(ctx context.Context, backend *StorageBackend, record *StorageRecoveryRecord) error) error {
	ctx, release := self.holdOpen(ctx)
	defer release()
	identity, storage := self.currentIdentity(), self.storageComponent()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	if storage == nil {
		return ErrStorageStoreUnreachable
	}
	if !storage.restoreStopped() {
		// an open store is never closed for this
		return ErrStorageRecoveryAbsent
	}
	return storage.restoreAlone(ctx, identity.NetworkId, func(backend *StorageBackend) error {
		record, err := readStorageRecovery(ctx, backend, identity.NetworkId)
		if err != nil {
			return err
		}
		if record.Phase != StorageRecoveryRestoring || record.Alone == nil {
			return ErrStorageRecoveryOther
		}
		return act(ctx, backend, record)
	})
}

// How many objects a give-up lists at a time.
const storageRestoreGiveUpPageCount = 256

// Removes what the restore of record wrote, then record.
func removeStoppedRestore(ctx context.Context, backend *StorageBackend, record *StorageRecoveryRecord) error {
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	for after, more := "", true; more; {
		var objects []*StorageObject
		if objects, more, err = backend.ListObjects(ctx, after, storageRestoreGiveUpPageCount); err != nil {
			return err
		}
		for _, object := range objects {
			if err := ctx.Err(); err != nil {
				return err
			}
			after = object.Key
			if err := cluster.Delete(ctx, object.Key); err != nil && !errors.Is(err, ErrBlobNotFound) {
				return err
			}
			workProgressed(ctx)()
		}
	}
	if left, _, err := backend.ListObjects(ctx, "", 1); err != nil || 0 < len(left) {
		// the record stays, and with it the store's refusal to serve what is left
		return errors.Join(err, ErrStorageRecoveryUnfinished)
	}
	return backend.DeleteControl(ctx, storageRecoveryControlName(record.NetworkId))
}
