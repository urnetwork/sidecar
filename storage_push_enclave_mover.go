//go:build !sidecar_http && !ios_extension

// A move of the network's storage into an enclave as the person's own devices see it (storage_home_mover.go;
// storage_push_enclave.go has the move): the enclave as a place, how a device that only named it learns how far the other
// one is, and the way back.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// The enclave of sidecarId as a place for the storage, nil where it can't be one: it has no disk that lasts, this device
// doesn't have its cloud, or the storage is with a device that can't bring it there, another enclave among them.
func (self *storageHomeMover) enclavePlace(ctx context.Context, standing *storageHomeStanding, sidecarId Id, name string) *StorageHomePlace {
	tagId, enclave := enclaveStoreTagOf(standing.state, sidecarId)
	if !enclave || ReopenEnclaveStore == nil {
		return nil
	}
	holderId := *standing.inUse.HolderId
	holder := standing.state.SidecarRow(holderId)
	if _, confined := ConfigRowEnclaveAdmission(holder); confined ||
		!storageMigrateDriverStanding(standing.state, holderId, standing.state.IdentityKey(holderId), self.sidecar.clock.Now()) {
		return nil
	}
	endsMs, known := self.sidecar.enclavePlaceEnds(ctx, sidecarId)
	if !known {
		return nil
	}
	return &StorageHomePlace{sidecarId: sidecarId, enclaveTagId: tagId, ClientId: sidecarId, Name: name, Enclave: true, EndsMs: endsMs}
}

// goOnElsewhere of a move into an enclave, which the device that has the storage makes.
func (self *storageHomeMover) goOnPushedElsewhere(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) error {
	home := migration.Home
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return errors.Join(ErrStorageMoveAway, err)
	}
	if self.sidecar.storageMoveOvertaken(migration, home.intoStart) {
		return self.endOvertaken(engine, migration)
	}
	inUse, initialized := self.sidecar.storageJoinInUse()
	if initialized && inUse.Mode == StorageModeNetwork && inUse.HolderId != nil && home.intoStart(state, *inUse.HolderId) {
		migration.State, home.Stage, home.Committed = SidecarMigrationDone, StorageHomeStageClear, true
		return engine.save(migration)
	}
	switch indexer, named := state.StoreIndexer(); {
	case named && home.intoStart(state, indexer.SidecarId):
		if !home.Named {
			home.Named = true
			if err := engine.save(migration); err != nil {
				return err
			}
		}
	case home.Named:
		return fmt.Errorf("%w: another device was named", ErrStorageMoveUnnamed)
	default:
		return ErrStorageMoveApproval
	}
	pushed, driver, err := self.sidecar.pushInto(ctx, home.Enclave.TagId)
	if err != nil {
		return errors.Join(ErrStorageStoreUnreachable, err)
	}
	if pushed == nil {
		if self.away(ctx, storageMigrateHolder(migration.Source)) {
			return fmt.Errorf("%w: the device that has the storage", ErrStorageStoreUnreachable)
		}
		return nil
	}
	if pushed.State == SidecarMigrationFailed || pushed.State == SidecarMigrationPaused {
		if !home.Enclave.Stopped {
			home.Enclave.Stopped = true
			return errors.Join(storagePushEnded(pushed), engine.save(migration))
		}
		if driver == nil {
			return nil
		}
		// this person has gone on with it here
		if _, err := driver.Resume(ctx, pushed.MigrationId, SidecarActConfirmed); err != nil {
			return errors.Join(ErrStorageMoveAway, err)
		}
	}
	changed := home.Enclave.Stopped || pushed.Home.Committed && !home.Committed
	home.Enclave.Stopped, home.Committed = false, home.Committed || pushed.Home.Committed
	if changed {
		if err := engine.save(migration); err != nil {
			return err
		}
	}
	if pushed.EnclaveRestarts() {
		self.sidecar.beginEnclaveRestart(ctx, home.Enclave)
		return errStorageEnclaveRestart
	}
	return nil
}

// Why the device that makes the move stopped it, as its record says.
func storagePushEnded(pushed *SidecarMigration) error {
	for _, known := range []error{ErrStorageEnclaveUnconfirmed, ErrStorageEnclaveGone, ErrStorageEnclaveBack} {
		if strings.Contains(pushed.Error, known.Error()) {
			return known
		}
	}
	return fmt.Errorf("%w: the device that has the storage has stopped the move", ErrStorageMigrationIncomplete)
}

// Has the network's log go on where it is, before the device that has it is named again.
func (self *storageHomeMover) takeBackPush(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) error {
	if migration.Home.Elsewhere {
		return self.sidecar.actOnPush(ctx, migration.Home.Enclave.TagId, &StorageMigrateDriverRequest{Method: StorageMigrateDriverEnclaveBack})
	}
	_, err := self.sidecar.takePushAct(ctx, engine, migration.MigrationId, &StorageMigrateDriverRequest{Method: StorageMigrateDriverEnclaveBack})
	return err
}
