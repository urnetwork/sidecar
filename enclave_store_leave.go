//go:build !sidecar_http && !ios_extension

// The storage's way out of an enclave (owner decision 1620). A device of the person's own fetches it as from any holder
// (storage_migrate_whole_across.go), and it goes on to our servers from there. What is the enclave's own of it:
//
//	named     another device is named while the enclave has the storage: its store stays open until that one has taken the
//	          log, and then as long as it gives the rest (EnclaveCloudStore.indexerHolds)
//	restarts  each start of an enclave is a device of its own in the log. One that starts again before the log has left opens
//	          as always, by an Owner's yes that names it the holder again, and the move is to be agreed to anew. One that
//	          starts again after that is let in by the log at the new holder, and whoever fetches from the enclave goes on
//	          at its newest start (storageHolderNow)
//	deleted   nobody deletes it unasked while a folder is on its disk alone (enclaveStoreLeaves)

package sidecar

import (
	"context"
	"slices"
)

// Says for the storage's moves that an enclave can give the storage up where it can reopen one, and who may take it from there.
func init() {
	enclaveStoreMoves = func() bool { return ReopenEnclaveStore != nil }
	enclaveStoreLeaves = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (bool, error) {
		return sidecar.enclaveGives(ctx, EnclaveIdTagAtom(enclaveId))
	}
}

// The device that has holderId's store now: the newest start of the same enclave where that one has ended, else holderId.
func storageHolderNow(state *ConfigState, holderId Id) Id {
	row := state.SidecarRow(holderId)
	admission, enclave := ConfigRowEnclaveAdmission(row)
	if !enclave || row.GetRevokedAt() == 0 {
		return holderId
	}
	starts := state.EnclaveIncarnations(admission.EnclaveTagId)
	if len(starts) == 0 {
		return holderId
	}
	return starts[len(starts)-1]
}

// The device or enclave that holds the storage now in place of this one, or the same id where the state says nothing else.
func (self *Sidecar) storageHolderNow(holderId Id) Id {
	if state, err := self.verifiedConfigState(); err == nil && holderId != (Id{}) {
		return storageHolderNow(state, holderId)
	}
	return holderId
}

// ref at the device that has its store now.
func (self *Sidecar) storageRefNow(ref StorageStoreRef) StorageStoreRef {
	if ref.Mode != StorageModeNetwork || ref.HolderId == nil {
		return ref
	}
	holderId := self.storageHolderNow(*ref.HolderId)
	if holderId == *ref.HolderId {
		return ref
	}
	now := ref.clone()
	now.HolderId = &holderId
	return now
}

// Whether something of the network's storage is on the disk of tagId's enclave alone though the log names another device:
// that one hasn't fetched all of it, or a member's device has still to bring what is theirs.
func (self *Sidecar) enclaveGives(ctx context.Context, tagId Id) (bool, error) {
	state, err := self.verifiedConfigState()
	if err != nil {
		return false, err
	}
	from := func(store StorageStoreRef) bool {
		sourceId, enclave := enclaveStoreTagOf(state, storageMigrateHolder(store))
		return enclave && sourceId == tagId
	}
	if inUse, initialized := self.storageJoinInUse(); initialized && inUse.Mode == StorageModeNetwork && from(inUse) {
		// named, the storage goes with the machine, which is asked about on its own
		return !self.logNamesStore(storageMigrateHolder(inUse)), nil
	}
	if _, initialized, isModeUnknown := self.storageJoinTracked(); !initialized || isModeUnknown {
		record, err := self.storageStateRecord()
		if err != nil {
			return false, err
		}
		if slices.Contains(record.EnclavesHeld, tagId) {
			// it had the storage, and the device that may still be fetching it from there isn't known yet
			return false, ErrStorageStoreUnreachable
		}
	}
	migrations := []*SidecarMigration{}
	if engine := self.StorageMigrations(); engine != nil {
		if migrations, err = engine.List(); err != nil {
			return false, err
		}
	}
	driver, _, err := storageHolderDriver(self)
	if err != nil {
		return false, err
	}
	if driver != nil {
		served, err := driver.Migrations(ctx)
		if err != nil {
			return false, err
		}
		migrations = append(migrations, served...)
	}
	client := self.EvsClient()
	for _, migration := range migrations {
		if !migration.home() || migration.Home.Elsewhere || !from(migration.Source) {
			continue
		}
		if migration.State != SidecarMigrationDone {
			return true, nil
		}
		if slices.ContainsFunc(migration.Repos, func(repo *SidecarMigrationRepo) bool {
			if repo.Stays == nil || client == nil {
				return repo.Stays != nil
			}
			standing, _, err := storagePartStandingAt(ctx, client, repo.RepoId)
			return err != nil || standing != storagePartOpen
		}) {
			return true, nil
		}
	}
	// whoever made no move, or asks after the storage went on once more, goes by the log
	return self.enclaveKeepsFolders(ctx, state, tagId)
}
