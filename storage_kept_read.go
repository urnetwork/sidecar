//go:build !ios_extension && !sidecar_http

package sidecar

// What a device still keeps of its own is read where it is (§11.13.1's clash row). A phone that joined the network's store
// keeps the repos of its island until its person moves them, and those that the person skips for as long as they stay. The
// log of the store in use names none of them, so this device's clients of that store refuse them. They are read here
// through clients of the source itself, which hold its log and the keys that this device has of it, as a move's do.
//
// Read alone: a write there would come after what the move has already looked at, and a repo that stays is moved or deleted.

import (
	"context"
	"errors"
)

// No store but the one in use has the repo for this device.
var ErrStorageRepoNotKept = errors.New("storage: this device keeps no such repo beside the store it uses")

// A repo's move has its source for itself: errors.Is finds ErrStorageMigrationRunning.
type storageKeptRepoMovesError struct{}

// What a person reads.
func (storageKeptRepoMovesError) Error() string {
	return "this file is being moved to the storage this device uses now, try again in a moment"
}

// See storageKeptRepoMovesError.
func (storageKeptRepoMovesError) Unwrap() error { return ErrStorageMigrationRunning }

// Has read read repoId where it waits for its move or was left. ErrStorageRepoNotKept where it waits nowhere on this
// device, and an ErrStorageMigrationRunning while its move runs, whose clients have the source for themselves.
func (self *Sidecar) ReadKeptRepo(ctx context.Context, repoId Id, read func(repo *EvsRepo) error) error {
	source, ok := self.keptRepoSource(repoId)
	if !ok {
		return ErrStorageRepoNotKept
	}
	clients, err := self.openStorageMigrationHandle(ctx, source, true, self.StoreHandle(source), self.GkmHeldKey, nil, true)
	if errors.Is(err, ErrStorageMigrationRunning) {
		return storageKeptRepoMovesError{}
	}
	if err != nil {
		return err
	}
	defer clients.Close()
	return read(clients.Evs.Repo(repoId))
}

// The store of this device's own that repoId has not left, by the repos that the migration bar counts.
func (self *Sidecar) keptRepoSource(repoId Id) (StorageStoreRef, bool) {
	engine, identity := self.StorageMigrations(), self.currentIdentity()
	if engine == nil || identity == nil {
		return StorageStoreRef{}, false
	}
	if source, kept := self.storageSecondKeeps(repoId); kept {
		return source, true
	}
	for _, pending := range engine.Pending() {
		if pending.Repo.RepoId != repoId {
			continue
		}
		migration, err := engine.Get(pending.MigrationId)
		if err != nil {
			continue
		}
		// what another device holds is read by that device
		if source := migration.Source; !storageRefHosted(source) && source.HolderId != nil && *source.HolderId == identity.SidecarId {
			return source.clone(), true
		}
	}
	return StorageStoreRef{}, false
}
