//go:build !ios_extension && !sidecar_http

// A repo's verification, activation and free (§11.13.1's verify row; §11.12's Migration's cut row): the destination's
// objects against the source's list by SHA-256, both lists walked a page at a time in key order, so neither is held
// whole and no object's bytes are read here. An object the destination lacks or holds with other bytes stops that repo
// as a clash naming the object, the source moved back to active (POST .../move to ACTIVE) and otherwise untouched;
// nothing a clash stops, or the person skips, is freed. A match moves the source's repo to moved naming the
// destination's mode, which frees its objects by the shred's phases under the migration's id (evsservice/shred.go).
//
// The destination's repo is activated (arriving to active) before its verification, where §11.13.1 verifies first:
// storage-migrate-routes' GET .../objects answers an arriving repo its refusal (409 REPO_KEYING's family), so an
// arriving copy cannot be listed. The source stays moving through the verification, so no device writes to the
// activated copy before the free, and a mismatch moves the source back to active; the activated copy is then left
// unused under the migration (a retry cannot place it again: the place's arrive-again takes a moved tombstone only).
// Design mismatch reported to storage-migrate-routes: its list should serve an arriving repo to its admin.
//
// Incomplete: the list holds pmap, reseed, seg and slot alone (storage-migrate-routes' objects_list.go), so a statement
// or record that evacuation moved is verified only by the copy's own checks.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// A verification's mismatch.
var ErrStorageMigrateMismatch = errors.New("storage: the destination's object differs from the source's")

// See the file header.
func (self *storageMigrationRun) verify(ctx context.Context, repo *SidecarMigrationRepo) error {
	key, err := storageMigrateCompare(ctx, self.source, self.destination, repo.RepoId)
	if err != nil {
		return err
	}
	if key == "" {
		return nil
	}
	repo.MismatchKey = key
	// the source untouched: back to active, its pushes taken again
	if err := self.move(ctx, self.source, repo.RepoId, protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED); err != nil {
		return err
	}
	return &storageMigrateClashError{reason: SidecarMigrationClashMismatch, err: fmt.Errorf("%w: %s", ErrStorageMigrateMismatch, key)}
}

// The first key of the source's list the destination lacks or holds with another SHA-256, "" when every one matches.
func storageMigrateCompare(ctx context.Context, source *EvsClient, destination *EvsClient, repoId Id) (string, error) {
	// the destination's list streams beside the source's: a goroutine walks it, handing each object over one at a time
	type listed struct {
		object *protocol.EvsListedObject
		err    error
	}
	compareCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	destinationObjects := make(chan listed)
	go func() {
		defer close(destinationObjects)
		err := storageMigrateListObjects(compareCtx, destination, repoId, func(object *protocol.EvsListedObject) error {
			select {
			case destinationObjects <- listed{object: object}:
				return nil
			case <-compareCtx.Done():
				return compareCtx.Err()
			}
		})
		if err != nil {
			select {
			case destinationObjects <- listed{err: err}:
			case <-compareCtx.Done():
			}
		}
	}()
	var held *protocol.EvsListedObject
	ended := false
	next := func() error {
		item, ok := <-destinationObjects
		switch {
		case !ok:
			held, ended = nil, true
		case item.err != nil:
			return item.err
		default:
			held = item.object
		}
		return nil
	}
	if err := next(); err != nil {
		return "", err
	}
	mismatch := ""
	err := storageMigrateListObjects(ctx, source, repoId, func(object *protocol.EvsListedObject) error {
		// destination objects below the source's key are the destination's own (none in a fresh arrival): skipped
		for !ended && held.GetKey() < object.GetKey() {
			if err := next(); err != nil {
				return err
			}
		}
		if ended || held.GetKey() != object.GetKey() || !bytes.Equal(held.GetSha256(), object.GetSha256()) {
			mismatch = object.GetKey()
			return errStorageMigrateStop
		}
		return next()
	})
	if err != nil && !errors.Is(err, errStorageMigrateStop) {
		return "", err
	}
	return mismatch, nil
}

var errStorageMigrateStop = errors.New("storage: the walk stopped")

// The destination's repo/ to active from arriving.
func (self *storageMigrationRun) activate(ctx context.Context, repo *SidecarMigrationRepo) error {
	return self.destination.Repo(repo.RepoId).callLifecycle(ctx, evsActivateCall(repo.RepoId))
}

// The source's repo/ to moved naming the destination's mode, which frees its objects.
func (self *storageMigrationRun) free(ctx context.Context, repo *SidecarMigrationRepo) error {
	if err := self.barrier(ctx, StorageMigrateBarrierFree, repo.RepoId); err != nil {
		return err
	}
	return self.move(ctx, self.source, repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVED, storageMigrateStoreMode(self.migration.Destination.Mode))
}

// The wire's mode of a store.
func storageMigrateStoreMode(mode StorageMode) protocol.EvsStoreMode {
	switch mode {
	case StorageModeHosted:
		return protocol.EvsStoreMode_EVS_STORE_HOSTED
	case StorageModeNetwork:
		return protocol.EvsStoreMode_EVS_STORE_NETWORK
	case StorageModeIsland:
		return protocol.EvsStoreMode_EVS_STORE_ISLAND
	}
	return protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED
}
