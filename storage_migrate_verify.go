//go:build !ios_extension && !sidecar_http

// A repo's verification, activation and free (§11.13.1's verify row; §11.12's Migration's cut row): the destination's
// objects against the source's list by SHA-256, both lists walked a page at a time in key order, so neither is held
// whole and no object's bytes are read here. An object the destination lacks or holds with other bytes stops that repo
// as a clash naming the object, the source moved back to active (POST .../move to ACTIVE) and otherwise untouched;
// nothing a clash stops, or the person skips, is freed. A match moves the source's repo to moved naming the
// destination's mode, which frees its objects by the shred's phases under the migration's id (evsservice/shred.go).
//
// The destination stays arriving while its admin lists it for verification. Each signed statement is compared byte
// for byte via its SHA-256, as are the path maps, reseed markers, segments and slots.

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

// Files a merge's ref boundaries after verification, then moves the destination's repo/ from arriving to active.
func (self *storageMigrationRun) activate(ctx context.Context, repo *SidecarMigrationRepo) error {
	migration := self.migration
	if self.merge != nil && !migration.AdmissionsPrepared {
		readmit, err := self.merge.Readmit(ctx)
		if err != nil {
			return err
		}
		migration.Readmit = cloneStorageMigrateReadmit(readmit)
		migration.AdmissionsPrepared = true
		if err := self.save(); err != nil {
			return err
		}
	}
	if self.keys != nil {
		if err := self.keys.PrepareDeliveries(ctx, migration.MigrationId, repo.RepoId); err != nil {
			return err
		}
	}
	if self.merge != nil && !repo.BoundaryFiled {
		mirror, err := self.mirror(repo.RepoId)
		if err != nil {
			return err
		}
		filed, err := self.destination.Repo(repo.RepoId).FileMoved(ctx, &EvsMovedFileArgs{
			MigrationId: migration.MigrationId, SourceGenesisSha256: migration.Source.GenesisSha256, Mirror: mirror.Store(),
		})
		if err != nil {
			return err
		}
		for _, ref := range filed {
			if ref.Refused != nil {
				return fmt.Errorf("file boundary for ref %s: %w", ref.RefId, ref.Refused)
			}
		}
		repo.BoundaryFiled = true
		if err := self.save(); err != nil {
			return err
		}
	}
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
