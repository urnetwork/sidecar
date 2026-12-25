//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
)

// Provides the source fence and destination grant writer for a confirmed migration.
type StorageMigrationMergeAuthority struct {
	// FreezeSource drains the selected source's writers and holds the repo fenced until the returned release.
	FreezeSource func(ctx context.Context, source StorageStoreRef, migrationId Id, repoId Id) (release func(), err error)
	// RefileGrants uses the two verified store views and the destination log to file admissible grants idempotently.
	RefileGrants func(
		ctx context.Context,
		source *StorageMigrationStoreClients,
		destination *StorageMigrationStoreClients,
		migrationId Id,
		repoId Id,
	) error
	// The merge of this device's own store into the hosted store (storage_upgrade_second.go): its source is opened as
	// openStorageMergeSource does, and opened is given both stores' clients.
	opened func(source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients)
}

// Opens the verified clients needed by the engine's cross-log merge.
// A delivery-only resume opens the destination and uses the already recorded decisions.
func (self *Sidecar) ScopedStorageMigrationAccess(authority StorageMigrationMergeAuthority) StorageMigrationMergeAccessFunction {
	return func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationMergeAccess, error) {
		var sourceGenesis, destinationGenesis [sha256.Size]byte
		if len(source.GenesisSha256) != len(sourceGenesis) || len(destination.GenesisSha256) != len(destinationGenesis) ||
			bytes.Equal(source.GenesisSha256, destination.GenesisSha256) {
			return nil, fmt.Errorf("%w: a merge requires both trusted store Geneses", ErrStorageMigrationIncomplete)
		}
		copy(sourceGenesis[:], source.GenesisSha256)
		copy(destinationGenesis[:], destination.GenesisSha256)
		if sourceGenesis == ([sha256.Size]byte{}) || destinationGenesis == ([sha256.Size]byte{}) {
			return nil, fmt.Errorf("%w: a merge requires both trusted store Geneses", ErrStorageMigrationIncomplete)
		}
		if sourceNeeded && (authority.FreezeSource == nil || authority.RefileGrants == nil) {
			return nil, fmt.Errorf("%w: a merge needs a source write fence and a destination grant writer", ErrStorageMigrationIncomplete)
		}
		target, err := self.OpenStorageMergeDestination(ctx, destination)
		if err != nil {
			return nil, err
		}
		access := &StorageMigrationMergeAccess{Destination: target.Evs, Close: target.Close}
		groups := &StorageMigrateGkmCarryArgs{
			Destination: target.Gkm, SourceGenesis: sourceGenesis, DestinationGenesis: destinationGenesis,
		}
		var from *StorageMigrationStoreClients
		if sourceNeeded {
			openSource := self.OpenStorageMigrationStore
			if authority.opened != nil {
				openSource = self.openStorageMergeSource
			}
			old, err := openSource(ctx, source)
			if err != nil {
				target.Close()
				return nil, err
			}
			from = old
			access.Source = old.Evs
			access.Close = func() {
				old.Close()
				target.Close()
			}
			groups.Source = old.Gkm
			groups.FreezeSource = func(ctx context.Context, migrationId Id, repoId Id) (func(), error) {
				if _, err := old.Refresh(ctx); err != nil {
					return nil, err
				}
				if _, err := target.Refresh(ctx); err != nil {
					return nil, err
				}
				return authority.FreezeSource(ctx, source.clone(), migrationId, repoId)
			}
			access.Readmit = func(ctx context.Context) ([]*StorageMigrateReadmit, error) {
				from, err := old.Refresh(ctx)
				if err != nil {
					return nil, err
				}
				to, err := target.Refresh(ctx)
				if err != nil {
					return nil, err
				}
				return StorageMigrateReadmitList(from, to), nil
			}
			access.RefileGrants = func(ctx context.Context, migrationId Id, repoId Id) error {
				if _, err := old.Refresh(ctx); err != nil {
					return err
				}
				if _, err := target.Refresh(ctx); err != nil {
					return err
				}
				return authority.RefileGrants(ctx, old, target, migrationId, repoId)
			}
		}
		keys, err := NewStorageMigrateVerifiedGkmKeys(groups)
		if err != nil {
			access.Close()
			return nil, err
		}
		access.Keys = keys
		if authority.opened != nil && sourceNeeded {
			authority.opened(from, target)
		}
		return access, nil
	}
}
