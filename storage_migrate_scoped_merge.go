//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// Provides the source fence and destination grant writer for a confirmed migration.
type StorageMigrationMergeAuthority struct {
	// FreezeSource drains the selected source's writers and holds the repo fenced until the returned release.
	FreezeSource func(ctx context.Context, source StorageStoreRef, migrationId Id, repoId Id) (release func(), err error)
	// CreateRepo files the repo's RepoCreate in the destination's log before the destination places it, idempotently.
	CreateRepo func(
		ctx context.Context,
		source *StorageMigrationStoreClients,
		destination *StorageMigrationStoreClients,
		migrationId Id,
		repoId Id,
	) error
	// CheckReaders judges who could read a repo in the destination's targetId, which it is merged into.
	CheckReaders func(
		ctx context.Context,
		source *StorageMigrationStoreClients,
		destination *StorageMigrationStoreClients,
		migrationId Id,
		repoId Id,
		targetId Id,
	) error
	// RefileGrants uses the two verified store views and the destination log to file admissible grants idempotently.
	RefileGrants func(
		ctx context.Context,
		source *StorageMigrationStoreClients,
		destination *StorageMigrationStoreClients,
		migrationId Id,
		repoId Id,
	) error
	// The merge of this device's own store into the hosted store (storage_upgrade_second.go): its source is opened as
	// openStorageMergeSource does, and opened is given both stores' clients. It has no CreateRepo and no CheckReaders: it
	// files each repo and asks the person for its readers before it copies any (storage_second_enter.go).
	opened func(source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients)
}

// Whether it has all that a merge which reads its source is asked for.
func (self StorageMigrationMergeAuthority) whole() bool {
	if self.FreezeSource == nil || self.RefileGrants == nil {
		return false
	}
	return self.opened != nil || self.CreateRepo != nil && self.CheckReaders != nil
}

// Has this device's own clients, where destination is the store they use, take the group that a merge gave the repo there
// (§10.5's merge row): the person's next write to the repo can come before this device's next sync. A client that cannot
// take it now takes it at that sync, or as gkm refuses the old group.
func (self *Sidecar) takeMovedRepo(ctx context.Context, destination StorageStoreRef, repoId Id) {
	inUse, initialized := self.storageJoinInUse()
	client := self.EvsClient()
	if !initialized || client == nil || storageMigrateHolder(inUse) != storageMigrateHolder(destination) ||
		storageMigrationEndpointMode(inUse.Mode) != storageMigrationEndpointMode(destination.Mode) {
		return
	}
	keys, ok := client.args.Gkm.(interface {
		AdoptReform(ctx context.Context, repoId Id) (bool, error)
	})
	if !ok {
		return
	}
	if _, err := keys.AdoptReform(ctx, repoId); err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[storage]this device takes the keys of a moved repo later: %v", err)
	}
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
		if sourceNeeded && !authority.whole() {
			return nil, fmt.Errorf("%w: a merge needs a source write fence, a destination repo writer, a judge of its readers and a grant writer", ErrStorageMigrationIncomplete)
		}
		target, err := self.OpenStorageMergeDestination(ctx, destination)
		if err != nil {
			return nil, err
		}
		access := &StorageMigrationMergeAccess{
			Destination: target.Evs, Close: target.Close, TargetKeys: target.copyHeldKeys,
			Repos: func(ctx context.Context) ([]*SidecarMigrationRepo, error) {
				state, err := target.Refresh(ctx)
				if err != nil {
					return nil, err
				}
				repos, err := storageMigrationReposFrom(state, target.driver.expected.SidecarId, self.clock.Now())
				if err != nil {
					return nil, err
				}
				names, err := target.repoNames(ctx, state)
				if err != nil {
					return nil, err
				}
				for _, repo := range repos {
					repo.Name = names[repo.RepoId]
				}
				if repoId, err := storageMigrationConfigRepoId(state); err == nil {
					repos = append(repos, &SidecarMigrationRepo{RepoId: repoId, Kind: protocol.RepoKind_REPO_KIND_CONFIG})
				}
				return repos, nil
			},
			Rename: self.storageMigrationRename(destinationGenesis), SourceLabel: self.storageMigrationSourceLabel(ctx, source, nil),
			Moved: func(ctx context.Context, repoId Id) { self.takeMovedRepo(ctx, destination, repoId) },
		}
		groups := &StorageMigrateGkmCarryArgs{
			Destination: target.Gkm, SourceGenesis: sourceGenesis, DestinationGenesis: destinationGenesis,
			CatchUp: target.catchUpKeys,
		}
		var from *StorageMigrationStoreClients
		if sourceNeeded {
			openSource := func(ctx context.Context, ref StorageStoreRef) (*StorageMigrationStoreClients, error) {
				return self.openStorageMigrationStore(ctx, ref, true)
			}
			if authority.opened != nil {
				openSource = self.openStorageMergeSource
			}
			old, err := openSource(ctx, source)
			if err != nil {
				target.Close()
				return nil, err
			}
			from = old
			access.Source, access.SourceLabel = old.Evs, self.storageMigrationSourceLabel(ctx, source, old)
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
			settings := &storageMigrationConfigSeam{sidecar: self, source: old, destination: target}
			access.ReadSettings = settings
			if access.Rename != nil {
				access.Config = settings
			}
			access.ConfigRepos = func(ctx context.Context) (Id, Id, error) {
				repoIds := [2]Id{}
				for i, clients := range []*StorageMigrationStoreClients{old, target} {
					state, err := clients.Refresh(ctx)
					if err != nil {
						return Id{}, Id{}, err
					}
					if repoIds[i], err = storageMigrationConfigRepoId(state); err != nil {
						return Id{}, Id{}, err
					}
				}
				return repoIds[0], repoIds[1], nil
			}
			access.SourceRepos = func(ctx context.Context) ([]*SidecarMigrationRepo, error) {
				state, err := old.Refresh(ctx)
				if err != nil {
					return nil, err
				}
				return storageMigrationReposFrom(state, old.driver.expected.SidecarId, self.clock.Now())
			}
			if authority.CheckReaders != nil {
				access.CheckReaders = func(ctx context.Context, migrationId Id, repoId Id, targetId Id) error {
					return authority.CheckReaders(ctx, old, target, migrationId, repoId, targetId)
				}
			}
			access.MergeVault = self.storageMigrationVaultMerge(old, target, sourceGenesis)
			access.SourceNames = func(ctx context.Context) (map[Id]string, error) {
				state, err := old.Refresh(ctx)
				if err != nil {
					return nil, err
				}
				return old.repoNames(ctx, state)
			}
			if authority.CreateRepo != nil {
				access.CreateRepo = func(ctx context.Context, migrationId Id, repoId Id) error {
					return authority.CreateRepo(ctx, old, target, migrationId, repoId)
				}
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
