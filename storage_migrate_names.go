//go:build !ios_extension && !sidecar_http

// The repos' display names in a merge (§11.12's name clash, §11.13.1; D-EVS-78): read from each log's own config,
// where a clash is found by them, and signed into the destination's before anything moves.
//
//	read      the source's as the inventory is made, so the wizard names each repo, the destination's as clashes are
//	          detected. A repo without a name meets another by its id alone
//	carry     once every clash is answered, one base of the destination's names every repo that moves: as its source
//	          named it, or as keep both does, "notes (Pixel)". Only a device that may sign the destination's settings
//	          names one, so any other is offered no keep both and the names it cannot carry stay with the source
//
// A name is text for a person and changes who may read nothing (config_repo_names.go).

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The names the config at state gives the store's repos, its head read where this client does not hold it.
func (self *StorageMigrationStoreClients) repoNames(ctx context.Context, state *ConfigState) (map[Id]string, error) {
	head := self.Config.heldHead(state)
	if head == nil {
		base := state.Base()
		if base == nil || self.Config.args == nil || self.Config.args.Heads == nil {
			return nil, fmt.Errorf("%w: the selected store's config has no head to read names from", ErrStorageMigrationIncomplete)
		}
		var err error
		if head, err = self.Config.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256()); err != nil {
			return nil, err
		}
	}
	return head.RepoNames()
}

// The writer of names into the config of the store with genesis, nil unless this Sidecar follows that log on an
// Owner's or Admin's device.
func (self *Sidecar) storageMigrationRename(genesis [32]byte) func(ctx context.Context, names map[Id]string) error {
	authority, ok := self.authority().(*ConfigAuthority)
	identity := self.Identity()
	if !ok || identity == nil || authority.client == nil {
		return nil
	}
	state := authority.client.State()
	if state == nil || state.genesisChain != genesis || configServiceSettingsSigner(state, identity.SidecarId) != nil {
		return nil
	}
	return func(ctx context.Context, names map[Id]string) error {
		err := self.saveRepoNames(ctx, names)
		if errors.Is(err, ErrConfigRepoNameInvalid) || errors.Is(err, ErrConfigRepoNamesFull) || errors.Is(err, ErrServiceSettingsSigner) {
			return errors.Join(ErrStorageMergeRefused, err)
		}
		return err
	}
}

// Gives each repo of a merge the name its source's config does.
func (self *storageMigrationRun) readSourceNames(ctx context.Context) error {
	if self.mergeAccess == nil || self.mergeAccess.SourceNames == nil {
		return nil
	}
	names, err := self.mergeAccess.SourceNames(ctx)
	if err != nil {
		return err
	}
	for _, repo := range self.migration.Repos {
		if repo.needsClashDetection() {
			repo.Name = names[repo.RepoId]
		}
	}
	return nil
}

// Signs the names of the repos that move into the destination's config, once for a merge.
func (self *storageMigrationRun) carryNames(ctx context.Context) error {
	migration := self.migration
	if self.mergeAccess == nil || self.mergeAccess.Rename == nil || migration.NamesCarried {
		return nil
	}
	names := map[Id]string{}
	for _, repo := range migration.Repos {
		if repo.Finished() || repo.Name == "" {
			continue
		}
		switch self.routeOf(repo) {
		case storageMigrateRouteMove:
			names[repo.RepoId] = repo.Name
		case storageMigrateRouteKeepBoth:
			if clash := migration.clashOfRepo(repo.RepoId); clash != nil && clash.KeepBothName != "" {
				names[repo.RepoId] = clash.KeepBothName
			}
		}
	}
	if len(names) != 0 {
		// a refused name keeps its repo from nothing: keep both asks again at its own step
		if err := self.mergeAccess.Rename(ctx, names); err != nil && !errors.Is(err, ErrStorageMergeRefused) {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
	}
	migration.NamesCarried = true
	return self.save()
}
