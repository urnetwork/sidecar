//go:build !ios_extension && !sidecar_http

// The repos' display names in a merge (§11.12's name clash, §11.13.1; D-EVS-78): read from each log's own config,
// where a clash is found by them, and signed into the destination's before anything moves.
//
//	read      the source's as the inventory is made, so the wizard names each repo, the destination's as clashes are
//	          detected. A repo without a name meets another by its id alone
//	carry     once every clash is answered, one base of the destination's names every repo that moves: as its source
//	          named it, or as keep both does, "notes (Pixel)". Into a store an export brought back it is that
//	          store's own repo which takes the second name, "notes (export 20 Nov)". Only a device that may sign the destination's settings
//	          names one, so any other is offered no keep both and the names it cannot carry stay with the source
//
// A name is text for a person and changes who may read nothing (config_repo_names.go).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"unicode/utf8"
)

// The names the config at state gives the store's repos.
func (self *StorageMigrationStoreClients) repoNames(ctx context.Context, state *ConfigState) (map[Id]string, error) {
	head, err := self.configHead(ctx, state)
	if err != nil {
		return nil, err
	}
	return head.RepoNames()
}

// The store's config at state, its head read where this client does not hold it.
func (self *StorageMigrationStoreClients) configHead(ctx context.Context, state *ConfigState) (*ConfigHead, error) {
	if head := self.Config.heldHead(state); head != nil {
		return head, nil
	}
	base := state.Base()
	if base == nil || self.Config.args == nil || self.Config.args.Heads == nil {
		return nil, fmt.Errorf("%w: the selected store's config has no head to read", ErrStorageMigrationIncomplete)
	}
	return self.Config.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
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

// The name the store's own config gives one of its devices, "" for none or where that config does not read.
func (self *StorageMigrationStoreClients) deviceName(ctx context.Context, sidecarId Id) string {
	state, err := self.Refresh(ctx)
	if err != nil {
		return ""
	}
	head, err := self.configHead(ctx, state)
	if err != nil {
		return ""
	}
	return configHeadClientNames(head, state)[sidecarId]
}

// What the source is called beside the destination: as the config in use names its device, else as the source's own
// does, which a device that has just joined the destination was named in, else an unnamed one's id cut to its first
// eight digits, so a person can keep both of two repos before naming a device. clients is the source, nil while it is
// not open.
func (self *Sidecar) storageMigrationSourceLabel(ctx context.Context, source StorageStoreRef, clients *StorageMigrationStoreClients) string {
	if source.Name != "" || source.HolderId == nil {
		return source.Name
	}
	if name := self.storageHolderConfigName(*source.HolderId); name != "" {
		return name
	}
	if clients != nil {
		if name := clients.deviceName(ctx, *source.HolderId); name != "" {
			return name
		}
	}
	return source.HolderId.String()[:8]
}

// The source's name a kept-both copy and a merge's suffixes carry.
func (self *storageMigrationRun) sourceLabel() string {
	if label := storageMigrateSourceLabel(self.migration); label != "" || self.mergeAccess == nil {
		return label
	}
	return self.mergeAccess.SourceLabel
}

// Keep both's display name within a name's bound: the repo's own part gives way, the source's stays.
func storageMigrateKeptName(name string, label string) string {
	for {
		kept := StorageMigrateKeepBothName(name, label)
		if name == "" || len(kept) <= DefaultConfigRepoNameSettings().NameMaxByteCount {
			return kept
		}
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
}

// The names keep both signs into the destination's config: the source's repo under the kept name, or under its own with
// the kept name on the destination's (KeepBothHeld).
func (self *SidecarMigrationClash) keptNames() map[Id]string {
	if self.KeepBothHeld && self.WithRepoId != nil {
		return map[Id]string{self.RepoId: self.Name, *self.WithRepoId: self.KeepBothName}
	}
	return map[Id]string{self.RepoId: self.KeepBothName}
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
				maps.Copy(names, clash.keptNames())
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
