//go:build !ios_extension && !sidecar_http

// The settings of a merge between two logs (§11.12's config row, §11.13.1; DESIGN-UI ST9): what the source's config
// names, tags and rules that the destination's does not, offered to a person whose device may sign the destination's
// settings.
//
//	offer    as the inventory is made, both configs are planned against each other (storage_migrate_merge_config.go).
//	         Where the source holds nothing more, nothing is asked and nothing said. Else its config joins the wizard's
//	         list as the singleton it is, merge or skip; settings no review can show, or that this device may not sign,
//	         are listed as left behind
//	sign     the approved items alone, through this device's own config writer: the policy planned, compiled and tested
//	         as ur acl's save is, a document it refuses reopening the clash, then the device names. Two bases at most,
//	         and a run cut between them signs only what is missing
//	stays    the source's config is never cut or freed: it still opens the repos left there. Left behind, it keeps no
//	         bar, since settings are no content that waits

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Reads both logs' settings, and signs into the destination's.
type storageMigrationConfigSeam struct {
	sidecar     *Sidecar
	source      *StorageMigrationStoreClients
	destination *StorageMigrationStoreClients
}

// The config repo a store's log names.
func storageMigrationConfigRepoId(state *ConfigState) (Id, error) {
	acl, err := state.Acl()
	if err != nil {
		return Id{}, err
	}
	repoId, ok := acl.ConfigRepoId()
	if !ok || repoId == (Id{}) {
		return Id{}, fmt.Errorf("%w: a store's log with no config repo", ErrStorageMigrationIncomplete)
	}
	return repoId, nil
}

// See StorageConfigMergeSeam: the newest config of the store whose client repo belongs to.
func (self *storageMigrationConfigSeam) ReadConfig(ctx context.Context, repo *EvsRepo, maxByteCount int64) (*StorageConfigState, error) {
	clients := self.destination
	if repo.Client() == self.source.Evs {
		clients = self.source
	}
	state, err := clients.Refresh(ctx)
	if err != nil {
		return nil, err
	}
	head, err := clients.configHead(ctx, state)
	if err != nil {
		return nil, err
	}
	policy, err := head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, err
	}
	if maxByteCount < int64(len(policy)) {
		return nil, fmt.Errorf("%w: a policy of %d bytes", ErrStorageMergeRefused, len(policy))
	}
	table, err := head.Names()
	if err != nil {
		return nil, err
	}
	config := &StorageConfigState{Policy: policy}
	for _, row := range table.GetNames() {
		if sidecarId, err := IdFromBytes(row.GetSidecarId()); err == nil {
			config.Names = append(config.Names, &StorageConfigName{ClientId: sidecarId, Name: row.GetName()})
		}
	}
	return config, nil
}

// See StorageConfigMergeSeam: what the writer refuses reopens the clash, and anything else waits to be tried again.
func (self *storageMigrationConfigSeam) SignConfig(ctx context.Context, _ *EvsRepo, held []byte, policy []byte, names []*StorageConfigName) error {
	return self.sidecar.signMergedSettings(ctx, held, policy, names)
}

// Signs policy in held's place, and names for the devices the config does not name, each only where it changes the
// config this device's writer follows.
func (self *Sidecar) signMergedSettings(ctx context.Context, held []byte, policy []byte, names []*StorageConfigName) error {
	pending := func(err error) error { return errors.Join(errStorageMigrateSourcePending, err) }
	if !bytes.Equal(held, policy) {
		writer, state, tip, err := self.aclSaveContext(ctx, false)
		if err != nil {
			return pending(err)
		}
		if tip.Head == nil || !tip.Head.fileIs(ConfigHeadPolicyPath, held) {
			// another writer's policy landed since the items were planned, a rule taken out of it perhaps
			return pending(ErrAclSaveStale)
		}
		plan, err := self.aclWriterPlan(ctx, policy, nil, state, tip.Head)
		if err == nil {
			err = plan.Tests.Err()
		}
		if err != nil {
			if ctx.Err() != nil || StoreUnanswered(err) {
				return pending(err)
			}
			return fmt.Errorf("%w: the destination's settings: %w", ErrStorageMergeRefused, err)
		}
		plan.ref = tip
		if _, err := AclSave(ctx, writer, plan); err != nil {
			return pending(err)
		}
	}
	if len(names) == 0 {
		return nil
	}
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return pending(ErrSidecarActNoAuthority)
	}
	writer, state := authority.client.ConfirmedWriter(), authority.client.State()
	if writer == nil || state == nil {
		return pending(ErrSidecarActNoAuthority)
	}
	for _, name := range names {
		if err := ValidateConfigClientName(name.Name, state.TeamScopeLabels()); err != nil {
			return fmt.Errorf("%w: a device's name: %w", ErrStorageMergeRefused, err)
		}
	}
	if _, err := writer.SaveHead(ctx, func(head *ConfigHead) (*ConfigHead, error) {
		return head.withDeviceNames(names)
	}); err != nil && !errors.Is(err, ErrConfigWriterNothing) {
		return pending(err)
	}
	return nil
}

// This head with names added for the devices it does not name; the head itself where it names them all. ErrAclSaveStale
// where another device took one of the names since they were planned.
func (self *ConfigHead) withDeviceNames(names []*StorageConfigName) (*ConfigHead, error) {
	table, err := self.Names()
	if err != nil {
		return nil, err
	}
	edited := proto.Clone(table).(*protocol.ConfigNameTable)
	for _, name := range names {
		if slices.ContainsFunc(edited.Names, func(row *protocol.ConfigName) bool { return bytes.Equal(row.GetSidecarId(), name.ClientId.Bytes()) }) {
			continue
		}
		if slices.ContainsFunc(edited.Names, func(row *protocol.ConfigName) bool { return row.GetName() == name.Name }) {
			return nil, fmt.Errorf("%w: another device has a name the review gave", ErrAclSaveStale)
		}
		edited.Names = append(edited.Names, &protocol.ConfigName{SidecarId: name.ClientId.Bytes(), Name: name.Name})
	}
	if len(edited.Names) == len(table.GetNames()) {
		return self, nil
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(edited)
	if err != nil {
		return nil, err
	}
	return self.WithFile(ConfigHeadNamesPath, data)
}

// Where this run's config merge reads and signs, nil for one it does not offer.
func (self *storageMigrationRun) configSeam() StorageConfigMergeSeam {
	if self.mergeAccess != nil {
		return self.mergeAccess.Config
	}
	return self.engine.args.Config
}

// Lists the source's config among a merge's repos where it holds a name, a tag or a rule the destination's does not.
func (self *storageMigrationRun) offerConfig(ctx context.Context) error {
	if self.mergeAccess == nil || self.mergeAccess.ConfigRepos == nil {
		return nil
	}
	seam := cmp.Or(self.mergeAccess.Config, self.mergeAccess.ReadSettings)
	if seam == nil {
		return nil
	}
	sourceId, destinationId, err := self.mergeAccess.ConfigRepos(ctx)
	if err != nil {
		return err
	}
	if self.migration.repo(sourceId) != nil {
		return nil
	}
	items, _, err := storageConfigPlanOf(ctx, seam, self.source.Repo(sourceId), self.destination.Repo(destinationId), self.sourceLabel(), self.engine.mergeSettings)
	if errors.Is(err, ErrStorageMergeRefused) {
		// settings no review can show stay with their store, and hold up no content
		self.leaveConfig(sourceId, StorageStaysDiffers, err)
		return nil
	}
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(items, func(item *storageConfigItem) bool { return !item.present }) {
		return nil
	}
	if self.mergeAccess.Config == nil {
		if storageBringSettingsMissing(items, storageMigrateHolder(self.migration.Source)) {
			self.leaveConfig(sourceId, StorageStaysRules, nil)
		}
		return nil
	}
	self.migration.Repos = append(self.migration.Repos, &SidecarMigrationRepo{
		RepoId: sourceId, Kind: protocol.RepoKind_REPO_KIND_CONFIG, Admin: true, Step: SidecarMigrationStepInventoried,
	})
	return nil
}

// The next step of a merge's settings: reviewed, then signed. The source's config is neither cut nor freed.
func (self *storageMigrationRun) configStep(ctx context.Context, repo *SidecarMigrationRepo, route storageMigrateRoute) (SidecarMigrationStep, error) {
	if route != storageMigrateRouteMerge {
		return repo.Step, fmt.Errorf("%w: a config moves into another log only by its review", ErrStorageMigrationIncomplete)
	}
	switch repo.Step {
	case SidecarMigrationStepNone, SidecarMigrationStepInventoried, SidecarMigrationStepReview:
		if err := self.reviewed(ctx, repo); err != nil {
			return SidecarMigrationStepReview, err
		}
		return SidecarMigrationStepMerged, self.merge(ctx, repo, route)
	case SidecarMigrationStepMerged:
		return SidecarMigrationStepFreed, nil
	}
	return repo.Step, fmt.Errorf("%w: step %q", ErrStorageMigrationState, repo.Step)
}
