//go:build !sidecar_http && !ios_extension

// The first migration of an upgrade (§7.9's upgrade row; §11.13.1's upgrade and bar rows; D-EVS-80; D-TEAM-36), which
// moves the store this device holds up to the hosted store whole, its log included.
//
//	propose   at each limits answer, and as soon as this device has read its log under that tier, since a device that
//	          starts hears of the plan before its log stands: the tier names the hosted store, this device still uses a
//	          store it holds, an island or the network's, and either it founded that store's log, as api adopts a log
//	          from its founder alone, and api holds no log of the network yet, an island only where no network store is
//	          listed, which moves first (storage_join_hosted.go), or it is an Owner's device whose store
//	          moved down before and api still holds that log's start. The move is recorded pending once, so the bar
//	          shows it, and nothing moves until the person starts it
//	repos     every repo the store's verified config names, the config repo first, listed again at the start and once
//	          the log stopped, so none made meanwhile is left behind. One this device does not administer stops the
//	          move before its log leaves, as a clash naming a device that does
//	follow    another device of a store that moved up takes the hosted store once that has the network's log: api serves
//	          the one of the same Genesis as far as this device verified it, and evs its config repo. After a renewal
//	          both still have the start of a log a device's store keeps, api's ending there and evs's config repo a
//	          tombstone. The holder's own moved answer switches it soonest. It looks itself as well: at a start and a
//	          foreground, when the holder falls silent, then at the wait a redial takes, when the holder is back, and
//	          every Storage.Device.ListenersListInterval while it answers. A holder that came back from a copy of its
//	          store older than the move knows of none, and takes writes that never reach the hosted store
//	withdraw  a tier that falls again before the log was handed over takes the pending proposal back: the store is
//	          where the network's content belongs
//
// An island whose network's hosted log is another store's joins that log and merges into it (storage_join_hosted.go).
//
// Incomplete: a store another device founded, whose founder must hand it over.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Records the upgrade's whole move where one is due and withdraws one no longer due (the file header). Nil with no
// error for neither.
func (self *Sidecar) proposeStoreUpgrade(ctx context.Context, engine *StorageMigrationEngine, identity *SidecarIdentity, inUse StorageStoreRef, initialized bool, state *ConfigState) (*SidecarMigration, error) {
	if !self.storageModeKnown() {
		return nil, nil
	}
	current := self.currentStoreRef()
	if !storageRefHosted(current) {
		if err := engine.withdrawUpgrades(inUse); err != nil {
			return nil, err
		}
		return self.proposeStoreDowngrade(ctx, engine, identity, current, inUse, initialized, state)
	}
	if err := engine.withdrawPending(SidecarMigrationDowngrade, SidecarMigrationLapse); err != nil {
		return nil, err
	}
	proposal := storageMoveUpgradeProposal(identity.SidecarId, inUse, initialized, state)
	if proposal == nil {
		return nil, nil
	}
	if inUse.Mode == StorageModeIsland && !self.storageJoinIslandFirst() {
		// the network store moves up first, and this island then merges into it (storage_join_hosted.go)
		return nil, engine.withdrawPending(SidecarMigrationUpgrade)
	}
	recorded, err := engine.List()
	if err != nil {
		return nil, err
	}
	for _, migration := range recorded {
		if storageMoveSameProposal(migration, proposal, true) {
			return migration, nil
		}
	}
	if self.sidecarApi == nil {
		return nil, nil
	}
	held, err := self.sidecarApi.ReadConfigProjection(ctx, 0)
	var refused *SidecarApiError
	if errors.As(err, &refused) && refused.localStore() {
		// a log that a device's store keeps since before the plan: api holds none until this move brings it
		held, err = &ConfigProjection{}, nil
	}
	if err != nil {
		// api did not say: the next answer asks again
		return nil, nil
	}
	if !storageMoveUpgradeTaken(identity.SidecarId, self.storageGraceOwnerDevice(), held, state) {
		return nil, nil
	}
	repos, err := self.storageWholeReposOf(state, identity.SidecarId)
	if err != nil {
		return nil, err
	}
	proposal.Repos, proposal.Count = repos, self.EvsClient() != nil
	return storageMoveProposeOnce(ctx, engine, proposal, true)
}

// Offers the move between this device's store and the hosted one, up or down, that the tier asks for once the log this
// device follows stands: the limits' answer that named the tier may have come before it, and the next is an hour away.
// It looks again no sooner than interval after the last look, since the way up asks api. Under the join's passLock.
func (self *Sidecar) offerTierMove(ctx context.Context, interval time.Duration) {
	component, join := self.storageComponent(), self.storageJoin()
	if component == nil || !component.holdsStores() {
		return
	}
	if _, confined := component.fs.(storageIndexerVolume); confined {
		return
	}
	inUse, initialized := self.storageJoinInUse()
	if !initialized || storageRefHosted(inUse) == storageRefHosted(self.currentStoreRef()) {
		return
	}
	if _, err := self.verifiedConfigState(); err != nil {
		// no verified state yet: nothing is known to be due
		return
	}
	now := self.clock.Now()
	if !join.tierMoveOfferedAt.IsZero() && now.Before(join.tierMoveOfferedAt.Add(interval)) {
		return
	}
	join.tierMoveOfferedAt = now
	if _, err := self.ProposeStorageMoves(ctx); err != nil {
		self.log.Warningf("[storage]the move the plan asks for was not recorded: %s", err)
	}
}

// Whether api takes the log state is from thisId: with no log of its own, from the device that founded it, and after a
// renewal, which finds api at the start of the same log (QD-1569), from an Owner's. Any other log api holds is another
// store's, which this one joins by a merge.
func storageMoveUpgradeTaken(thisId Id, owner bool, held *ConfigProjection, state *ConfigState) bool {
	if held.Tip == nil && len(held.SignedGenesis) == 0 {
		return bytes.Equal(state.Genesis().GetOwnerSidecarId(), thisId.Bytes())
	}
	return owner && len(held.SignedGenesis) != 0 && bridge.GenesisChain(held.SignedGenesis) == state.genesisChain && state.OnChain(held.Tip)
}

// The upgrade's proposal: the store thisId holds and uses, whole into the hosted store. Nil where it does not hold.
func storageMoveUpgradeProposal(thisId Id, inUse StorageStoreRef, initialized bool, state *ConfigState) *StorageMigrationProposal {
	if state == nil || !initialized || (inUse.Mode != StorageModeIsland && inUse.Mode != StorageModeNetwork) ||
		inUse.HolderId == nil || *inUse.HolderId != thisId || !storageJoinStateOf(state, inUse) {
		return nil
	}
	source := inUse.clone()
	source.GenesisSha256 = bytes.Clone(state.genesisChain[:])
	return &StorageMigrationProposal{
		Reason:       SidecarMigrationUpgrade,
		Source:       source,
		Destinations: []StorageStoreRef{{Mode: StorageModeHosted, GenesisSha256: bytes.Clone(state.genesisChain[:])}},
	}
}

// A whole move's repos as state lists them, each under the name this device's config gives it.
func (self *Sidecar) storageWholeReposOf(state *ConfigState, sidecarId Id) ([]*SidecarMigrationRepo, error) {
	repos, err := storageMigrationWholeReposFrom(state, sidecarId, self.clock.Now())
	if err != nil {
		return nil, err
	}
	names, _ := self.RepoNames()
	inUse, _ := self.storageJoinInUse()
	limits, _ := self.StorageLimits()
	closed := storageHostedLogClosed(inUse, limits)
	for _, repo := range repos {
		repo.Name = names[repo.RepoId]
		if closed && repo.Joins {
			repo.Joins, repo.Own, repo.Error = false, false, errStorageWholeLogClosed.Error()
		}
	}
	return repos, nil
}

// Whether inUse is the hosted store of a network whose plan has ended, whose log takes no entry until the network's own
// store holds it (§7.9's downgrade row). A local Pro's log takes entries up to its stop (QD-1933).
func storageHostedLogClosed(inUse StorageStoreRef, limits *QuotaLimits) bool {
	return storageRefHosted(inUse) && limits != nil && limits.Tier == storageTierCommunity
}

// A whole move's repos: the config repo, then every other repo state names, each this device's to move where it may
// read and administer it at that state, and what the log takes of a statement by which it joins the admins of one it
// may not.
func storageMigrationWholeReposFrom(state *ConfigState, sidecarId Id, now time.Time) ([]*SidecarMigrationRepo, error) {
	repos, err := storageMigrationReposFrom(state, sidecarId, now)
	if err != nil {
		return nil, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	if configRepoId, ok := acl.ConfigRepoId(); ok {
		repos = append([]*SidecarMigrationRepo{{RepoId: configRepoId, Kind: protocol.RepoKind_REPO_KIND_CONFIG}}, repos...)
	}
	for _, repo := range repos {
		access := acl.EvsAccess(AclSidecarSubject(sidecarId), repo.RepoId, AclTokenAudienceEvs, now)
		if row := acl.Repo(repo.RepoId); row != nil {
			// the rows may not hold the config repo
			repo.Kind = row.GetKind()
		}
		repo.Admin = access.Rights.Has(AclEvsAdmin | AclEvsRead)
		if repo.Admin {
			repo.AdminDeviceId = nil
			continue
		}
		repo.Joins = acl.takesRepoAdmin(sidecarId, repo.RepoId, state.Pin().GetVersion()+1, now)
		repo.Own = repo.Joins && access.Rights.Has(AclEvsRead) && acl.repos[repo.RepoId].ownerBound()
	}
	return repos, nil
}

// Whether the log would take sidecarId's own statement at position n that it joins repoId's admins (§8.8's RepoAdmin
// row).
func (self *AclState) takesRepoAdmin(sidecarId Id, repoId Id, n uint64, now time.Time) bool {
	_, err := self.checkRepoAdmin(&AclStatement{
		Type: bridge.SignedType_SIGNED_REPO_ADMIN, Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: sidecarId}},
		N: n, TimeMs: now.UnixMilli(),
	}, &protocol.RepoAdmin{RepoId: repoId.Bytes(), SidecarId: sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD})
	return err == nil
}

// The store of another device's this device still uses though the tier names the hosted one: it may have moved up. Nil
// for any other.
func (self *Sidecar) remoteStoreBeforeUpgrade() (StorageStoreRef, *storageRemoteStore) {
	if !self.storageModeKnown() || !storageRefHosted(self.currentStoreRef()) || self.sidecarApi == nil {
		return StorageStoreRef{}, nil
	}
	inUse, initialized := self.storageJoinInUse()
	identity := self.currentIdentity()
	if !initialized || identity == nil || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil ||
		*inUse.HolderId == identity.SidecarId || len(inUse.GenesisSha256) != sha256.Size {
		return StorageStoreRef{}, nil
	}
	remote := self.storageRemoteInUse()
	if remote == nil {
		return StorageStoreRef{}, nil
	}
	return inUse, remote
}

// Looks whether the store of another device's that this device still uses moved up (the file header's follow row), and
// answers the wait before the next look; false where this device uses none, or took the hosted store now. Each pass looks
// while the holder is silent. While it answers a pass looks once its time came, or at once where now, a person having
// opened the app. Under the join's passLock.
func (self *Sidecar) lookForStoreUpgrade(ctx context.Context, settings *SidecarStorageSettings, interval time.Duration, now bool) (time.Duration, bool) {
	join := self.storageJoin()
	_, remote := self.remoteStoreBeforeUpgrade()
	if remote == nil {
		join.upgradeLookAt = time.Time{}
		return 0, false
	}
	if wait := join.upgradeLookAt.Sub(self.clock.Now()); remote.silentFor() == nil && !now && 0 < wait {
		return wait, true
	}
	defaults := DefaultSidecarStorageSettings()
	least := cmp.Or(max(settings.HolderRetryInterval, 0), defaults.HolderRetryInterval)
	most := max(least, cmp.Or(max(settings.HolderRetryMaxInterval, 0), defaults.HolderRetryMaxInterval))
	readCtx, cancel := context.WithTimeout(ctx, least)
	err := self.followStoreUpgrade(readCtx)
	cancel()
	if err != nil && ctx.Err() == nil {
		self.log.Infof("[storage]whether the store another device holds moved up is not known yet: %s", err)
	}
	if _, remote = self.remoteStoreBeforeUpgrade(); remote == nil {
		join.upgradeLookAt = time.Time{}
		return 0, false
	}
	if silentFor := remote.silentFor(); silentFor != nil {
		// by how long it has been away, so no other wake puts the next look off; once it is back this look counts for the
		// shortest wait alone, since what comes back may be an older copy
		join.upgradeLookAt = self.clock.Now().Add(min(least, interval))
		return min(max(least, *silentFor), most, interval), true
	}
	wait := interval
	if err != nil {
		wait = join.nextRetry(settings, interval)
	} else {
		join.resetRetry()
	}
	join.upgradeLookAt = self.clock.Now().Add(wait)
	return wait, true
}

// Has this device follow a store another device held up to the hosted store (the file header's follow row).
func (self *Sidecar) followStoreUpgrade(ctx context.Context) error {
	inUse, remote := self.remoteStoreBeforeUpgrade()
	if remote == nil {
		return nil
	}
	held, err := self.sidecarApi.ReadConfigProjection(ctx, 0)
	var refused *SidecarApiError
	if errors.As(err, &refused) && refused.localStore() {
		// a device's store keeps the log still
		return nil
	}
	if err != nil {
		return err
	}
	if held.Tip == nil || len(held.SignedGenesis) == 0 {
		return nil
	}
	if genesis := bridge.GenesisChain(held.SignedGenesis); !bytes.Equal(genesis[:], inUse.GenesisSha256) {
		return nil
	}
	if state, err := self.verifiedConfigState(); err == nil && bytes.Equal(state.genesisChain[:], inUse.GenesisSha256) &&
		held.Tip.GetVersion() < state.Pin().GetVersion() {
		return nil
	}
	serves, err := self.hostedConfigServed(ctx, held.SignedGenesis)
	if err != nil || !serves {
		return err
	}
	_, err = self.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted})
	return err
}

// Whether the hosted store serves this device the config repo of signedGenesis's log: one that moved down is a
// tombstone there, and one still on its way up is arriving.
func (self *Sidecar) hostedConfigServed(ctx context.Context, signedGenesis []byte) (bool, error) {
	log, err := NewConfigLog(nil, signedGenesis)
	if err != nil {
		return false, err
	}
	repoId, err := IdFromBytes(log.State().Genesis().GetConfigRepoId())
	if err != nil {
		return false, err
	}
	return self.hostedRepoServed(ctx, repoId)
}

// Whether the hosted store serves this device a repo that is to have moved up: one that has not is not there, and one still
// on its way is arriving.
func (self *Sidecar) hostedRepoServed(ctx context.Context, repoId Id) (bool, error) {
	return self.askHostedRepoServed(ctx, repoId, true)
}

// hostedRepoServed, whose read goes again after a refusal that refuses nothing only where again.
func (self *Sidecar) askHostedRepoServed(ctx context.Context, repoId Id, again bool) (bool, error) {
	served, _, err := self.askHostedRepo(ctx, repoId, again)
	return served, err
}

// askHostedRepoServed, and of a repo that is not served whether the move of its whole store is bringing it there.
func (self *Sidecar) askHostedRepo(ctx context.Context, repoId Id, again bool) (served bool, arriving bool, err error) {
	err = self.readHostedRepo(ctx, repoId, again)
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) {
		refusal, _ := EvsErrorOf(err)
		return false, refusal.Arriving, nil
	}
	return err == nil, false, err
}

// Whether the hosted store says that the repo moved away from it, as the network's store takes each along as it moves down,
// or that the move of a whole store brings it back. Of a repo it never had, or one still in the making, it says something
// else. Asked once.
func (self *Sidecar) hostedRepoMoved(ctx context.Context, repoId Id) (bool, error) {
	err := self.readHostedRepo(ctx, repoId, false)
	if refusal, ok := EvsErrorOf(err); ok && (refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED || refusal.Arriving) {
		return true, nil
	}
	if storageFollowedAnswered(err) {
		return false, nil
	}
	return false, err
}

// One read of the repo's refs at the hosted store, for what it says of the repo.
func (self *Sidecar) readHostedRepo(ctx context.Context, repoId Id, again bool) error {
	handle := self.StoreHandle(StorageStoreRef{Mode: StorageModeHosted})
	if err := handle.Err(); err != nil {
		return err
	}
	// calls of its own: an app that starts with no log kept has no evs client before a store that answers gives it one
	calls := &evsHttp{settings: self.settings.Evs, clock: self.clock}
	calls.setEndpoint(handle.Evs())
	return calls.callMessage(ctx, &evsCall{
		route: "GET /evs/v1/repos/{repo_id}/refs", method: http.MethodGet, path: "/evs/v1/repos/" + evsUrlId(repoId) + "/refs",
		repoId: repoId, role: evsScopeRead, retry: again,
	}, &protocol.EvsRefsReply{})
}

// Takes back each upgrade no one started, its tier having fallen again: the whole move up, and an island's merge into
// the hosted log whose join never came about, this device still using that island (inUse).
func (self *StorageMigrationEngine) withdrawUpgrades(inUse StorageStoreRef) error {
	if err := self.withdrawPending(SidecarMigrationUpgrade); err != nil {
		return err
	}
	migrations, err := self.List()
	if err != nil {
		return err
	}
	for _, migration := range migrations {
		if !migration.Whole && migration.Reason == SidecarMigrationUpgrade && storageMoveSameRef(migration.Source, inUse) {
			if err := self.withdrawMigration(migration); err != nil {
				return err
			}
		}
	}
	return nil
}

// Takes back each whole move of reasons that no one started, the tier that named its destination having changed.
func (self *StorageMigrationEngine) withdrawPending(reasons ...SidecarMigrationReason) error {
	migrations, err := self.List()
	if err != nil {
		return err
	}
	for _, migration := range migrations {
		if !migration.Whole || !slices.Contains(reasons, migration.Reason) || migration.State != SidecarMigrationPending || migration.LogHandedOver {
			continue
		}
		if err := self.withdraw(migration.MigrationId); err != nil {
			return err
		}
	}
	return nil
}

// Takes back migration where no one started it.
func (self *StorageMigrationEngine) withdrawMigration(migration *SidecarMigration) error {
	if migration.State != SidecarMigrationPending || migration.LogHandedOver {
		return nil
	}
	return self.withdraw(migration.MigrationId)
}

// Removes a pending migration's record, one a run has claimed since excepted.
func (self *StorageMigrationEngine) withdraw(migrationId Id) error {
	release, err := self.claimRun(migrationId)
	if err != nil {
		return nil
	}
	defer release()
	migration, err := self.Get(migrationId)
	if err != nil || migration.State != SidecarMigrationPending {
		return nil
	}
	if err := self.args.Store.Remove(storageMigrateRecordName(migrationId)); err != nil {
		return err
	}
	self.stateLock.Lock()
	delete(self.byId, migrationId)
	self.stateLock.Unlock()
	if changed := self.args.Changed; changed != nil {
		changed()
	}
	return nil
}
