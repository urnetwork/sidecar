//go:build !sidecar_http && !ios_extension

// The first migration of an upgrade (§7.9's upgrade row; §11.13.1's upgrade and bar rows; D-EVS-80; D-TEAM-36), which
// moves the store this device holds up to the hosted store whole, its log included.
//
//	offer     the storage's page offers the move, and it is recorded and driven by the one runner (storage_move_run.go,
//	          storage_upgrade.go): nothing of it is recorded before the person's yes
//	repos     every repo the store's verified config names, the config repo first, listed again at the start and once
//	          the log stopped, so none made meanwhile is left behind. One this device does not administer stops the
//	          move before its log leaves, as a clash naming a device that does
//	follow    another device of a store that moved up takes the hosted store once that has the network's log: api serves
//	          the one of the same Genesis as far as this device verified it, and evs its config repo. After a renewal
//	          both still have the start of a log a device's store keeps, api's ending there and evs's config repo a
//	          tombstone. The holder's own moved answer switches it soonest. It looks itself as well: at a start and a
//	          foreground, when the holder falls silent, then at the wait a redial takes, when the holder is back, and
//	          every Storage.Device.ListenersListInterval while it answers. The log reaches api just before the config repo
//	          reaches evs, and api's answer that names the hosted store has this device look right then: between the two it
//	          looks again soon (toldWait). A holder that came back from a copy of its store older than the move knows of
//	          none, and takes writes that never reach the hosted store. What the device had waiting for the held store goes
//	          first, as the hosted one has no queue (queueGoesFirst)
//	withdraw  a tier that falls again takes back the merge of an island whose join to the hosted log never came about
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

// The hosted store has the network's log, and the config repo, which follows it at once, isn't there yet.
var errStorageConfigArrives = errors.New("storage: the hosted store has the network's log, and its config repo is still on the way")

// Withdraws what the plan no longer asks for, and records the move down where one is due (storage_migrate_downgrade.go).
// The move up is recorded by the person's yes alone, on the page that offers it (StorageMoves.Start). Nil with no error
// for none.
func (self *Sidecar) proposeTierMove(ctx context.Context, engine *StorageMigrationEngine, identity *SidecarIdentity, inUse StorageStoreRef, initialized bool, state *ConfigState) (*SidecarMigration, error) {
	if !self.storageModeKnown() {
		return nil, nil
	}
	current := self.currentStoreRef()
	if storageRefHosted(current) || storageRefHosted(inUse) && self.storageLogAwaited() {
		// the plan keeps the storage with the hosted store, which this device still uses, though its log is not back yet
		return nil, engine.withdrawPending(SidecarMigrationDowngrade, SidecarMigrationLapse)
	}
	if err := engine.withdrawUpgrades(inUse); err != nil {
		return nil, err
	}
	if initialized && !storageRefHosted(inUse) {
		// the storage came home, here or to another device, so a move down that nobody said yes to here has nothing left to move
		return nil, engine.withdrawPending(SidecarMigrationDowngrade, SidecarMigrationLapse)
	}
	return self.proposeStoreDowngrade(ctx, engine, identity, current, inUse, initialized, state)
}

// Offers the move down that the tier asks for once the log this device follows stands: the limits' answer that named the
// tier may have come before it, and the next is an hour away. It looks again no sooner than interval after the last look.
// Under the join's passLock.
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

// Whether inUse is the hosted store of a network whose plan has ended and whose log takes no entry: our servers don't
// hold that log any more, or don't let it go home. One that can go home takes entries up to its stop (owner decision
// 1188), as a local Pro's does (QD-1933), so this device can still join the admins of what the person's others made.
func storageHostedLogClosed(inUse StorageStoreRef, limits *QuotaLimits) bool {
	return storageRefHosted(inUse) && limits != nil && limits.Tier == storageTierCommunity && !limits.StorageHomeOpen
}

// A whole move's repos: the config repo, then every other repo state names, each this device's to move where it may
// read and administer it at that state, and what the log takes of a statement by which it joins the admins of one it
// may not. A deleted one isn't among them: its store refuses every read of it, so it stays there, deleted, until its
// restore window ends (storageRestorableRepos), and a move neither asks about it nor waits for it.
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
	repos = slices.DeleteFunc(repos, func(repo *SidecarMigrationRepo) bool { return storageSecondDeleted(acl.Repo(repo.RepoId)) })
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
		repo.Stays = storageRepoStays(state, acl.Repo(repo.RepoId), sidecarId)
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
// opened the app, and soon again while the move has yet to bring the config repo. Under the join's passLock.
func (self *Sidecar) lookForStoreUpgrade(ctx context.Context, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings, now bool) (time.Duration, bool) {
	join, interval := self.storageJoin(), device.ListenersListInterval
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
	if errors.Is(err, errStorageQueueFirst) {
		self.log.Infof("[storage]the store another device holds moved up and stays in use for now: %s", err)
	} else if err != nil && ctx.Err() == nil {
		self.log.Infof("[storage]whether the store another device holds moved up is not known yet: %s", err)
	}
	arrives := errors.Is(err, errStorageConfigArrives)
	if !arrives {
		join.toldRetry = 0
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
	switch {
	case arrives:
		wait = join.toldWait(settings, device)
	case err != nil:
		wait = join.nextRetry(settings, interval)
	default:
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
	if serves, err := self.hostedConfigServed(ctx, held.SignedGenesis); err != nil || !serves {
		return err
	}
	if err := self.queueGoesFirst(); err != nil {
		return err
	}
	_, err = self.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted})
	return err
}

// Whether the hosted store serves this device the config repo of signedGenesis's log. One that moved down is a tombstone
// there. One that has yet to come, or is arriving, is errStorageConfigArrives.
func (self *Sidecar) hostedConfigServed(ctx context.Context, signedGenesis []byte) (bool, error) {
	log, err := NewConfigLog(nil, signedGenesis)
	if err != nil {
		return false, err
	}
	repoId, err := IdFromBytes(log.State().Genesis().GetConfigRepoId())
	if err != nil {
		return false, err
	}
	err = self.readHostedRepo(ctx, repoId, true)
	refusal, refused := EvsErrorOf(err)
	switch {
	case !refused:
		return err == nil, err
	case refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND:
		return false, errStorageConfigArrives
	case refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED:
		return false, nil
	}
	return false, err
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

// Takes back each island's merge into the hosted log whose join never came about before the tier fell again, this device
// still using that island (inUse).
func (self *StorageMigrationEngine) withdrawUpgrades(inUse StorageStoreRef) error {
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
