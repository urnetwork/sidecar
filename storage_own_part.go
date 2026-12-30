//go:build !sidecar_http && !ios_extension

// What a person's own device brings after the network's storage by itself (owner decision 1619). The device that has the
// storage may not move what another member keeps, or what the person's other device alone administers, so a move leaves
// it where it was (storage_stays.go). The move's yes was to the network's whole storage, so nobody is asked again:
//
//	who       any standing device of a member that administers the repo by the log: a vault, a mailbox or a session of
//	          theirs, and a folder that the device that moves the rest doesn't administer, also one that the holder's
//	          person administers too and left behind (owner decision 1658): it is theirs as well, and goes with the old
//	          store otherwise. A store judges each step by its own log, and one that stopped judges by what it says
//	          where it stopped. This device files no right for it
//	from      the store this device used before (StorageStateRecord.StoresLeft), or the one it follows while that moves to
//	          our servers (StoreFollowed)
//	to        the store in use, never another one: where that changes the part ends, and a repo that is closed for it opens
//	          again, unless it has opened at the other end already
//	one repo  is closed there, copied, compared, proven to its source, opened here and only then freed there, before the
//	          next one is closed. A cut anywhere goes on from the record (storage_home.go), or on another device of the
//	          person's once a day has passed, under the same id
//	untold    our servers get no report of it, and nothing here logs a name
//
// A look costs a call for each such repo, so it is made as the store in use changes and then ever more rarely, until
// nothing of this member's is left there. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// Between two looks at what is left behind, doubling up to the second while nothing comes of it.
	storagePartLookInterval    = 10 * time.Minute
	storagePartLookMaxInterval = 6 * time.Hour
	// After how long a repo that another device closed is taken over, and one that the holder administers counts as left.
	storagePartLeftTime = 24 * time.Hour
)

// The store in use went elsewhere, so this part is no more.
var errStoragePartOver = fmt.Errorf("%w: the network's storage went on to another place", ErrStorageMigrationIncomplete)

// Whether the move is a member's own part of one.
func (self *SidecarMigrationHome) part() bool {
	return self != nil && self.Direction == StorageHomeOwnPart
}

// Whether a part's repo is open at the store in use already, which refused its arrival with arriveErr: another device of
// the person's brought it there under the same id and went away before it freed the source (storage_part_stores.go's opened
// row). Only that is left to do then, and what was copied here goes.
func (self *storageMigrationRun) partOpened(ctx context.Context, repoId Id, arriveErr error) (bool, error) {
	if !self.home().part() || !IsEvsRefusal(arriveErr, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED) {
		return false, nil
	}
	there, _, err := storagePartStandingAt(ctx, self.destination, repoId)
	if err != nil || there != storagePartOpen {
		return false, err
	}
	return true, self.homeForget(repoId)
}

// The key under which a call's context says that it brings a member's own part of the storage.
type storagePartKey struct{}

// ctx for opening the stores of a member's own part.
func withStoragePart(ctx context.Context) context.Context {
	return context.WithValue(ctx, storagePartKey{}, true)
}

// Whether this call is part of bringing a member's own part.
func storagePartOf(ctx context.Context) bool {
	part, _ := ctx.Value(storagePartKey{}).(bool)
	return part
}

// The stores to look at for what this device has to bring to inUse.
func (self *Sidecar) storesLeft(inUse StorageStoreRef) []storageStateStoreLeft {
	record, err := self.storageStateRecord()
	if err != nil {
		return nil
	}
	left := slices.Clone(record.StoresLeft)
	if followed := record.StoreFollowed; followed != nil && storageRefHosted(inUse) {
		left = append(left, storageStateStoreLeft{Store: *followed.clone(), LeftMs: self.clock.Now().UnixMilli()})
	}
	return slices.DeleteFunc(left, func(held storageStateStoreLeft) bool { return storageSameStore(StorageStoreRef(held.Store), inUse) })
}

// Forgets a store that has nothing of this device's to bring any more. One that is followed ends with its move.
func (self *Sidecar) forgetStoreLeft(store storageStateStoreRef) {
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.StoresLeft = slices.DeleteFunc(record.StoresLeft, func(held storageStateStoreLeft) bool {
			return storageSameStore(StorageStoreRef(held.Store), StorageStoreRef(store))
		})
	}); err != nil {
		self.log.Warningf("[storage]a store that was left was not forgotten: %s", err)
	}
}

// Begins this device's own part of the storage's move where one is due, and ends one whose store is in use no more. What
// fails is tried at a later look. Under the join's passLock.
func (self *Sidecar) bringOwnPart(ctx context.Context) {
	engine, identity, join := self.StorageMigrations(), self.currentIdentity(), self.storageJoin()
	inUse, initialized := self.storageJoinInUse()
	if engine == nil || identity == nil || self.EvsClient() == nil || !initialized || inUse.Mode == StorageModeIsland {
		return
	}
	now := self.clock.Now()
	if part := openStoragePart(engine); part != nil {
		if err := self.settlePart(ctx, engine, part, inUse); err != nil && ctx.Err() == nil {
			self.log.Infof("[storage]a part of the storage's move was not ended: %s", err)
		}
		return
	}
	left := self.storesLeft(inUse)
	if len(left) == 0 {
		join.partInUse, join.partWait = nil, 0
		return
	}
	if join.partInUse == nil || !storageSameStore(*join.partInUse, inUse) {
		looked := inUse.clone()
		join.partInUse, join.partLookAt, join.partWait = &looked, time.Time{}, 0
	}
	if now.Before(join.partLookAt) {
		return
	}
	join.partWait = min(max(storagePartLookInterval, 2*join.partWait), storagePartLookMaxInterval)
	join.partLookAt = now.Add(join.partWait)
	if self.StorageMoves().open() != nil {
		// one at a time, and it may be this very storage's
		join.partWait = 0
		return
	}
	for _, store := range left {
		part, settled, err := self.lookForPart(ctx, engine, store, inUse)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			self.log.Infof("[storage]what this device left in another store was not read: %s", err)
		case part != nil:
			if _, err := engine.BeginPart(part.migrationId, part.source, part.destination, part.repos); err != nil {
				self.log.Warningf("[storage]this device's part of the storage's move was not recorded: %s", err)
				return
			}
			self.wakeStorageMoves()
			return
		case settled:
			self.forgetStoreLeft(store.Store)
		}
	}
}

// The part that this device's records hold open, nil for none.
func openStoragePart(engine *StorageMigrationEngine) *SidecarMigration {
	migrations, err := engine.List()
	if err != nil {
		return nil
	}
	for _, migration := range migrations {
		if migration.Home.part() && migration.State != SidecarMigrationDone {
			return migration
		}
	}
	return nil
}

// Whether a repo of the part is closed at its source now.
func (self *SidecarMigration) partClosed() bool {
	return slices.ContainsFunc(self.Repos, (*SidecarMigrationRepo).partClosed)
}

// Whether the repo has come far enough in the move that the source may have closed it.
func (self *SidecarMigrationRepo) partClosed() bool {
	switch self.Step {
	case SidecarMigrationStepCut, SidecarMigrationStepPlaced, SidecarMigrationStepFinal, SidecarMigrationStepVerified:
		return true
	}
	return false
}

// Ends a part that can't go on: the network's storage went elsewhere, it failed with nothing closed, or its repos go back. A
// later look finds what is left. Any other is the runner's.
func (self *Sidecar) settlePart(ctx context.Context, engine *StorageMigrationEngine, part *SidecarMigration, inUse StorageStoreRef) error {
	goesOn := part.State != SidecarMigrationFailed || part.partClosed() && !part.Home.GivesBack
	if storageSameStore(inUse, *part.Destination) && goesOn {
		return nil
	}
	stores := &StoragePartStores{}
	for _, each := range []struct {
		client **EvsClient
		store  StorageStoreRef
	}{{client: &stores.From, store: part.Source}, {client: &stores.To, store: *part.Destination}, {client: &stores.InUse, store: inUse}} {
		client, err := self.storageMigrationClient(ctx, each.store)
		if err != nil && each.client != &stores.To {
			return err
		}
		*each.client = client
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return err
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	return engine.SettlePart(ctx, self.EvsClient().args.Store, part.MigrationId, stores, func(repoId Id) bool {
		row := acl.Repo(repoId)
		return row != nil && aclRepoRowStands(row)
	})
}

// The part of the move from left to inUse that is this device's; nil for none now. settled says that
// nothing of it is left to look for.
func (self *Sidecar) lookForPart(ctx context.Context, engine *StorageMigrationEngine, left storageStateStoreLeft, inUse StorageStoreRef) (part *storagePart, settled bool, err error) {
	if err := self.catchUpPart(ctx); err != nil {
		return nil, false, err
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, false, err
	}
	source, destination := StorageStoreRef(*left.Store.clone()), inUse.clone()
	if !storageJoinStateOf(state, source) || !storageJoinStateOf(state, destination) {
		// another network's log, or one that began anew: nothing of it belongs here
		return nil, true, nil
	}
	source.GenesisSha256, destination.GenesisSha256 = bytes.Clone(state.genesisChain[:]), bytes.Clone(state.genesisChain[:])
	mine, wait, err := self.partRepos(state, source, destination, self.clock.Now().Sub(time.UnixMilli(left.LeftMs)))
	if err != nil {
		return nil, false, err
	}
	if len(mine) == 0 {
		return nil, !wait, nil
	}
	from, err := self.storageMigrationClient(ctx, source)
	if err != nil {
		return nil, false, err
	}
	to, err := self.storageMigrationClient(ctx, destination)
	if err != nil {
		return nil, false, err
	}
	takenId, repos, remains, err := LookAtStoragePart(ctx, &StoragePartStores{From: from, To: to}, mine, self.clock.Now(), func(migrationId Id) bool {
		_, err := engine.Get(migrationId)
		return err == nil
	})
	if err != nil || len(repos) == 0 {
		return nil, !wait && !remains && err == nil, err
	}
	migrationId := NewId()
	if takenId != nil {
		migrationId = *takenId
	}
	return &storagePart{migrationId: migrationId, source: source, destination: destination, repos: repos}, false, nil
}

// A part that a look found due, before it is recorded.
type storagePart struct {
	migrationId Id
	source      StorageStoreRef
	destination StorageStoreRef
	repos       []*SidecarMigrationRepo
}

// Records a member's own part of the storage's move, running: it asks nobody, copies nothing before a repo is closed, and
// hands no log over. An id that is held already answers what is recorded under it.
func (self *StorageMigrationEngine) BeginPart(migrationId Id, source StorageStoreRef, destination StorageStoreRef, repos []*SidecarMigrationRepo) (*SidecarMigration, error) {
	if err := storageWholeBuilt(source, destination); err != nil {
		return nil, err
	}
	release, err := self.claimRun(migrationId)
	if err != nil {
		return nil, err
	}
	defer release()
	if held, err := self.Get(migrationId); !errors.Is(err, ErrStorageMigrationUnknown) {
		return held, err
	}
	chosen := destination.clone()
	part := &SidecarMigration{
		MigrationId: migrationId, Reason: SidecarMigrationStoreMoved, State: SidecarMigrationRunning, Whole: true, Reviewed: true, Detected: true,
		LogHandedOver: true, Source: source.clone(), Destinations: []StorageStoreRef{destination.clone()}, Destination: &chosen, RoomByteCount: -1,
		Home: &SidecarMigrationHome{Direction: StorageHomeOwnPart, Stage: StorageHomeStageClear, Committed: true, Named: true},
	}
	for _, repo := range repos {
		part.Repos = append(part.Repos, repo.clone())
	}
	if err := self.save(part); err != nil {
		return nil, err
	}
	return part.clone(), nil
}

// Brings this device's copy of the network's log up to date, refused where the log isn't followed.
func (self *Sidecar) catchUpPart(ctx context.Context) error {
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return ErrStorageRefused
	}
	return follower.Client().CatchUp(ctx)
}

// The repos that this device may have to bring from source to destination, by the network's log: it administers each, and
// the device that moves the rest doesn't, or had age to do it and has not. On the way home a folder that another device of
// that one's person administers is that person's to answer for, and none of these. waits says that one is left to the
// device that moves the rest for now.
func (self *Sidecar) partRepos(state *ConfigState, source StorageStoreRef, destination StorageStoreRef, age time.Duration) (repos []*SidecarMigrationRepo, waits bool, err error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, false, ErrSidecarNoIdentity
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, false, err
	}
	thisRow := state.SidecarRow(identity.SidecarId)
	thisMemberId, member := configRowMember(thisRow)
	if !member || !storageMigrateMemberDevice(thisRow) {
		return nil, false, nil
	}
	now, up := self.clock.Now(), storageRefHosted(destination)
	moverId := storageMigrateHolder(destination)
	if up {
		moverId = storageMigrateHolder(source)
	}
	moverMemberId, _ := configRowMember(state.SidecarRow(moverId))
	administers := func(sidecarId Id, repoId Id) bool {
		return acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsAdmin | AclEvsRead)
	}
	names, _ := self.RepoNames()
	for _, repoId := range acl.RepoIds() {
		row := acl.Repo(repoId)
		switch {
		case row == nil || !aclRepoRowStands(row) || row.GetKind() == protocol.RepoKind_REPO_KIND_CONFIG || !administers(identity.SidecarId, repoId):
			continue
		case aclRepoRowOwnerBound(row):
			if !bytes.Equal(row.GetOwnerMemberId(), thisMemberId.Bytes()) {
				continue
			}
		case !up && moverMemberId == thisMemberId:
			// the person was asked about it as the storage moved, and it stays where they left it
			continue
		case !up && !administers(moverId, repoId) && slices.Contains(storageRepoAdminMembers(state, row), moverMemberId):
			// that person was asked about this one too, since another device of theirs administers it (storageRepoStays)
			continue
		}
		if moverId != (Id{}) && moverId != identity.SidecarId && administers(moverId, repoId) && (up || age < storagePartLeftTime) {
			waits = true
			continue
		}
		repos = append(repos, &SidecarMigrationRepo{
			RepoId: repoId, Name: names[repoId], Kind: row.GetKind(), Vault: row.GetKind() == protocol.RepoKind_REPO_KIND_VAULT,
			Mail: storageMigrateMailRepo(row.GetKind(), row.GetInbox()), Admin: true,
		})
	}
	return repos, waits, nil
}

// Opens both stores of a member's own part. It moves no log and switches no store: the network's storage has gone there
// already, and this device's clients use it.
func openStorageWholePart(ctx context.Context, sidecar *Sidecar, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationWholeAccess, error) {
	access := &StorageMigrationWholeAccess{Switch: func(context.Context) error { return nil }}
	if !sourceNeeded {
		return access, nil
	}
	if inUse, initialized := sidecar.storageJoinInUse(); !initialized || !storageSameStore(inUse, destination) {
		return nil, errors.Join(errStorageMigrateRetryPending, errStoragePartOver)
	}
	if err := sidecar.catchUpPart(ctx); err != nil {
		return nil, errors.Join(errStorageMigrateRetryPending, err)
	}
	whole := &storageWholeDown{sidecar: sidecar, source: source, destination: destination, state: sidecar.partState}
	if _, err := whole.state(source); err != nil {
		return nil, err
	}
	var err error
	if whole.from, err = sidecar.storageMigrationClient(ctx, source); err != nil {
		return nil, err
	}
	if whole.to, err = sidecar.storageMigrationClient(ctx, destination); err != nil {
		return nil, err
	}
	access.Source, access.Destination, access.Arrive = whole.from, whole.to, whole.arrive
	access.Repos = func(context.Context) ([]*SidecarMigrationRepo, error) { return nil, errStoragePartOver }
	access.HandOver = func(context.Context, Id, func([]*SidecarMigrationRepo) error) error { return errStoragePartOver }
	return access, nil
}

// The log's state by which a member's own device moves its part: a standing device of a member's, whatever their role. What
// it may do with a repo each store judges.
func (self *Sidecar) partState(source StorageStoreRef) (*ConfigState, error) {
	state, identity, err := self.storageAnchoredState(source)
	if err != nil {
		return nil, err
	}
	if !storageMigrateMemberDevice(state.SidecarRow(identity.SidecarId)) {
		return nil, ErrStorageRefused
	}
	return state, nil
}
