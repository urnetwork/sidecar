//go:build !sidecar_http && !ios_extension

// A device that joined the network's store with an island of its own, and whose files still wait there when that store moves
// up to our servers (§11.13.1's upgrade row). It is a later device with a storage of its own from then on (owner decision
// 1339), though its clients use the hosted store already: our servers take another log's repo from a device that the
// network's log names, and open it under that device's merge entry alone (decisions 1347 and 1348).
//
//	record    the merge that the join recorded becomes a later device's record under the same id, at its question. A merge
//	          with a repo part done stays as it is, and so does that of a device whose Owner didn't agree to it: the log
//	          names no such device
//	island    stays the store that this device holds, beside the hosted one that it uses, until the move ends
//	trust     the hosted store's log is the one that this device follows itself
//	yes       on this device, as for each later one (decision 1357). Nobody named this device before, so its yes has the log
//	          name it. Its turn comes once the devices named before it are through
//	home      where the network's store goes back to a device before anything was entered, the merge waits for that store

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
)

// Whether migration brings this device's own island into another log as a later device's does.
func (self *SidecarMigration) bringsOwnIsland(ownId Id) bool {
	return self.Second != nil && self.State != SidecarMigrationDone && !storageRefHosted(self.Source) &&
		self.Source.HolderId != nil && *self.Source.HolderId == ownId
}

// The island that this device still holds for its move to our servers, though its clients use the hosted store; false for
// none, and where the records aren't read yet.
func (self *Sidecar) storageIslandBrought() (StorageStoreRef, bool) {
	engine, identity := self.StorageMigrations(), self.currentIdentity()
	if engine == nil || identity == nil {
		return StorageStoreRef{}, false
	}
	migrations, err := engine.List()
	if err != nil {
		return StorageStoreRef{}, false
	}
	for _, migration := range migrations {
		if migration.bringsOwnIsland(identity.SidecarId) {
			return migration.Source.clone(), true
		}
	}
	return StorageStoreRef{}, false
}

// The island of a move to our servers that has repoId beside the repos that move: one that is brought together with the
// network's own and isn't yet, or one that stays here.
func (self *Sidecar) storageSecondKeeps(repoId Id) (StorageStoreRef, bool) {
	engine, identity := self.StorageMigrations(), self.currentIdentity()
	if engine == nil || identity == nil {
		return StorageStoreRef{}, false
	}
	migrations, err := engine.List()
	if err != nil {
		return StorageStoreRef{}, false
	}
	for _, migration := range migrations {
		if !migration.bringsOwnIsland(identity.SidecarId) {
			continue
		}
		if slices.Contains(migration.Second.StayIds, repoId) || slices.ContainsFunc(migration.Second.Pairs, func(pair *SidecarMigrationPair) bool {
			return pair.RepoId == repoId && !pair.Compared
		}) {
			return migration.Source.clone(), true
		}
	}
	return StorageStoreRef{}, false
}

// Whether this device's clients use the hosted store and follow hosted, the log that it keeps.
func (self *Sidecar) followsHostedLog(hosted *ConfigState) bool {
	inUse, initialized := self.storageJoinInUse()
	if !initialized || !storageRefHosted(inUse) || hosted == nil {
		return false
	}
	state, err := self.verifiedConfigState()
	if err != nil || state.genesisChain != hosted.genesisChain {
		return false
	}
	return hosted.OnChain(state.Pin()) || state.OnChain(hosted.Pin())
}

// Whether migration is a merge of this device's island into the hosted store that nobody named this device for, and of
// which that store holds nothing.
func storageMergeJoined(migration *SidecarMigration, inUse StorageStoreRef, ownId Id) bool {
	return migration.Second == nil && migration.State != SidecarMigrationDone && migration.State != SidecarMigrationRunning &&
		storageBringsIsland(migration, ownId) && !storageRefHosted(migration.Source) && storageRefHosted(migration.Destinations[0]) &&
		bytes.Equal(migration.Destinations[0].GenesisSha256, inUse.GenesisSha256) &&
		!slices.ContainsFunc(migration.Repos, func(repo *SidecarMigrationRepo) bool {
			return repo.Step != SidecarMigrationStepNone && repo.Step != SidecarMigrationStepInventoried && !repo.Finished()
		})
}

// Whether migration waits to become a later device's (nextJoined): the hosted store takes nothing of it before, and this
// device's Owner agreed to it, so the log can name it.
func (self *Sidecar) storageMergeBecomesSecond(migration *SidecarMigration) bool {
	identity := self.currentIdentity()
	inUse, initialized := self.storageJoinInUse()
	if identity == nil || !initialized || !storageMergeJoined(migration, inUse, identity.SidecarId) {
		return false
	}
	state, err := self.verifiedConfigState()
	return err == nil && bytes.Equal(state.genesisChain[:], inUse.GenesisSha256) &&
		state.ownersOwnDevice(identity.SidecarId, max(state.timeMs, self.clock.Now().UnixMilli()))
}

// Has a merge that the join recorded ask for the person's yes as a later device's; nil for none.
func (self *storageTeamMover) nextJoined(ctx context.Context, engine *StorageMigrationEngine, component *storageComponent) (*SidecarMigration, error) {
	identity, api := self.sidecar.currentIdentity(), self.sidecar.computeApi()
	if identity == nil || api == nil {
		return nil, nil
	}
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(migrations, self.sidecar.storageMergeBecomesSecond)
	if index < 0 {
		return nil, nil
	}
	migrationId := migrations[index].MigrationId
	if slices.ContainsFunc(migrations, func(migration *SidecarMigration) bool {
		return migration.MigrationId != migrationId && migration.State != SidecarMigrationDone && migration.Destination != nil && !migration.toServers()
	}) {
		// one after the other (busy)
		return nil, nil
	}
	release, err := engine.claimRun(migrationId)
	if err != nil {
		// somebody runs it now: looked at again at the next change
		return nil, nil
	}
	defer release()
	merge, err := engine.Get(migrationId)
	if err != nil || !self.sidecar.storageMergeBecomesSecond(merge) {
		return nil, err
	}
	service := component.sourceService(merge.Source)
	if service == nil {
		// it opens at the next look of the component's
		return nil, nil
	}
	look, err := component.lookAtMerge(ctx, service)
	switch {
	case errors.Is(err, errStorageMergeNoLog), errors.Is(err, ErrStorageMergeNotTrusted), errors.Is(err, ErrStorageMigrationIncomplete):
		return nil, nil
	case err != nil:
		return nil, err
	}
	source := &storageUpgradeSource{service: service, ref: merge.Source.clone(), state: look.own, identity: identity, api: api}
	migration, err := self.recordSecond(ctx, engine, source, look, migrationId)
	if err != nil {
		return nil, err
	}
	// the island becomes the store that this device holds. Not here: the caller holds the moves, which hear of the change
	go component.reconcile()
	return migration, nil
}

// Has the network's log name this device, by the person's yes on it.
func (self *storageTeamMover) designateJoined(ctx context.Context, look *storageMergeLook) error {
	act, err := self.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	if err := addHostedDesignation(act, look.ownId, false); err != nil {
		return err
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return storageActPending(err)
	}
	_, err = self.awaitLog(ctx, pins[len(pins)-1])
	return err
}

// Whether migration, a later device's of which nothing was entered yet, waits for the hosted store while the network's log
// is with inUse again.
func storageSecondLeftBehind(migration *SidecarMigration, inUse StorageStoreRef, ownId Id) bool {
	return migration.bringsOwnIsland(ownId) && !storageRefHosted(inUse) && len(inUse.GenesisSha256) != 0 && migration.Destination != nil &&
		bytes.Equal(migration.Destination.GenesisSha256, inUse.GenesisSha256) &&
		(migration.Stage == StorageMoveStageAsk || migration.Stage == StorageMoveStageWait) &&
		!migration.Second.Closed && !migration.Second.Given && migration.untouched()
}

// Whether no repo of the migration has a step behind it.
func (self *SidecarMigration) untouched() bool {
	return !slices.ContainsFunc(self.Repos, func(repo *SidecarMigrationRepo) bool {
		return repo.Step != SidecarMigrationStepNone || repo.ArrivalId != nil
	})
}

// Has the merge of this device's island wait for the store that the network uses again, as the join recorded it.
func (self *Sidecar) returnJoinedMerge(ctx context.Context, engine *StorageMigrationEngine, ownId Id, inUse StorageStoreRef) error {
	component, returned := self.storageComponent(), false
	if component == nil {
		return nil
	}
	migrations, err := engine.List()
	if err != nil {
		return err
	}
	for _, listed := range migrations {
		if !storageSecondLeftBehind(listed, inUse, ownId) {
			continue
		}
		service := component.sourceService(listed.Source)
		if service == nil {
			held, _ := component.heldNetwork()
			if service, _ = held.(*StorageService); service == nil {
				// it opens at the next look of the component's
				continue
			}
		}
		genesisSha256, state, begun, err := storageOwnGenesis(ctx, service)
		if err != nil {
			return err
		}
		if !begun || !bytes.Equal(genesisSha256[:], listed.Source.GenesisSha256) {
			continue
		}
		repos, err := storageMigrationReposFrom(state, ownId, self.clock.Now())
		if err != nil {
			return err
		}
		if err := engine.returnMerge(listed.MigrationId, repos, inUse, ownId); err != nil {
			return err
		}
		returned = true
	}
	if returned {
		// the island is only a move's source again
		go component.reconcile()
	}
	return nil
}

// Makes a later device's record, of which nothing was entered, the plain merge of repos into inUse again, in one write.
func (self *StorageMigrationEngine) returnMerge(migrationId Id, repos []*SidecarMigrationRepo, inUse StorageStoreRef, ownId Id) error {
	release, err := self.claimRun(migrationId)
	if err != nil {
		// it runs now: looked at again at the next limits answer
		return nil
	}
	defer release()
	second, err := self.Get(migrationId)
	if err != nil || !storageSecondLeftBehind(second, inUse, ownId) {
		return err
	}
	counted := map[Id]*SidecarMigrationRepo{}
	for _, repo := range second.Repos {
		counted[repo.RepoId] = repo
	}
	merge := &SidecarMigration{
		MigrationId: migrationId, Reason: SidecarMigrationDesignated, State: SidecarMigrationPending, Source: second.Source.clone(),
		Destinations: []StorageStoreRef{inUse.clone()}, RoomByteCount: -1,
	}
	for _, repo := range repos {
		if known := counted[repo.RepoId]; known != nil {
			repo.ObjectCount, repo.ByteCount = known.ObjectCount, known.ByteCount
		}
		merge.Repos = append(merge.Repos, repo)
		merge.ByteCount += repo.ByteCount
	}
	return self.save(merge)
}
