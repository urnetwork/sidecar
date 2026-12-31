//go:build !sidecar_http && !ios_extension

// An export of another storage of the network (storage_bring_back.go): it stands restored beside the store in use, and the
// member's 12 words open it (storage_restore_merge.go). What it holds is then not proposed at once but shown, and the person
// chooses:
//
//	move     a repo that the storage in use has never had comes whole, by the migration of an import: its id, its keys and
//	         its history. Only what was chosen is in the migration, so what wasn't is nowhere counted as left behind
//	copy     one it knows by its id, from an earlier bringing of the same export, comes as an export of its own does: what is
//	         missing goes into a repo beside it
//	after    the words are gone from memory. The clients' keys stay on this device, sealed in the import's own scope, so the
//	         choice and the move need no words again, also after a restart
//	end      once the migration is done the restored store is deleted with its keys, so that the same export can be brought
//	         back again for what was left out. The export itself is the person's, and nothing touches it

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
)

// Whether the page's person chooses from the export that restored brought back.
func (self *Sidecar) storageBackTakes(restored *storageStateRestored) bool {
	record, err := self.storageBackRecord()
	return err == nil && record.waitsForWords() && record.SourceId == restored.ExportId
}

// Whether the picked export stands beside, shut.
func (self *storageBackRecord) waitsForWords() bool {
	return self.SourceKind == StorageBringBackExport && !self.Own && self.Step == storageBackStepCopied
}

// The restored export of record in storage.state, nil once its move is recorded or it was given up.
func (self *Sidecar) storageBackRestored(record *storageBackRecord) (*storageStateRestored, error) {
	state, err := self.storageStateRecord()
	if err != nil {
		return nil, err
	}
	restored := state.StoreRestored
	if restored == nil || !restored.Merge || restored.ExportId != record.SourceId {
		return nil, nil
	}
	return restored, nil
}

// Notes what the opened export holds as the parts a person chooses from. clients opened with the words.
func (self *Sidecar) compareStorageBackOther(ctx context.Context, clients *StorageMigrationStoreClients, repos []*SidecarMigrationRepo) ([]*storageBackPart, error) {
	record, err := self.storageBackRecord()
	if err != nil {
		return nil, err
	}
	state, err := clients.Refresh(ctx)
	if err != nil {
		return nil, err
	}
	names, err := clients.repoNames(ctx, state)
	if err != nil {
		return nil, err
	}
	// the words were typed, and nobody types them again because the app has just started
	compare, err := self.awaitStorageBackCompare(ctx, record, &storageBackSource{evs: clients.Evs, state: state, names: names})
	if err != nil {
		return nil, err
	}
	parts := []*storageBackPart{}
	for _, repo := range repos {
		if storageBroughtKind(repo.Kind) == "" {
			continue
		}
		if compare.own.Repo(repo.RepoId) != nil {
			known, err := compare.repo(ctx, repo.RepoId)
			if err != nil {
				return nil, err
			}
			parts = append(parts, known...)
			continue
		}
		part := compare.part(repo.RepoId, repo.Kind)
		part.Way, part.State = storageBackWayMove, StorageBringBackMissing
		part.CanChoose = true
		if part.Kind == StorageBroughtRepositories {
			part.As = compare.takenName(part.Name)
		}
		readerIds, err := storageBringReaders(state, compare.own, compare.sidecarId, repo.RepoId, self.clock.Now())
		if err != nil {
			return nil, err
		}
		switch {
		case repo.OwnerId != nil && !repo.Movable():
			part.State, part.CanChoose, part.Stayed = StorageBringBackClosed, false, StorageStaysOtherMember
		case !repo.Admin:
			part.State, part.CanChoose, part.Stayed = StorageBringBackClosed, false, StorageStaysNotAdmin
		case 0 < len(readerIds):
			part.CanChoose, part.Stayed = false, StorageStaysNewReaders
		}
		part.Chosen = part.CanChoose
		parts = append(parts, part)
	}
	return parts, nil
}

// The parts with what each repo that moves has, by the store's own list, and the page at the choice.
func (self *Sidecar) chooseStorageBackOther(ctx context.Context, source *StorageStoreRef, repos []*SidecarMigrationRepo, parts []*storageBackPart) error {
	engine := self.StorageMigrations()
	if engine == nil {
		return errStorageNoEngines
	}
	counted, err := engine.countRepos(ctx, *source, repos, false, true)
	if err != nil {
		return err
	}
	kept := []*storageBackPart{}
	for _, part := range parts {
		if part.Way != storageBackWayMove {
			kept = append(kept, part)
			continue
		}
		index := slices.IndexFunc(counted, func(repo *SidecarMigrationRepo) bool { return repo.RepoId == *part.SourceId })
		if index < 0 {
			// a vault that holds nothing
			continue
		}
		part.Count, part.AllCount, part.ByteCount = counted[index].ObjectCount, counted[index].ObjectCount, counted[index].ByteCount
		kept = append(kept, part)
	}
	testHookBarrier("storage_back.opened", "")
	unknownCount := int64(0)
	for _, repo := range repos {
		if storageBackKindUnknown(repo.Kind) {
			unknownCount += 1
		}
	}
	return self.updateStorageBackRecord(func(record *storageBackRecord) error {
		if !record.waitsForWords() {
			return ErrStorageRestoreAbsent
		}
		record.Parts, record.UnknownCount, record.AdmitsAtMs, record.Step = kept, unknownCount, 0, storageBackStepChoose
		return nil
	})
}

// Restores the checked export of another storage beside the store in use, wherever that is.
func (self *Sidecar) restoreStorageBack(ctx context.Context, offer *StorageImportOffer, byteCount int64) error {
	component := self.storageComponent()
	if component == nil || !component.holdsStores() {
		return errStorageNoEngines
	}
	if !self.storageImportsIntoUse() {
		return ErrStorageRestoreElsewhere
	}
	genesisSha256 := offer.Reader.Manifest().GetGenesisSha256()
	if err := self.checkImportMoves(genesisSha256, nil); err != nil {
		return err
	}
	state, err := self.storageStateRecord()
	if err != nil {
		return err
	}
	if state.StoreRestored != nil && !state.StoreRestored.Merge {
		// one that ur storage import brought back to take the place of the store in use
		return ErrStorageRestoreOther
	}
	storageFs, err := component.storesFs()
	if err != nil {
		return err
	}
	if err := component.checkBackRoom(storageFs, StorageStoreDirectoryName(offer.Reader.NetworkId(), genesisSha256), byteCount); err != nil {
		return err
	}
	err = component.restoreExport(ctx, offer, true, SidecarActConfirmed)
	component.reconcile()
	return err
}

// Records the move of the chosen repos and starts it, once: one recorded before a kill is found again by its source.
func (self *Sidecar) moveStorageBack(ctx context.Context, record *storageBackRecord) error {
	repoIds := []Id{}
	for _, part := range record.Parts {
		if part.Chosen && part.Way == storageBackWayMove {
			repoIds = append(repoIds, *part.SourceId)
		}
	}
	engine, identity := self.StorageMigrations(), self.currentIdentity()
	if engine == nil || identity == nil {
		return errStorageBackAway
	}
	migrations, err := engine.List()
	if err != nil {
		return err
	}
	state, err := self.storageStateRecord()
	if err != nil {
		return err
	}
	var migration *SidecarMigration
	for _, listed := range migrations {
		if bytes.Equal(listed.Source.GenesisSha256, record.GenesisSha256) && !storageImportGone(listed, state) && listed.Reason == SidecarMigrationImport {
			migration = listed
		}
	}
	if migration == nil {
		restored, err := self.storageBackRestored(record)
		if err != nil {
			return err
		}
		if restored == nil {
			return ErrStorageRestoreAbsent
		}
		if err := self.checkImportMoves(restored.GenesisSha256, restored); err != nil {
			return err
		}
		source := storageImportedRef(identity.SidecarId, restored)
		repos, err := func() ([]*SidecarMigrationRepo, error) {
			clients, err := self.openStorageMigrationStore(ctx, *source, true)
			if err != nil {
				return nil, err
			}
			defer clients.Close()
			return self.administerImported(ctx, clients, identity.SidecarId)
		}()
		if err != nil {
			return err
		}
		repos = slices.DeleteFunc(repos, func(repo *SidecarMigrationRepo) bool { return !slices.Contains(repoIds, repo.RepoId) })
		if len(repos) == 0 {
			return errStorageRestoreEmpty
		}
		if migration, err = self.proposeImported(ctx, identity, restored, repos); err != nil {
			return err
		}
	}
	if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
		record.MigrationId = &migration.MigrationId
		return nil
	}); err != nil {
		return err
	}
	testHookBarrier("storage_back.moving", migration.MigrationId.String())
	if err := self.updateStorageBringRecord(func(record *storageBringRecord) {
		if !slices.Contains(record.Imports, migration.MigrationId) {
			record.Imports = append(record.Imports, migration.MigrationId)
		}
	}); err != nil {
		return err
	}
	self.startStorageBring()
	return nil
}

// The migration that carries record's parts, nil for none.
func (self *Sidecar) storageBackMigration(record *storageBackRecord) *SidecarMigration {
	engine := self.StorageMigrations()
	if engine == nil || record.MigrationId == nil {
		return nil
	}
	migration, err := engine.Get(*record.MigrationId)
	if err != nil {
		return nil
	}
	return migration
}

// The driver's word that migration ended (storageBringPass), as often as it looks: what came of each part is kept, and the
// restored store goes, once the person has read what stayed where something did.
func (self *Sidecar) endStorageBackMove(migration *SidecarMigration) {
	if migration.Reason != SidecarMigrationImport || migration.State != SidecarMigrationDone {
		return
	}
	bring, err := self.storageBringRecord()
	if err != nil || !slices.Contains(bring.Imports, migration.MigrationId) {
		return
	}
	record, err := self.storageBackRecord()
	if err != nil {
		return
	}
	if record.MigrationId != nil && *record.MigrationId == migration.MigrationId {
		if err := self.updateStorageBackRecord(func(held *storageBackRecord) error {
			if held.Step == storageBackStepBringing {
				for _, part := range held.Parts {
					if part.Way == storageBackWayMove && part.Chosen {
						part.fromMigration(migration, bring)
					}
				}
				held.Step = storageBackStepDone
			}
			record = held.clone()
			return nil
		}); err != nil {
			self.log.Warningf("[storage]the end of bringing an export back was not kept: %s", err)
			return
		}
		self.StorageChanged()
		if record.Step == storageBackStepDone && record.anyStayed() {
			return
		}
	}
	testHookBarrier("storage_back.moved", migration.MigrationId.String())
	if err := self.removeStorageBackMoved(self.storageBackContext(), migration); err != nil {
		// the next pass tries again
		self.log.Infof("[storage]the restored store of an export that came in is still here: %s", err)
	}
}

// How migration left the part, or has it now.
func (self *storageBackPart) fromMigration(migration *SidecarMigration, bring *storageBringRecord) {
	repo := migration.repo(*self.SourceId)
	if repo == nil {
		return
	}
	for _, clash := range migration.Clashes {
		if clash.RepoId == repo.RepoId && clash.ClashId != nil && clash.Choice == SidecarMigrationKeepBoth {
			self.As = clash.KeepBothName
		}
	}
	switch repo.Step {
	case SidecarMigrationStepSkipped:
		self.Stayed = bring.Stays[repo.RepoId.String()]
		if self.Stayed == "" {
			self.Stayed = StorageStaysLeftOut
		}
	case SidecarMigrationStepVerified, SidecarMigrationStepActivated, SidecarMigrationStepMerged, SidecarMigrationStepFreeing,
		SidecarMigrationStepDelivering, SidecarMigrationStepFreed:
		self.Done, self.DoneByteCount = true, self.ByteCount
	}
}

// Deletes the restored store that migration moved from, with its clients' keys, and takes the migration from the driver. The
// network's storage has all of what came by the engine's own proof, and the person has the export.
func (self *Sidecar) removeStorageBackMoved(ctx context.Context, migration *SidecarMigration) error {
	component, identity, engine := self.storageComponent(), self.currentIdentity(), self.StorageMigrations()
	if component == nil || !component.holdsStores() || identity == nil || engine == nil {
		return errStorageBackAway
	}
	source := migration.Source
	beside := func(genesisSha256 []byte) bool { return bytes.Equal(genesisSha256, source.GenesisSha256) }
	state, err := self.storageStateRecord()
	if err != nil {
		return err
	}
	if self.storageKeptInUse(state).Equal(source) || beside(self.storageKeptInUse(state).GenesisSha256) {
		return ErrStorageRestoreInUse
	}
	migrations, err := engine.List()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(migrations, func(migration *SidecarMigration) bool {
		return migration.State != SidecarMigrationDone && beside(migration.Source.GenesisSha256)
	}) {
		return ErrStorageRestoreInUse
	}
	if slices.ContainsFunc(state.StoresBeside, beside) {
		if err := component.removeSourceStore(ctx, identity.NetworkId, source); err != nil {
			return err
		}
	}
	if err := self.forgetStorageClients(identity.NetworkId, storageMigrationScopeDigest(source)); err != nil {
		return err
	}
	return self.updateStorageBringRecord(func(record *storageBringRecord) {
		record.Imports = slices.DeleteFunc(record.Imports, func(migrationId Id) bool { return migrationId == migration.MigrationId })
	})
}

// Closes the store of source, an import that is done, and deletes it: its files, then storage.state's word of it. A kill
// between the two leaves an empty store, which goes at the next try.
func (self *storageComponent) removeSourceStore(ctx context.Context, networkId Id, source StorageStoreRef) error {
	storageFs, err := self.storesFs()
	if err != nil {
		return err
	}
	// none opens at that directory until storage.state doesn't name it
	self.source.openLock.Lock()
	defer self.source.openLock.Unlock()
	self.stateLock.Lock()
	isOpen := self.source.service != nil && bytes.Equal(self.source.ref.GenesisSha256, source.GenesisSha256)
	self.stateLock.Unlock()
	if isOpen {
		self.closeSourceInLock()
	}
	if err := removeStorageStore(ctx, storageFs, StorageStoreDirectoryName(networkId, source.GenesisSha256)); err != nil {
		return err
	}
	testHookBarrier("storage_back.removed", "")
	return self.sidecar.updateStorageStateRecordFor(&networkId, func(record *StorageStateRecord) {
		record.StoresBeside = slices.DeleteFunc(record.StoresBeside, func(genesisSha256 []byte) bool {
			return bytes.Equal(genesisSha256, source.GenesisSha256)
		})
	})
}

// Stops the move where it is: what came in stays, and the parts of it stay chosen, since the rest of them can only go on.
func (self *Sidecar) stopStorageBackMove(migration *SidecarMigration) error {
	engine := self.StorageMigrations()
	if engine == nil {
		return errStorageNoEngines
	}
	if err := self.updateStorageBringRecord(func(record *storageBringRecord) {
		record.Imports = slices.DeleteFunc(record.Imports, func(migrationId Id) bool { return migrationId == migration.MigrationId })
	}); err != nil {
		return err
	}
	if _, err := engine.Pause(migration.MigrationId, SidecarActConfirmed); err != nil && !errors.Is(err, ErrStorageMigrationState) {
		return err
	}
	return nil
}

// Lets go of the restored export: its move, if nobody started it, and the store with its keys. ErrStorageRestoreInUse once
// some of it moved, which has to go on.
func (self *Sidecar) dropStorageBackOther(ctx context.Context, record *storageBackRecord) error {
	if migration := self.storageBackMigration(record); migration != nil {
		if migration.State == SidecarMigrationPending {
			if err := self.stopStorageBackMove(migration); err != nil {
				return err
			}
			if err := self.StorageMigrations().withdrawMigration(migration); err != nil {
				return err
			}
		}
		if err := self.removeStorageBackMoved(ctx, migration); err != nil {
			return err
		}
	}
	// nothing but this export's own: another that came by ur storage import stays
	restored, err := self.storageBackRestored(record)
	if err != nil || restored == nil {
		return err
	}
	if err := self.StorageRestoreGiveUp(ctx, SidecarActConfirmed); err != nil && !errors.Is(err, ErrStorageRestoreAbsent) {
		return err
	}
	return nil
}
