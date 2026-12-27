//go:build !sidecar_http && !ios_extension

// Every move of a whole store is run by the one runner (storage_move_run.go), whichever act begins it: the page's yes
// (StorageMoves.StartAt), the answer to a move that the plan's end or the network's log asks for
// (StorageMigrationJobs.Migrate: a downgrade, a store named elsewhere, a device that is removed), and the start of the app.
// So a stop of any kind has one way to go on, at the app's next start and at once when the other store is heard from, and
// a second yes to it never begins a second run. StorageMigrationJobs keeps what isn't one: merges, islands and the
// answers to a clash.

package sidecar

import "errors"

// The act of migration's person on it, where the runner has a whole move; false for one that the jobs run themselves.
// destination is the act's own, "" for the only one there is.
func (self *StorageMigrationJobs) moveWhole(running *Sidecar, engine *StorageMigrationEngine, migration *SidecarMigration, destination string, origin SidecarActOrigin) (*StorageMigrationJobState, bool, error) {
	moves := running.StorageMoves()
	if !migration.Whole || migration.openClash() || migration.State == SidecarMigrationClashed {
		return nil, false, nil
	}
	if migration.toServers() {
		if migration.State == SidecarMigrationPending {
			// recorded without a yes: the storage's page offers this move and says what it costs
			return nil, true, ErrStorageMigrationState
		}
	} else if moves.homeMover == nil {
		return nil, false, nil
	}
	if migration.State != SidecarMigrationPending {
		resumed, err := moves.Resume(migration.MigrationId, origin)
		return self.answered(running, resumed, err)
	}
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, true, err
	}
	destinationId, err := storageMigrateDestination(migration, destination)
	if err != nil {
		return nil, true, err
	}
	begun, err := moves.beginWhole(engine, migration.MigrationId, destinationId)
	return self.answered(running, begun, err)
}

// answer, of an act that was the runner's.
func (self *StorageMigrationJobs) answered(running *Sidecar, migration *SidecarMigration, err error) (*StorageMigrationJobState, bool, error) {
	state, err := self.answer(running, migration, err)
	return state, true, err
}

// Begins the recorded whole move that the person said yes to, and answers it. A network has one log: another move that is
// open goes on instead.
func (self *StorageMoves) beginWhole(engine *StorageMigrationEngine, migrationId Id, destinationId Id) (*SidecarMigration, error) {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	if open := self.open(); open != nil && open.MigrationId != migrationId {
		self.goOnHeld()
		return nil, ErrStorageMoveOpen
	}
	begun, err := engine.beginWhole(migrationId, destinationId, nil)
	if errors.Is(err, ErrStorageMigrationRunning) || errors.Is(err, ErrStorageMigrationState) {
		// begun by another act a moment ago
		if begun, getErr := engine.Get(migrationId); getErr == nil && begun.State == SidecarMigrationRunning {
			self.goOnHeld()
			return begun, nil
		}
	}
	if err != nil {
		return nil, err
	}
	self.goOnHeld()
	self.changed()
	return begun, nil
}
