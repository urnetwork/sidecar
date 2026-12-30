//go:build !ios_extension && !sidecar_http

// The one runner's part for the storage's moves that the person chooses (storage_home.go): what LookFor offers, the yes
// to it, the taking back, and the step that storage_move_run.go's loop makes.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// What would move in direction; nil for nothing. A yes names it by its id (StartAt).
func (self *StorageMoves) LookFor(ctx context.Context, direction StorageHomeDirection) (*StorageHomeLook, error) {
	if self.homeMover == nil {
		return &StorageHomeLook{Direction: direction, Blocked: StorageMoveBlockedRefused}, nil
	}
	if migration := self.open(); migration.home() && migration.Home.part() ||
		// everything went to our servers, and the store here is only cleaned up, which may take days. Nothing goes out of it to
		// another device any more, and nothing comes back into it before
		migration != nil && migration.toServers() && migration.shownState() == SidecarMigrationDone {
		return &StorageHomeLook{Direction: direction, Blocked: StorageMoveBlockedBusy}, nil
	}
	look, err := self.homeMover.Look(ctx, direction)
	if err != nil {
		if wait := storageMoveAwayWait(err); wait != StorageMoveWaitNone {
			blocked := StorageMoveBlockedServer
			if wait == StorageMoveWaitConnection {
				blocked = StorageMoveBlockedConnection
			}
			return &StorageHomeLook{Direction: direction, Blocked: blocked}, nil
		}
		return nil, err
	}
	if look != nil && look.MigrationId == (Id{}) {
		look.MigrationId = NewId()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if last := self.homeLook; look != nil && last != nil && storageHomeLooksEqual(last, look) {
		// a page that asks again shows the same offer, and the yes to it stands
		look.MigrationId = last.MigrationId
	}
	self.homeLook = look
	return look, nil
}

// Whether a yes to a is one to b: the same way, the same store, the same devices.
func storageHomeLooksEqual(a *StorageHomeLook, b *StorageHomeLook) bool {
	return a.Direction == b.Direction && storageSameStore(a.Source, b.Source) && a.NeedsSecond == b.NeedsSecond &&
		slices.Equal(a.DeletedRepoIds, b.DeletedRepoIds) &&
		slices.EqualFunc(a.Places, b.Places, func(a *StorageHomePlace, b *StorageHomePlace) bool {
			return a.ClientId == b.ClientId && a.Name == b.Name && a.Enclave == b.Enclave &&
				a.EndsMs == b.EndsMs && storageStaysEqual(a.Stays, b.Stays)
		})
}

// Whether migrationId is what LookFor answered last.
func (self *StorageMoves) lookedHome(migrationId Id) *StorageHomeLook {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.homeLook == nil || self.homeLook.MigrationId != migrationId {
		return nil
	}
	return self.homeLook
}

// Whether migrationId is a move of the person's choice, or the id of what LookFor answered.
func (self *StorageMoves) HoldsHome(migrationId Id) bool {
	if self.lookedHome(migrationId) != nil {
		return true
	}
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return false
	}
	migration, err := engine.Get(migrationId)
	return err == nil && migration.home()
}

// What the person said yes to.
type StorageHomeYes struct {
	// The device that takes the storage, zero for the only one offered and for a move to our servers.
	PlaceId Id
	// That place's EndsMs as the person was shown it and confirmed it by itself.
	EndsMs int64
}

// The person's yes to what was looked at. An open move is gone on with instead, since a network has one log.
func (self *StorageMoves) StartAt(ctx context.Context, migrationId Id, yes StorageHomeYes, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarMigration, error) {
	look := self.lookedHome(migrationId)
	if look == nil {
		return self.Start(ctx, migrationId, origin, check)
	}
	if _, err := self.engineFor(origin); err != nil {
		return nil, err
	}
	self.actLock.Lock()
	defer self.actLock.Unlock()
	if migration := self.open(); migration != nil {
		self.goOnHeld()
		if migration.Home.part() {
			// begun since the person looked, and no answer to their yes
			return nil, ErrStorageMigrationUnknown
		}
		return migration, nil
	}
	if look.Blocked != "" || self.homeMover == nil {
		return nil, ErrStorageMigrationUnknown
	}
	place := look.place(yes.PlaceId)
	if place == nil && yes.PlaceId == (Id{}) && len(look.Places) == 1 {
		place = look.Places[0]
	}
	if place == nil || place.Blocked != "" {
		return nil, ErrStorageMigrationUnknown
	}
	if place.EndsMs != yes.EndsMs {
		return nil, ErrStorageEnclaveEnds
	}
	migration, err := self.homeMover.Agree(withStorageMoveCheck(ctx, check), look, place, origin)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.homeLook = nil
	self.stateLock.Unlock()
	self.goOnHeld()
	self.changed()
	return migration, nil
}

// Takes back a move of the person's choice that has changed nothing for anybody yet, with what was copied.
func (self *StorageMoves) Cancel(ctx context.Context, migrationId Id, origin SidecarActOrigin) error {
	engine, err := self.engineFor(origin)
	if err != nil {
		return err
	}
	self.actLock.Lock()
	defer self.actLock.Unlock()
	migration, err := engine.Get(migrationId)
	if err != nil {
		return err
	}
	if !migration.home() && !migration.Cancels() {
		// a move to our servers has steps that go on or come back by themselves, and no other step to take it back at
		return ErrStorageMigrationState
	}
	// the run ends first: it could commit meanwhile
	self.end(migrationId)
	if migration, err = engine.Get(migrationId); err != nil {
		return err
	}
	if !migration.Cancels() {
		self.goOnHeld()
		return ErrStorageHomeCommitted
	}
	if !migration.home() {
		if err = self.mover.Cancel(ctx, migrationId); err != nil {
			self.goOnHeld()
		}
		self.changed()
		return err
	}
	if self.homeMover == nil {
		return ErrStorageMigrationIncomplete
	}
	err = self.homeMover.Cancel(ctx, migrationId)
	self.changed()
	return err
}

// The next step of such a move, or what it waits for.
func (self *StorageMoves) stepHome(job *storageMoveJob, engine *StorageMigrationEngine, migration *SidecarMigration) (wait StorageMoveWait, needNanoUsd int64, err error) {
	// from the change-over on a connection that costs stops nothing: nobody could write for as long as it waited
	files := !migration.Home.Committed && !migration.Home.Elsewhere && !migration.pushedInto().stopped() || migration.Home.part() && !migration.partClosed()
	if files && self.waitsForUnmetered(job.migrationId) {
		return StorageMoveWaitUnmetered, 0, nil
	}
	self.show(job, StorageMoveWaitNone, 0)
	self.told(job.ctx, job, migration, false)
	wait, needNanoUsd, err = self.runStep(job, engine, migration, files)
	switch {
	case err == nil || errors.Is(err, errStorageMoveStopped):
	case errors.Is(err, errStorageWholeStillFreeing):
		// the store here isn't ready for it, and neither our servers nor the person have a part in that: the page goes on
		// saying what is done
		return StorageMoveWaitNone, 0, nil
	case errors.Is(err, errStorageHomeAgain):
		return StorageMoveWaitServer, 0, nil
	case errors.Is(err, ErrStorageStoreUnreachable):
		if migration.Home.Direction == StorageHomeFromServers {
			return StorageMoveWaitServer, 0, nil
		}
		return StorageMoveWaitDevice, 0, nil
	}
	return wait, needNanoUsd, err
}

// The move up that a person's yes to our servers goes on with once the storage is on this device (SidecarMigrationHome.
// ThenUp), begun; nil for none or for later. Anything that is the person's to say, such as a paired device that would get
// full access, a rule in the way or their unlock for a signature, leaves it to the page's own offer of that move.
func (self *StorageMoves) upNext(ctx context.Context) (*SidecarMigration, error) {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return nil, nil
	}
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(migrations, func(migration *SidecarMigration) bool {
		return migration.home() && migration.Home.ThenUp && migration.State == SidecarMigrationDone
	})
	if index < 0 {
		return nil, nil
	}
	later := func(err error) bool { return ctx.Err() != nil || storageMoveAwayWait(err) != StorageMoveWaitNone }
	look, err := self.mover.Look(ctx)
	if err != nil && later(err) {
		return nil, err
	}
	var up *SidecarMigration
	if err == nil && look != nil {
		switch look.Blocked {
		case StorageMoveBlockedBusy, StorageMoveBlockedConnection, StorageMoveBlockedServer:
			return nil, nil
		}
		if look.Blocked == "" && len(look.LetIn) == 0 && !look.NeedsSecond {
			if look.MigrationId == (Id{}) {
				look.MigrationId = NewId()
			}
			if up, err = self.mover.Agree(ctx, look, SidecarActConfirmed); err != nil && later(err) {
				return nil, err
			}
		}
	}
	_, forgetErr := engine.updateRecord(migrations[index].MigrationId, func(migration *SidecarMigration) {
		if migration.Home != nil {
			migration.Home.ThenUp = false
		}
	})
	return up, errors.Join(err, forgetErr)
}
