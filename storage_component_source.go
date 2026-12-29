//go:build !sidecar_http && !ios_extension

// The island this device left, kept open as its move's source (§11.13.1's moves, copy and verify rows; D-EVS-77).
//
// Once a device joins the network's store, or an upgrade's move ends, the storage component closes the store it held,
// since no client uses it any more. The island's repos are still only there until the person moves them, so while a migration of this device's
// names the island as its source the component opens it again beside whatever store the device uses:
//
//	who       this device's own Sidecar alone, in process: no pairing, no remote mail, no driver's route and no
//	          evs/store registration, so no other device reaches it. The migration engine's clients are its callers
//	          (OpenStorageMigrationStore), each checking the store's Genesis against the one the record names
//	when      from the reconcile that finds the record, at the join or at a later open, until Lock, Close, or the
//	          island becoming the store this device holds again, which opens the same directory as the current store
//	          and so comes after this one closed
//	done      a finished migration still opens it: a moved repo's objects are freed by jobs of the store that held
//	          them, which take longer than the move and go on at the next open (§11.12's shred phases). The app host's
//	          jobs run while it is open, since they are what frees the space the person moved. A move to the hosted
//	          store that has freed it all removes the store itself (storage_upgrade_clean.go): from its record of that
//	          on it closes, and never opens again
//	left      so does the network store this device held until another took it, once that one let this device go
//	          (storage_leave.go): the move is the other device's, so no migration here names it
//	never     where this device holds the store in use at that directory, in a measured guest, whose volume holds one
//	          network store alone, and on a host with no engines. A store at a directory of its own, as an imported
//	          one, opens beside the store this device holds (storage_restore_merge.go)

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"sync"
)

// The island open as a source, and what serializes its opening and closing.
type storageSourceStore struct {
	// held over each opening and closing, and while a sign-out reads the store at the source's place by an opening of its
	// own (storage_logout.go), never while a caller's code runs
	openLock sync.Mutex

	// the fields below are the component's stateLock's
	ref     StorageStoreRef
	service *StorageService
	// openings of the current store under way, whose directory may be the island's
	currentOpening int
}

// The island a migration of this device's names as its source, a move still under way before a finished one, and the
// store this device held before it was let go; false for none.
func (self *Sidecar) storageMigrationSourceIsland() (StorageStoreRef, bool, error) {
	identity := self.currentIdentity()
	engine := self.StorageMigrations()
	if identity == nil || engine == nil {
		return StorageStoreRef{}, false, nil
	}
	migrations, err := engine.List()
	if err != nil {
		return StorageStoreRef{}, false, err
	}
	ofIsland := func(migration *SidecarMigration) bool {
		source := migration.Source
		return !storageRefHosted(source) && source.HolderId != nil && *source.HolderId == identity.SidecarId &&
			len(source.GenesisSha256) != 0
	}
	record, err := self.storageStateRecord()
	if err != nil {
		return StorageStoreRef{}, false, err
	}
	migrations = slices.DeleteFunc(migrations, func(migration *SidecarMigration) bool {
		return !ofIsland(migration) || storageImportGone(migration, record) || migration.leavesStore()
	})
	for _, migration := range migrations {
		if migration.State != SidecarMigrationDone {
			return migration.Source.clone(), true, nil
		}
	}
	left := record.storeLeftHeld()
	if len(migrations) != 0 {
		// one stands open at a time: a move out of the island begun since is newer than the store that left before it
		newest := migrations[len(migrations)-1].Source
		if left == nil || bytes.Equal(newest.GenesisSha256, left.GenesisSha256) {
			return newest.clone(), true, nil
		}
	}
	if left == nil {
		return StorageStoreRef{}, false, nil
	}
	return StorageStoreRef{Mode: StorageModeNetwork, HolderId: &identity.SidecarId, GenesisSha256: bytes.Clone(left.LeftSha256)}, true, nil
}

// The island begun last, where the store that left this device before it was held here; nil for none.
func (self *StorageStateRecord) storeLeftHeld() *storageStateOwnStore {
	if self == nil || len(self.StoresOwn) == 0 {
		return nil
	}
	if own := &self.StoresOwn[len(self.StoresOwn)-1]; own.LeftHeld && len(own.LeftSha256) == sha256.Size {
		return own
	}
	return nil
}

// Opens the island as a source where a migration names it and this device holds no current store at its directory, and
// closes it where none does any more. A store that does not open is tried again at the next reconcile, the migration
// waiting for it.
func (self *storageComponent) syncSource() {
	if _, confined := self.fs.(storageIndexerVolume); confined || !self.holdsStores() {
		return
	}
	self.source.openLock.Lock()
	defer self.source.openLock.Unlock()
	ref, wanted, err := self.sidecar.storageMigrationSourceIsland()
	if err != nil {
		self.sidecar.log.Warningf("[storage]the moves' source was not read: %s", err)
		return
	}
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return
	}
	directoryGenesis := record.storeDirectoryGenesis(ref.GenesisSha256)
	networkId, open, blocked := self.sourceState(directoryGenesis)
	if blocked {
		return
	}
	switch {
	case !wanted:
		self.closeSourceInLock()
		return
	case open != nil:
		self.stateLock.Lock()
		same := bytes.Equal(self.source.ref.GenesisSha256, ref.GenesisSha256)
		if same {
			self.source.ref = ref
		}
		self.stateLock.Unlock()
		if same {
			return
		}
		// another store of this device's is the newest move's source: one stands open at a time
		self.closeSourceInLock()
	}
	service, err := self.openSourceService(networkId, ref)
	if err != nil {
		self.sidecar.log.Warningf("[storage]the island this device moves from did not open: %s", err)
		return
	}
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.networkId == nil || *self.networkId != networkId || self.sourceBlockedWithLock(directoryGenesis) {
			return false
		}
		self.source.ref, self.source.service = ref, service
		return true
	}()
	if !kept {
		self.closeSourceService(service)
		return
	}
	self.followApp()
}

// The network this component is open for, the source open now, and whether none may open at the directory
// directoryGenesis names: closed, locked, or with a current store held there or one opening.
func (self *storageComponent) sourceState(directoryGenesis []byte) (networkId Id, open *StorageService, blocked bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.networkId == nil || self.sourceBlockedWithLock(directoryGenesis) {
		return Id{}, nil, true
	}
	return *self.networkId, self.source.service, false
}

// Whether the current store stands at the directory a source would open at, the one directoryGenesis names, or one is
// opening. Under stateLock.
func (self *storageComponent) sourceBlockedWithLock(directoryGenesis []byte) bool {
	return self.service != nil && bytes.Equal(self.directoryGenesis, directoryGenesis) || 0 < self.source.currentOpening
}

// Opens the store at this device's place, or a restored store this device moved on from at its own directory, for this
// device's own calls alone, with the person's cap.
func (self *storageComponent) openSourceService(networkId Id, ref StorageStoreRef) (*StorageService, error) {
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return nil, err
	}
	settings := *self.sidecar.storageSettings()
	settings.CapByteCount = record.capByteCount(self.sidecar.storageSettings())
	stateDirectory := ""
	if self.fs == nil {
		stateDirectory = self.sidecar.storageStateDirectory()
		if stateDirectory == "" {
			return nil, errStorageNoDisk
		}
	}
	directoryGenesis, placeId := record.storeDirectoryGenesis(ref.GenesisSha256), Id{}
	if len(directoryGenesis) == 0 {
		// a store with no directory of its own is where this device had it: one that started over beside a storage it can't
		// join has a place of its own (storage_place.go), and the old device's storage is at the other
		placeId = self.storePlaceId(networkId)
	}
	service, err := OpenStorageService(&StorageServiceArgs{
		NetworkId:      networkId,
		PlaceId:        placeId,
		GenesisSha256:  directoryGenesis,
		Fs:             self.fs,
		StateDirectory: stateDirectory,
		Engines:        self.engines,
		Settings:       &settings,
		AppHost:        self.appHost,
		Clock:          self.sidecar.clock,
		Limits:         self.sidecar,
		Log:            self.sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	return service, nil
}

// Closes the source, before the current store opens or at a lock.
func (self *storageComponent) closeSource() {
	self.source.openLock.Lock()
	defer self.source.openLock.Unlock()
	self.closeSourceInLock()
}

// closeSource, with the source's openLock held.
func (self *storageComponent) closeSourceInLock() {
	self.stateLock.Lock()
	service := self.source.service
	self.source.service, self.source.ref = nil, StorageStoreRef{}
	self.stateLock.Unlock()
	if service != nil {
		self.closeSourceService(service)
	}
}

// Whether the store in directory stands open as a source, once any opening or closing under way has ended.
func (self *storageComponent) sourceStandsAt(directory string) bool {
	self.source.openLock.Lock()
	defer self.source.openLock.Unlock()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.source.service != nil && self.source.service.directory == directory
}

// Closes service, whose last pushes committed or failed by then.
func (self *storageComponent) closeSourceService(service *StorageService) {
	if err := service.Close(); err != nil {
		self.sidecar.log.Warningf("[storage]the island this device moves from closed with an error: %s", err)
	}
}

// Notes that the current store is opening, so no source opens at its directory meanwhile, and closes the one open.
// The caller calls the answer once the opening ended.
func (self *storageComponent) currentStoreOpening() func() {
	self.stateLock.Lock()
	self.source.currentOpening += 1
	self.stateLock.Unlock()
	self.closeSource()
	return func() {
		self.stateLock.Lock()
		self.source.currentOpening -= 1
		self.stateLock.Unlock()
	}
}

// Gives the migration engine this device's own store as a source on the legs that hold one.
func init() {
	storageMigrationReadySource = func(sidecar *Sidecar, source StorageStoreRef) {
		component := sidecar.storageComponent()
		if component != nil && component.heldSource(sidecar, source) == nil {
			component.syncSource()
		}
	}
	storageMigrationFreezeSource = func(ctx context.Context, sidecar *Sidecar, source StorageStoreRef) (func(), error) {
		component := sidecar.storageComponent()
		if component == nil {
			return nil, ErrStorageStoreUnreachable
		}
		service := component.heldSource(sidecar, source)
		if service == nil {
			return nil, ErrStorageStoreUnreachable
		}
		freezer, ok := service.gkm.(interface {
			FreezeMigrationWrites(context.Context) (func(), error)
		})
		if !ok {
			return nil, fmt.Errorf("%w: the source's GKM writes cannot be frozen", ErrStorageMigrationIncomplete)
		}
		return freezer.FreezeMigrationWrites(ctx)
	}
}

// The service of a source this device holds: the island it left, or the store it still uses; nil for any other.
func (self *storageComponent) heldSource(sidecar *Sidecar, source StorageStoreRef) *StorageService {
	if service := self.sourceService(source); service != nil {
		return service
	}
	inUse, initialized := sidecar.storageJoinInUse()
	identity := sidecar.currentIdentity()
	if !initialized || identity == nil || inUse.HolderId == nil || *inUse.HolderId != identity.SidecarId ||
		inUse.Mode != source.Mode || storageMigrateHolder(source) != identity.SidecarId ||
		len(inUse.GenesisSha256) != 0 && !bytes.Equal(inUse.GenesisSha256, source.GenesisSha256) {
		return nil
	}
	return self.Service()
}

// The service open as a source in the directory of this name, nil for none.
func (self *storageComponent) openSourceAt(directory string) StorageHeld {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.source.service == nil || self.source.service.Directory() != directory {
		return nil
	}
	return self.source.service
}

// The service open as ref's source, nil where ref names another store or none is open. An imported store is one from
// its restore on, for the words that open it and the count its move is recorded with (storage_restore_merge.go).
func (self *storageComponent) sourceService(ref StorageStoreRef) *StorageService {
	// read now, since an app opens its stores before it has read who the device is
	identity := self.sidecar.currentIdentity()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.restored.imported != nil && identity != nil && storageMoveSameRef(*storageImportedRef(identity.SidecarId, self.restored.imported), ref) {
		return self.restored.service
	}
	if self.source.service == nil || !storageMoveSameRef(self.source.ref, ref) {
		return nil
	}
	return self.source.service
}
