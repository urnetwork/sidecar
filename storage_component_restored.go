//go:build !sidecar_http && !ios_extension

// The store an export brought back, held beside the one in use until its log admits this device (storage_restore.go;
// §11.13.1's lost holder and layout rows, D-EVS-81).
//
//	where     store/<network_id>-<g8>/, g8 of the export's Genesis, for good: storage.state's store_restored names the
//	          directory, so taking the store into use renames nothing and one write of storage.state switches it
//	who       this device's own Sidecar alone, in process: no pairing, no remote mail, no driver's route and no
//	          evs/store registration. The recovery by the 12 words reads and posts to its log through it
//	when      from the reconcile that finds the export restored whole, until Lock, Close, the person giving it up, or the
//	          switch to it, which opens the same directory as the current store and so comes after this one closed. An
//	          app's jobs run while it is open: one of them ends the recovery's window
//	resume    the store opens with the restore's record: its log's floor at the export's tip and its reseed gate on,
//	          until the words are filed, or open the store of a log that admits this device already (finishRestored)

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The restored store open beside the current one, and what serializes its opening and closing.
type storageRestoredStore struct {
	// held over each restore, opening and closing, never while the current store opens
	openLock sync.Mutex

	// the fields below are the component's stateLock's
	service  *StorageService
	recovery *StorageRecovery
	// the export of one whose move an import names, nil for one that takes the place of the store in use
	imported *storageStateRestored
	// whether the last try did not open it, which the support log is told once and not at each later try
	notOpen bool
	// The copies of the restores under way, one of them holding openLock for as long as its export is large and any other
	// waiting for it. Who closes or gives up the restored store ends them first, and a look at what opens leaves the lock
	// alone while there is one.
	copies map[*storageRestoreCopy]bool
}

// One restore's copy, from before it asks for openLock, and what ends it.
type storageRestoreCopy struct {
	stop context.CancelFunc
}

// Marks a restore's copy as under way, stop ending it: nil once the component closed or locked. It comes before the copy
// takes openLock, so nobody who looks or gives up meanwhile waits for the whole copy.
func (self *storageComponent) beginRestoreCopy(stop context.CancelFunc) *storageRestoreCopy {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.networkId == nil {
		return nil
	}
	copying := &storageRestoreCopy{stop: stop}
	if self.restored.copies == nil {
		self.restored.copies = map[*storageRestoreCopy]bool{}
	}
	self.restored.copies[copying] = true
	return copying
}

// The copy beginRestoreCopy marked is over.
func (self *storageComponent) endRestoreCopy(copying *storageRestoreCopy) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.restored.copies, copying)
}

// Takes openLock from the copies of the restores under way, if any, ending each: storage.state names its restore
// unfinished, and the next import goes on.
func (self *storageComponent) lockRestored() {
	stops := func() []context.CancelFunc {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		stops := []context.CancelFunc{}
		for copying := range self.restored.copies {
			stops = append(stops, copying.stop)
		}
		return stops
	}()
	for _, stop := range stops {
		stop()
	}
	self.restored.openLock.Lock()
}

// What names the directory of the store of genesisSha256: the restored store's own Genesis and that of one that arrived
// whole from another device, what an island begun since drew for its own, nil for store/<network_id>/. An island whose
// Genesis is still to be made has none to ask by.
func (self *StorageStateRecord) storeDirectoryGenesis(genesisSha256 []byte) []byte {
	if self == nil {
		return nil
	}
	if len(genesisSha256) == 0 {
		if begun := self.ownStoreBegun(); begun != nil {
			return bytes.Clone(begun.Directory)
		}
		return nil
	}
	for _, own := range self.StoresOwn {
		if bytes.Equal(own.GenesisSha256, genesisSha256) {
			return bytes.Clone(own.Directory)
		}
	}
	if self.StoreRestored != nil && bytes.Equal(self.StoreRestored.GenesisSha256, genesisSha256) ||
		slices.ContainsFunc(self.StoresBeside, func(beside []byte) bool { return bytes.Equal(beside, genesisSha256) }) {
		return bytes.Clone(genesisSha256)
	}
	return nil
}

// The store a move is bringing whole into the device identity names, nil for none: StoreArriving, and StoreHome from the
// person's yes on, whose copy begins before the source stops anything.
func (self *StorageStateRecord) arrivingAt(identity *SidecarIdentity) *storageStateStoreRef {
	if self == nil || identity == nil {
		return nil
	}
	for _, arriving := range []*storageStateStoreRef{self.StoreArriving, self.StoreHome} {
		if arriving != nil && arriving.HolderId != nil && *arriving.HolderId == identity.SidecarId {
			return arriving
		}
	}
	return nil
}

// Whether the restored store is the one this device's clients use.
func (self *Sidecar) storageRestoredInUse(record *StorageStateRecord) bool {
	return record.StoreRestored != nil && bytes.Equal(record.StoreRestored.GenesisSha256, self.storageKeptInUse(record).GenesisSha256)
}

// The disk the component's stores are on: the host's, or this system's under the state directory's store/.
func (self *storageComponent) storesFs() (StorageFs, error) {
	if self.fs != nil {
		return self.fs, nil
	}
	stateDirectory := self.sidecar.storageStateDirectory()
	if stateDirectory == "" {
		return nil, errStorageNoDisk
	}
	return NewStorageOsFs(stateDirectory + "/store")
}

// Opens the restored store beside the current one where storage.state names one restored whole and not in use, and
// closes it where it names none. One that does not open is tried again at the next reconcile.
func (self *storageComponent) syncRestored() {
	if _, confined := self.fs.(storageIndexerVolume); confined || !self.holdsStores() {
		return
	}
	copying := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return len(self.restored.copies) != 0
	}()
	if copying {
		// nothing of it opens before the copy is whole, and the import looks again then
		return
	}
	self.restored.openLock.Lock()
	defer self.restored.openLock.Unlock()
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return
	}
	self.stateLock.Lock()
	networkId, closed, open := self.networkId, self.closed, self.restored.service != nil
	self.stateLock.Unlock()
	restored := record.StoreRestored
	proposed := false
	if restored != nil && restored.Merge {
		if proposed, err = self.sidecar.importProposed(restored); err != nil {
			// whose store it is waits for the next pass
			self.sidecar.log.Warningf("[storage]the moves of an imported store did not read: %s", err)
			return
		}
	}
	if proposed {
		// its move names it: it opens as that move's source from here on (storage_component_source.go)
		self.closeRestoredInLock()
		if err := self.sidecar.updateStorageStateRecord(storageImportedBeside); err != nil {
			self.sidecar.log.Warningf("[storage]an imported store did not become its move's source: %s", err)
		}
		return
	}
	switch {
	case closed || networkId == nil || restored == nil || !restored.Restored || self.sidecar.storageRestoredInUse(record):
		self.closeRestoredInLock()
		return
	case open:
		return
	}
	if err := self.openRestoredInLock(*networkId, record); err != nil {
		self.stateLock.Lock()
		self.restored.notOpen = true
		self.stateLock.Unlock()
		self.sidecar.log.Warningf("[storage]the store an export brought back did not open: %s", err)
	}
}

// Opens the restored store with the person's cap, with openLock held.
func (self *storageComponent) openRestoredInLock(networkId Id, record *StorageStateRecord) error {
	storageFs, err := self.storesFs()
	if err != nil {
		return err
	}
	settings := *self.sidecar.storageSettings()
	settings.CapByteCount = record.capByteCount(self.sidecar.storageSettings())
	self.stateLock.Lock()
	supportLog := self.supportLogOfOpen(self.restored.notOpen)
	self.stateLock.Unlock()
	var recovery *StorageRecovery
	service, err := OpenStorageService(&StorageServiceArgs{
		NetworkId:        networkId,
		GenesisSha256:    record.StoreRestored.GenesisSha256,
		Fs:               storageFs,
		Engines:          self.engines,
		Settings:         &settings,
		AppHost:          self.appHost,
		Clock:            self.sidecar.clock,
		Limits:           self.sidecar,
		ResumeMigrations: resumeStorageRecoveryInto(&recovery),
		landed:           func() { self.sidecar.storageJoin().signal(false) },
		Log:              self.sidecar.log,
		SupportLog:       supportLog,
	})
	if err != nil {
		return err
	}
	var imported *storageStateRestored
	if record.StoreRestored.Merge {
		imported = record.StoreRestored.clone()
	}
	self.stateLock.Lock()
	kept := !self.closed && self.networkId != nil && *self.networkId == networkId
	if kept {
		self.restored.service, self.restored.recovery, self.restored.imported = service, recovery, imported
	}
	self.stateLock.Unlock()
	if !kept {
		return closeRestoredService(service, recovery)
	}
	self.followApp()
	self.sidecar.storageJoin().signal(false)
	return nil
}

// A store's resume of the recovery its restore recorded, which recovery then holds; a store with none resumes nothing.
func resumeStorageRecoveryInto(recovery **StorageRecovery) func(ctx context.Context, service *StorageService) error {
	return func(ctx context.Context, service *StorageService) error {
		resumed, err := ResumeStorageRecovery(ctx, service, service.networkId, nil)
		if errors.Is(err, ErrStorageRecoveryAbsent) {
			return nil
		}
		*recovery = resumed
		return err
	}
}

// Closes the restored store, before the current store opens at its directory, at a lock or as the person gives it up.
func (self *storageComponent) closeRestored() {
	self.lockRestored()
	defer self.restored.openLock.Unlock()
	self.closeRestoredInLock()
}

// closeRestored, with openLock held.
func (self *storageComponent) closeRestoredInLock() {
	self.stateLock.Lock()
	service, recovery := self.restored.service, self.restored.recovery
	self.restored.service, self.restored.recovery, self.restored.imported, self.restored.notOpen = nil, nil, nil, false
	self.stateLock.Unlock()
	if service == nil {
		return
	}
	if err := closeRestoredService(service, recovery); err != nil {
		self.sidecar.log.Warningf("[storage]the store an export brought back closed with an error: %s", err)
	}
}

// Closes service, its recovery's gate first, whose record stays for the next open.
func closeRestoredService(service *StorageService, recovery *StorageRecovery) error {
	if recovery != nil {
		recovery.Close()
	}
	return service.Close()
}

// The restored store open now, nil for none.
func (self *storageComponent) restoredService() (*StorageService, *StorageRecovery) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.restored.service, self.restored.recovery
}

// Ends the restore's wait for other devices' later entries (StorageRecovery.Finish), at the person's words: their
// statement is the log's next entry, or this device's own where the log admits it already, which no older copy's
// continuation agrees with. Nothing to end is done.
func (self *storageComponent) finishRestored(ctx context.Context) error {
	service, recovery := self.restoredService()
	switch {
	case service == nil:
		return ErrStorageStoreUnreachable
	case recovery == nil:
		return nil
	}
	if err := recovery.FinishAlone(ctx, SidecarActConfirmed); err != nil && !errors.Is(err, ErrStorageRecoveryClosed) {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.restored.recovery == recovery {
		self.restored.recovery = nil
	}
	return nil
}

// A stream to the restored store, in process, as this device's own Sidecar.
func (self *Sidecar) dialRestoredStore(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
	component, identity := self.storageComponent(), self.currentIdentity()
	if component == nil || identity == nil {
		return nil, ErrStorageStoreUnreachable
	}
	service, _ := component.restoredService()
	if service == nil {
		return nil, ErrStorageStoreUnreachable
	}
	return service.DialStream(ctx, &StoragePeer{
		NetworkId: identity.NetworkId, ClientId: identity.ClientId, SidecarId: identity.SidecarId, InProcess: true,
	}, kind)
}
