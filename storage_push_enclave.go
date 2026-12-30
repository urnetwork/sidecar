//go:build !sidecar_http && !ios_extension

// The network's storage moved whole into an enclave of the person's own, by the device that has it (owner decision 1620;
// enclave_store_arrive.go is the enclave's side). It is a whole move between two holders like any other, but for who makes
// it, and for one stage before anything of it changes for anybody:
//
//	who       the device whose store it is, an Owner's: the enclave administers no folder, so it could take none. The naming
//	          of the enclave in the network's log is the yes, on whichever device it was given (offerStorePush)
//	arrives   the enclave reads the log and asks this device to stop. Until then all goes on here
//	held      this device's log takes no entry (storage_log_held.go), and the enclave restarts once, which a person confirms
//	          on a device with the enclave's cloud (ReopenEnclaveStore). For all that time everything is read here
//	proven    the enclave's log, read at the enclave, goes on from the held entry and names a later start of the same
//	          enclave: its disk opened again. That start is the move's destination from here on
//	over      what the enclave's log added goes into this one, which then stops for that start. Every device follows by the
//	          log that it knows, this one among them, and this device's store stays open to give the rest (StoreLeft)
//	folders   closed, copied, compared and opened there, one after another. This device keeps every copy until all of them
//	          are open there and proven: only then the first is deleted (homeClears)
//	back      Cancel, before a person's device was allowed to sign the enclave's reopening, or once the enclave and its disk
//	          are deleted, or gone by the person's word (storage_push_enclave_lost.go): the log goes on here from the entry it
//	          was held at. A hold that nobody confirms within enclaveRestartTime ends by itself, and the move waits for the
//	          person
//
// What a network of several people has beside it stays with each member's own device (storage_own_part.go), which reaches
// the enclave the same way.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How long the network's log is held for an enclave whose restart nobody has confirmed.
const enclaveRestartTime = 30 * time.Minute

var (
	// The enclave has its log, and a person has to confirm its one restart.
	errStorageEnclaveRestart = errors.New("storage: the enclave's restart is to be confirmed")
	// The enclave hasn't read the network's log to its end.
	errStorageEnclaveArrives = fmt.Errorf("%w: the enclave has not taken the network's log", ErrStorageStoreUnreachable)
	// Nobody confirmed the restart in time: the storage goes on here, and the person decides anew.
	ErrStorageEnclaveUnconfirmed = errors.New("storage: the enclave's restart was not confirmed, and nothing has moved")
	// The enclave was deleted while the storage was on its way there, with everything still here.
	ErrStorageEnclaveGone = errors.New("storage: the enclave was deleted, and nothing has moved")
	// The person took the move back.
	ErrStorageEnclaveBack = errors.New("storage: the move into the enclave was taken back")
	// The enclave may be opened again by now, so its log could go on beside this one.
	ErrStorageEnclaveOpens = errors.New("storage: the enclave's restart was confirmed: delete the enclave to keep the storage here")
)

// The enclave that a move goes into, in the move's record.
type SidecarMigrationEnclave struct {
	// What each start of it is admitted with (EnclaveIdTagAtom), and the start that the network's log named.
	TagId   Id `json:"tag_id"`
	FirstId Id `json:"first_id"`
	// The log may be held for it: the folders are listed, and nothing waits for the person's answer.
	Ready bool `json:"ready,omitempty"`
	// When this device saw its log held, 0 while it isn't.
	HeldAtMs int64 `json:"held_at_ms,omitempty"`
	// A person's device was allowed to sign the reopening of its disk.
	Allowed bool `json:"allowed,omitempty"`
	// The starts that it was allowed for, and until when a yes that was signed for one may open the disk, by this device's
	// clock.
	OpenIds     []Id  `json:"open_ids,omitempty"`
	OpenUntilMs int64 `json:"open_until_ms,omitempty"`
	// The start whose log proved the restart, and what that log added after the entry that this one is held at. It is kept
	// before the first of it goes into this log, which can't be held back from then on: the rest goes in without the enclave.
	ProvenId *Id                 `json:"proven_id,omitempty"`
	Tail     *storageEnclaveTail `json:"tail,omitempty"`
	// The person took the move back, and the network's log has yet to name this device again. On a device that only named the
	// enclave: the one that makes the move has stopped, and this one has said so.
	Stopped bool `json:"stopped,omitempty"`
}

// A copy of the enclave side of a move's progress that shares nothing that can change with the original.
func (self *SidecarMigrationEnclave) clone() *SidecarMigrationEnclave {
	if self == nil {
		return nil
	}
	copied := *self
	copied.OpenIds = slices.Clone(self.OpenIds)
	if self.ProvenId != nil {
		provenId := *self.ProvenId
		copied.ProvenId = &provenId
	}
	return &copied
}

// The enclave of a move that this device makes into one, nil for any other move.
func (self *SidecarMigration) pushedInto() *SidecarMigrationEnclave {
	if self == nil || self.Home == nil || self.Home.Elsewhere {
		return nil
	}
	return self.Home.Enclave
}

// Whether the network's log is held for it, so that no statement can be filed.
func (self *SidecarMigrationEnclave) held() bool {
	return self != nil && self.HeldAtMs != 0
}

// Whether the log takes no entry any more: it is held for the enclave, or on its way there.
func (self *SidecarMigrationEnclave) stopped() bool {
	return self.held() || self != nil && self.ProvenId != nil
}

// Whether the enclave's log may go on by now, so that this device's doesn't by itself.
func (self *SidecarMigrationEnclave) opens() bool {
	return self != nil && (self.Allowed || self.ProvenId != nil)
}

// Whether a person has to confirm the enclave's restart now.
func (self *SidecarMigration) EnclaveRestarts() bool {
	enclave := self.pushedInto()
	return enclave.held() && enclave.ProvenId == nil && self.State == SidecarMigrationRunning
}

// Gives the enclave's page its hooks for a move into an enclave: whether it still waits, allowing the restart, and saying that the
// computer is gone.
func init() {
	enclaveStoreMoveWaits = enclavePushWaits
	enclaveStoreAllowRestart = allowEnclaveRestart
	enclaveStoreGone = enclavePushGone
}

// Whether the move into the enclave still waits for the enclave to show that it can restart.
func enclavePushWaits(ctx context.Context, sidecar *Sidecar, enclaveId Id) (bool, error) {
	migration, _, err := sidecar.pushInto(ctx, EnclaveIdTagAtom(enclaveId))
	return migration != nil && migration.pushedInto().ProvenId == nil && !migration.Home.Committed, err
}

// Has the device that makes the move write down that a yes for the enclave's restart, opening, may be signed.
func allowEnclaveRestart(ctx context.Context, sidecar *Sidecar, enclaveId Id, opening *StorageEnclaveOpening) error {
	return sidecar.actOnPush(ctx, EnclaveIdTagAtom(enclaveId), &StorageMigrateDriverRequest{Method: StorageMigrateDriverEnclaveRestart, Opening: opening})
}

// Ends the move into an enclave whose computer is gone; the device that makes the move keeps the storage.
func enclavePushGone(ctx context.Context, sidecar *Sidecar, enclaveId Id) error {
	tagId := EnclaveIdTagAtom(enclaveId)
	if err := sidecar.noteEnclaveGone(tagId); err != nil {
		return err
	}
	if err := sidecar.actOnPush(ctx, tagId, &StorageMigrateDriverRequest{Method: StorageMigrateDriverEnclaveGone}); err != nil {
		return err
	}
	return sidecar.keepPushedHolder(ctx, tagId)
}

// The open move of the network's storage into the enclave of tagId, as the device that makes it has it, and that device's
// route, nil where it is this one. Nil with no error where there is none.
func (self *Sidecar) pushInto(ctx context.Context, tagId Id) (*SidecarMigration, *StorageMigrateDriver, error) {
	find := func(migrations []*SidecarMigration) *SidecarMigration {
		for _, migration := range migrations {
			if enclave := migration.pushedInto(); enclave != nil && enclave.TagId == tagId && migration.State != SidecarMigrationDone {
				return migration
			}
		}
		return nil
	}
	if engine := self.StorageMigrations(); engine != nil {
		migrations, err := engine.List()
		if err != nil {
			return nil, nil, err
		}
		if migration := find(migrations); migration != nil {
			return migration, nil, nil
		}
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, nil, err
	}
	inUse, initialized, isModeUnknown := self.storageJoinTracked()
	if isModeUnknown {
		// a store taken before this device could read the network's mode says nothing of who has the storage
		inUse, initialized = StorageStoreRef{}, false
	}
	if !initialized || inUse.Mode == "" {
		// the one that this device keeps from before its start, which its first look takes
		record, err := self.storageStateRecord()
		if err != nil {
			return nil, nil, err
		}
		if record.StoreInUse != nil {
			inUse = StorageStoreRef(*record.StoreInUse)
		}
	}
	if _, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(storageMigrateHolder(inUse))); enclave {
		// the storage is in an enclave already, which moves nothing, and answers nobody while it is locked
		return nil, nil, nil
	}
	if identity := self.currentIdentity(); identity == nil || !initialized || inUse.Mode == "" ||
		self.StorageMigrations() == nil && storageMigrateHolder(inUse) == identity.SidecarId {
		// whoever has the storage could wait for this enclave, and would never be told
		return nil, nil, ErrStorageStoreUnreachable
	}
	driver, _, err := storageHolderDriver(self)
	if err != nil || driver == nil {
		return nil, nil, err
	}
	migrations, err := driver.Migrations(ctx)
	if err != nil {
		return nil, nil, err
	}
	return find(migrations), driver, nil
}

// Tells the device that moves the storage into the enclave of tagId what a person's device did with that enclave. Nothing
// where no such move is open.
func (self *Sidecar) actOnPush(ctx context.Context, tagId Id, call *StorageMigrateDriverRequest) error {
	migration, driver, err := self.pushInto(ctx, tagId)
	if err != nil || migration == nil {
		return err
	}
	if driver == nil {
		_, err := self.takePushAct(ctx, self.StorageMigrations(), migration.MigrationId, call)
		return err
	}
	call.MigrationId = &migration.MigrationId
	_, err = driver.act(ctx, call, SidecarActConfirmed)
	return err
}

// How long an act waits for the end of the runner's step at hand, which reads another device.
const enclaveActWaitTime = time.Minute

// updateRecord, once a step that is under way has ended. The step reads another device, so the wait is of real time, as
// its context's bound is.
func (self *StorageMigrationEngine) updateRecordInTurn(ctx context.Context, migrationId Id, change func(migration *SidecarMigration)) (*SidecarMigration, error) {
	waitCtx, cancel := context.WithTimeout(ctx, enclaveActWaitTime)
	defer cancel()
	for {
		migration, err := self.updateRecord(migrationId, change)
		if !errors.Is(err, ErrStorageMigrationRunning) {
			return migration, err
		}
		select {
		case <-waitCtx.Done():
			return nil, err
		case <-clockOrReal(self.args.Waits).After(100 * time.Millisecond):
		}
	}
}

// One such act on the device that makes the move, again with the same end.
func (self *Sidecar) takePushAct(ctx context.Context, engine *StorageMigrationEngine, migrationId Id, call *StorageMigrateDriverRequest) (*SidecarMigration, error) {
	if engine == nil {
		return nil, ErrStorageMoveAway
	}
	defer self.wakeStorageMoves()
	sequencer, networkId, err := self.pushedLog()
	if err != nil {
		return nil, err
	}
	var refused error
	wentOver := false
	migration, err := engine.updateRecordInTurn(ctx, migrationId, func(migration *SidecarMigration) {
		enclave := migration.pushedInto()
		if enclave == nil {
			refused = ErrStorageMigrationState
			return
		}
		switch call.Method {
		case StorageMigrateDriverEnclaveRestart:
			if enclave.ProvenId != nil {
				return
			}
			held, err := sequencer.HeldFor(ctx, networkId)
			if err != nil {
				refused = err
			} else if held == nil || held.MigrationId != migrationId || held.HolderId != enclave.FirstId || !enclave.held() || !enclave.Ready {
				// the hold has ended, or hasn't begun: this restart would open a log that goes on here
				refused = ErrStorageMigrationState
			} else if call.Opening == nil || call.Opening.StartId == (Id{}) {
				refused = fmt.Errorf("%w: a restart names its start", errInvalidSettings)
			} else {
				enclave.allow(call.Opening, self.clock.Now())
			}
		case StorageMigrateDriverEnclaveBack:
			if migration.Home.Committed || enclave.opens() {
				refused = ErrStorageEnclaveOpens
				return
			}
			enclave.Ready, enclave.Stopped = false, true
			migration.State, migration.Error = SidecarMigrationFailed, ErrStorageEnclaveBack.Error()
		case StorageMigrateDriverEnclaveGone, StorageMigrateDriverEnclaveLost:
			if migration.Home.Committed || enclave.ProvenId != nil {
				// a mover that was cut off can have written both with the log still held here
				if wentOver, refused = self.pushedLogWentOver(ctx, sequencer, networkId, migration); wentOver || refused != nil {
					// the storage was in it. What is still whole here takes its place by a yes of its own (storage_take_left.go)
					return
				}
				// proven, and lost before this device's log had gone there: nothing has moved
			}
			if call.Method == StorageMigrateDriverEnclaveLost && !enclave.isLost(call.EndedIds, self.clock.Now()) {
				refused = ErrStorageEnclaveOpens
				return
			}
			// nothing can open its disk any more, or nobody can follow what does
			enclave.Allowed, enclave.OpenIds, enclave.OpenUntilMs, enclave.Ready, enclave.Stopped = false, nil, 0, false, true
			enclave.ProvenId, enclave.Tail, migration.Home.Committed = nil, nil, false
			migration.State, migration.Error = SidecarMigrationFailed, ErrStorageEnclaveGone.Error()
		}
	})
	if err = errors.Join(err, refused); err != nil {
		return migration, err
	}
	if wentOver && self.storeInUseOwn() {
		// this device's clients go after its log, or the page would offer nothing in the lost one's place
		return migration, self.followPushedStore(ctx, *migration.Destination)
	}
	if wentOver || call.Method == StorageMigrateDriverEnclaveRestart || !migration.pushedInto().Stopped {
		return migration, nil
	}
	return migration, self.continuePushed(ctx, engine, migration)
}

// This device's own open store's log.
func (self *Sidecar) pushedLog() (*ConfigSequencer, Id, error) {
	component := self.storageComponent()
	if component == nil {
		return nil, Id{}, ErrStorageStoreUnreachable
	}
	service := component.Service()
	if service == nil {
		return nil, Id{}, ErrStorageStoreUnreachable
	}
	return service.ConfigSequencer(), service.networkId, nil
}

// Ends the hold of a move that didn't come to its proof: the network's log goes on here. The caller has made sure that no
// reopening of the enclave's disk was allowed, that the disk is gone, or that none counts any more.
func (self *Sidecar) continuePushed(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) error {
	sequencer, networkId, err := self.pushedLog()
	if err != nil {
		return err
	}
	// first, so that the enclave's next ask holds nothing again
	if _, err := engine.updateRecordInTurn(ctx, migration.MigrationId, func(migration *SidecarMigration) {
		if enclave := migration.pushedInto(); enclave != nil {
			enclave.Ready = false
		}
	}); err != nil {
		return err
	}
	if held, err := sequencer.HeldFor(ctx, networkId); err != nil {
		return err
	} else if held != nil && held.MigrationId == migration.MigrationId {
		// the settings' folder closes right before the log goes over (handOver), which it didn't
		cluster, err := self.storageComponent().Service().backend.BlobStore().FirstCluster()
		if err == nil {
			_, err = openStorageFormerFolders(ctx, cluster, self.clock.Now(), &migration.MigrationId)
		}
		if err != nil {
			return err
		}
	}
	if err := sequencer.ContinueHeld(ctx, networkId, migration.MigrationId); err != nil {
		return err
	}
	_, err = engine.updateRecordInTurn(ctx, migration.MigrationId, func(migration *SidecarMigration) {
		if enclave := migration.pushedInto(); enclave != nil {
			enclave.HeldAtMs, enclave.Allowed = 0, false
		}
	})
	return err
}

// The move that this device's log is held for as holderId asks for it (ConfigLogRouteSettings.HandoffTo).
func (self storageHeldHost) HandoffTo(ctx context.Context, holderId Id) (Id, error) {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return Id{}, ErrConfigHandoffNotStarted
	}
	migrations, err := engine.List()
	if err != nil {
		return Id{}, err
	}
	for _, migration := range migrations {
		if enclave := migration.pushedInto(); enclave != nil && enclave.Ready && enclave.FirstId == holderId && enclave.ProvenId == nil &&
			migration.State == SidecarMigrationRunning {
			return migration.MigrationId, nil
		}
	}
	return Id{}, ErrConfigHandoffNotStarted
}

// Records and begins the move of the network's store that this device holds into the enclave that its log names, once a
// person named it there. What fails is tried at the next pass.
func (self *Sidecar) offerStorePush(ctx context.Context) {
	component, identity, engine := self.storageComponent(), self.currentIdentity(), self.StorageMigrations()
	if component == nil || !component.holdsStores() || identity == nil || engine == nil || ReopenEnclaveStore == nil {
		return
	}
	if _, confined := component.fs.(storageIndexerVolume); confined {
		return
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return
	}
	inUse, initialized := self.storageJoinInUse()
	if !initialized || inUse.HolderId == nil || *inUse.HolderId != identity.SidecarId || inUse.Mode != StorageModeNetwork ||
		!storageJoinStateOf(state, inUse) {
		return
	}
	indexer, named := state.StoreIndexer()
	if !named || indexer.SidecarId == identity.SidecarId {
		self.forgetPushes(engine)
		return
	}
	tagId, enclave := enclaveStoreTagOf(state, indexer.SidecarId)
	if !enclave || !storageMigrateDriverStanding(state, identity.SidecarId, identity.IdentityPublicKey, self.clock.Now()) {
		return
	}
	if _, err := self.beginStorePush(ctx, engine, state, inUse, indexer.SidecarId, tagId, nil); err != nil && ctx.Err() == nil {
		self.log.Warningf("[storage]the store's move into the enclave was not recorded: %s", err)
	}
}

// Forgets the moves into an enclave that the network's log names no more: the store is this device's by name again.
func (self *Sidecar) forgetPushes(engine *StorageMigrationEngine) {
	client := self.EvsClient()
	migrations, err := engine.List()
	if err != nil || client == nil {
		return
	}
	for _, migration := range migrations {
		if enclave := migration.pushedInto(); enclave != nil && enclave.Stopped && !enclave.stopped() && migration.HomeCancels() {
			if err := engine.cancelHome(client.args.Store, migration.MigrationId); err != nil {
				self.log.Infof("[storage]a move into an enclave was not forgotten: %s", err)
			}
		}
	}
}

// Records that the store inUse goes from here into the enclave whose start enclaveSidecarId is, and begins it. One that is
// open already goes on.
func (self *Sidecar) beginStorePush(
	ctx context.Context, engine *StorageMigrationEngine, state *ConfigState, inUse StorageStoreRef, enclaveSidecarId Id, tagId Id, repos []*SidecarMigrationRepo,
) (*SidecarMigration, error) {
	recorded, err := engine.List()
	if err != nil {
		return nil, err
	}
	for _, migration := range recorded {
		if enclave := migration.pushedInto(); enclave != nil && enclave.TagId == tagId && migration.State != SidecarMigrationDone {
			// repos is what a person has just said yes to, nil for a pass
			return self.goOnPush(ctx, engine, state, migration, enclaveSidecarId, repos != nil)
		}
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if repos == nil {
		if repos, err = self.storageWholeReposOf(state, identity.SidecarId); err != nil {
			return nil, err
		}
	}
	source := inUse.clone()
	source.Mode, source.GenesisSha256 = StorageModeNetwork, bytes.Clone(state.genesisChain[:])
	migration, err := storageMoveProposeOnce(ctx, engine, &StorageMigrationProposal{
		Reason: SidecarMigrationStoreMoved, Source: source, Destinations: []StorageStoreRef{storageHomeRef(state, enclaveSidecarId)}, Repos: repos,
	}, true)
	if err != nil || migration.State != SidecarMigrationPending {
		return migration, err
	}
	if migration, err = engine.BeginIntoEnclave(migration.MigrationId, enclaveSidecarId, tagId); err != nil {
		return nil, err
	}
	self.wakeStorageMoves()
	return migration, nil
}

// Records the start of a pending whole move into the enclave of tagId, whose start firstId the network's log names. The
// runner makes the move, and nothing has moved.
func (self *StorageMigrationEngine) BeginIntoEnclave(migrationId Id, firstId Id, tagId Id) (*SidecarMigration, error) {
	return self.beginWhole(migrationId, firstId, func(home *SidecarMigrationHome) {
		home.Direction = StorageHomeToEnclave
		home.Enclave = &SidecarMigrationEnclave{TagId: tagId, FirstId: firstId}
	})
}

// The open move into an enclave that is named again: by its next start, where it began again before the log was held for
// the one that was named, or by a person's new yes to one that had stopped.
func (self *Sidecar) goOnPush(ctx context.Context, engine *StorageMigrationEngine, state *ConfigState, migration *SidecarMigration, enclaveSidecarId Id, yes bool) (*SidecarMigration, error) {
	enclave := migration.pushedInto()
	next := enclave.FirstId != enclaveSidecarId && !enclave.stopped() && !enclave.opens()
	if !next && (!yes || migration.State != SidecarMigrationFailed && migration.State != SidecarMigrationPaused) {
		return migration, nil
	}
	migration, err := engine.updateRecordInTurn(ctx, migration.MigrationId, func(migration *SidecarMigration) {
		if next {
			destination := storageHomeRef(state, enclaveSidecarId)
			migration.pushedInto().FirstId, migration.Home.Named = enclaveSidecarId, false
			migration.Destination, migration.Destinations = &destination, []StorageStoreRef{destination.clone()}
		}
		migration.pushedInto().Stopped = false
		migration.State, migration.Error = SidecarMigrationRunning, ""
	})
	if err == nil {
		self.wakeStorageMoves()
	}
	return migration, err
}

// Refusals of a move into an enclave, and why one stopped, for the person.
const (
	StorageRefusalEnclaveUnconfirmed = "STORAGE_ENCLAVE_UNCONFIRMED"
	StorageRefusalEnclaveGone        = "STORAGE_ENCLAVE_GONE"
	StorageRefusalEnclaveBack        = "STORAGE_ENCLAVE_BACK"
	StorageRefusalEnclaveOpens       = "STORAGE_ENCLAVE_OPENS"
)

var storageEnclaveRefusals = map[string]error{
	StorageRefusalEnclaveUnconfirmed: ErrStorageEnclaveUnconfirmed, StorageRefusalEnclaveGone: ErrStorageEnclaveGone,
	StorageRefusalEnclaveBack: ErrStorageEnclaveBack, StorageRefusalEnclaveOpens: ErrStorageEnclaveOpens,
	StorageRefusalEnclaveEnds: ErrStorageEnclaveEnds,
}

// The code of err where it is a move into an enclave that refuses or stopped, "" for any other.
func storageEnclaveRefusal(err error) string {
	for code, known := range storageEnclaveRefusals {
		if errors.Is(err, known) {
			return code
		}
	}
	return ""
}

// Why a move into an enclave stopped, one of the codes above, "" for any other reason and any other move.
func StorageEnclaveStopped(migration *SidecarMigration) string {
	if migration.pushedInto() == nil {
		return ""
	}
	for code, known := range storageEnclaveRefusals {
		if strings.Contains(migration.Error, known.Error()) {
			return code
		}
	}
	return ""
}

// Whether sidecarId is a start of the enclave that the move goes into, by state's log. False for any other move.
func (self *SidecarMigrationHome) intoStart(state *ConfigState, sidecarId Id) bool {
	if self.Enclave == nil {
		return false
	}
	tagId, enclave := enclaveStoreTagOf(state, sidecarId)
	return enclave && tagId == self.Enclave.TagId
}

// The two stores of a move into an enclave, on the device that has the storage.
type storageWholePush struct {
	storageWholeDown
}

// Opens both into access. The enclave's own is only reached once it has proven its restart.
func openStorageWholePush(ctx context.Context, sidecar *Sidecar, source StorageStoreRef, destination StorageStoreRef, access *StorageMigrationWholeAccess) (*StorageMigrationWholeAccess, error) {
	push := &storageWholePush{storageWholeDown: storageWholeDown{sidecar: sidecar, source: source, destination: destination}}
	identity, component := sidecar.currentIdentity(), sidecar.storageComponent()
	if identity == nil || storageMigrateHolder(source) != identity.SidecarId {
		return nil, errStorageWholeNotHolder
	}
	if component == nil {
		return nil, ErrStorageStoreUnreachable
	}
	if push.service = component.Service(); push.service == nil || push.service.networkId != identity.NetworkId {
		return nil, ErrStorageStoreUnreachable
	}
	follower := sidecar.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil, ErrStorageRefused
	}
	if err := follower.Client().CatchUp(ctx); err != nil && !configLogMoved(err) {
		return nil, errors.Join(errStorageMigrateRetryPending, err)
	}
	if _, err := sidecar.storageWholeSourceState(source); err != nil {
		return nil, err
	}
	var err error
	if push.from, err = sidecar.storageMigrationClient(ctx, source); err != nil {
		return nil, err
	}
	if push.to, err = sidecar.storageMigrationClient(ctx, destination); err != nil {
		return nil, err
	}
	access.Source, access.Destination = push.from, push.to
	access.Repos, access.HandOver, access.Arrive = sidecar.storageWholeRepos, push.handOver, push.arrive
	access.Administer, access.Restarts = sidecar.administerWholeRepo, push.restarts
	access.Switch = func(ctx context.Context) error { return sidecar.followPushedStore(ctx, destination) }
	return access, nil
}

// Brings the network's log to the enclave and waits for its one restart: nil once that is proven, with the start that
// proved it in enclave. save keeps what changes in enclave. An error says what it waits for, or that it is over.
func (self *storageWholePush) restarts(ctx context.Context, migrationId Id, enclave *SidecarMigrationEnclave, check func(repos []*SidecarMigrationRepo) error, save func() error) error {
	sequencer, networkId := self.service.ConfigSequencer(), self.service.networkId
	held, err := sequencer.HeldFor(ctx, networkId)
	if err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	now := self.sidecar.clock.Now()
	if held == nil {
		if enclave.Allowed {
			// it was held as the reopening was allowed, so this isn't the log that stood here then
			return errors.Join(errStorageMigrateRetryPending, fmt.Errorf("%w: the log isn't held any more", ErrStorageMigrationState))
		}
		if !enclave.Ready || enclave.HeldAtMs != 0 {
			enclave.Ready, enclave.HeldAtMs, enclave.Allowed = true, 0, false
			if err := save(); err != nil {
				return err
			}
		}
		// the enclave asks for it, once it has read the log to its end
		return errStorageEnclaveArrives
	}
	if held.MigrationId != migrationId || held.HolderId != enclave.FirstId {
		return fmt.Errorf("%w: for another move", ErrConfigLogHeld)
	}
	if enclave.HeldAtMs == 0 {
		state, err := sequencer.State(ctx, networkId)
		if err != nil || state == nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		repos, err := self.sidecar.storageWholeReposOf(state, storageMigrateHolder(self.source))
		if err == nil {
			err = check(repos)
		}
		if err != nil {
			// a folder was made, or its rights changed, since they were listed: that needs the log
			enclave.Ready = false
			return errors.Join(errStorageMigrateRetryPending, err, save(), sequencer.ContinueHeld(ctx, networkId, migrationId))
		}
		enclave.HeldAtMs = now.UnixMilli()
		if err := save(); err != nil {
			return err
		}
		self.sidecar.log.Infof("[storage]the network's log is held for the enclave's restart")
	}
	tail := &storageEnclaveTail{after: held.Tip.GetVersion()}
	found, err := self.sidecar.readRestartedEnclave(ctx, networkId, enclave, held.Tip, tail)
	if err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	if found != (Id{}) {
		enclave.ProvenId, enclave.Tail = &found, tail
		return save()
	}
	if !enclave.Allowed && enclaveRestartTime <= now.Sub(time.UnixMilli(enclave.HeldAtMs)) {
		enclave.Ready = false
		if err := save(); err != nil {
			return err
		}
		if err := sequencer.ContinueHeld(ctx, networkId, migrationId); err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		enclave.HeldAtMs = 0
		return errors.Join(ErrStorageEnclaveUnconfirmed, save())
	}
	self.sidecar.beginEnclaveRestart(ctx, enclave)
	return errStorageEnclaveRestart
}

// Has the enclave restarted from this device, where it has the enclave's cloud: the person is asked for their unlock right
// before its disk opens. Any other device that has it can do it as well.
func (self *Sidecar) beginEnclaveRestart(ctx context.Context, enclave *SidecarMigrationEnclave) {
	if ReopenEnclaveStore == nil || enclaveHolderStackOf == nil {
		return
	}
	stackId, held, err := enclaveHolderStackOf(ctx, self, enclave.TagId)
	if err != nil || !held {
		return
	}
	if KeepEnclaveHolder != nil {
		if err := KeepEnclaveHolder(ctx, self, stackId); err != nil {
			self.log.Infof("[storage]the enclave's own record was not kept here: %s", err)
			return
		}
	}
	if err := ReopenEnclaveStore(ctx, self, stackId); err != nil && ctx.Err() == nil {
		self.log.Infof("[storage]the enclave's restart was not begun: %s", err)
	}
}

// The later start of enclave that serves the network's log from the entry it was held at, zero for none so far. tail takes
// the entries and rows after its pin.
func (self *Sidecar) readRestartedEnclave(ctx context.Context, networkId Id, enclave *SidecarMigrationEnclave, held *bridge.AuthPin, tail *storageEnclaveTail) (Id, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return Id{}, ErrSidecarNoIdentity
	}
	own, err := self.verifiedConfigState()
	if err != nil {
		return Id{}, err
	}
	settings, device := self.storageJoinSettings()
	readCtx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	defer cancel()
	listing, release, err := self.storageJoinListedApart(readCtx, networkId, identity.SidecarId)
	if err != nil {
		return Id{}, err
	}
	defer release()
	for holderId, listed := range listing.entries {
		if holderId == identity.SidecarId || holderId == enclave.FirstId || !bytes.Equal(listed.genesis[:], own.genesisChain[:]) {
			continue
		}
		entry, err := listed.listener()
		if err != nil || entry.AppMode != SocketStoreAppModeNetwork {
			continue
		}
		verified, err := self.storageJoinRead(readCtx, networkId, entry, settings, device, held)
		if err != nil {
			if ctx.Err() == nil {
				self.log.Infof("[storage]a device that serves the network's storage was not read: %s", err)
			}
			continue
		}
		provenId, proven := EnclaveStoreRestartProven(verified.state, enclave.TagId, enclave.FirstId)
		if !proven || provenId != holderId || !verified.holds(held) {
			continue
		}
		client, closeClient, err := self.storageJoinLogClient(entry, settings, device)
		if err != nil {
			return Id{}, err
		}
		defer closeClient()
		adoption, err := readConfigHandoffPages(readCtx, client.ReadConfigProjection, tail.after, verified.state.Pin())
		if err != nil {
			return Id{}, err
		}
		tail.Entries, tail.Rows = adoption.Entries, adoption.Rows
		return holderId, nil
	}
	return Id{}, nil
}

// What the enclave's log added after an entry of this one. Never changed once it is read.
type storageEnclaveTail struct {
	after   uint64
	Entries [][]byte `json:"entries"`
	Rows    [][]byte `json:"rows,omitempty"`
}

// Puts what the enclave's log added into this one and stops it for the start that proved the restart, and has this
// device's own clients follow (the file header's over row). Safe to run again at any point.
func (self *storageWholePush) handOver(ctx context.Context, migrationId Id, _ func(repos []*SidecarMigrationRepo) error) error {
	sequencer, networkId, holderId := self.service.ConfigSequencer(), self.service.networkId, storageMigrateHolder(self.destination)
	moved, err := sequencer.HandedOff(ctx, networkId)
	if err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	if moved == nil {
		run, err := self.enclaveRun(ctx, sequencer, networkId, holderId)
		if err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		// nobody changes the settings here any more, which go with the log
		state, err := self.sidecar.storageWholeSourceState(self.source)
		if err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
		if err != nil {
			return err
		}
		if err := storageMigrateMove(ctx, self.from, migrationId, configRepoId, protocol.EvsRepoState_EVS_REPO_MOVING,
			protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED); err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		if err := sequencer.MoveHeld(ctx, networkId, migrationId, holderId, run); err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
	} else if moved.HolderId != holderId {
		return fmt.Errorf("%w: the network's log went to another device", ErrStorageMigrationState)
	}
	return self.sidecar.followPushedStore(ctx, self.destination)
}

// What the enclave's log added, kept as its restart was proven, after this one's newest entry and verified as its
// continuation. Nil where this one names holderId already.
func (self *storageWholePush) enclaveRun(ctx context.Context, sequencer *ConfigSequencer, networkId Id, holderId Id) (*ConfigAdoptedRun, error) {
	state, err := sequencer.State(ctx, networkId)
	if err != nil || state == nil {
		return nil, errors.Join(ErrStorageStoreUnreachable, err)
	}
	if indexer, named := state.StoreIndexer(); named && indexer.SidecarId == holderId {
		return nil, nil
	}
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return nil, errStorageEnclaveArrives
	}
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	for _, migration := range migrations {
		if enclave := migration.pushedInto(); enclave != nil && enclave.ProvenId != nil && *enclave.ProvenId == holderId && enclave.Tail != nil {
			return self.sidecar.enclaveTailRun(ctx, sequencer, networkId, state, enclave.Tail)
		}
	}
	return nil, errStorageEnclaveArrives
}

// tail after the newest entry of sequencer's log, which stands at state, verified as its continuation.
func (self *Sidecar) enclaveTailRun(ctx context.Context, sequencer *ConfigSequencer, networkId Id, state *ConfigState, tail *storageEnclaveTail) (*ConfigAdoptedRun, error) {
	pushes, err := self.storageConfigPushes(state)
	if err != nil {
		return nil, err
	}
	var run *ConfigAdoptedRun
	if err := sequencer.WithNetwork(ctx, networkId, func(log *ConfigLog) error {
		if log == nil || log.State().Base() == nil {
			return ErrConfigAdoptDisagrees
		}
		from := log.State().Base().GetConfigVersion()
		entries, configVersion, err := storageTakeEntries(networkId, log.Pin().GetVersion(), tail.Entries)
		if err != nil {
			return err
		}
		walked := [][]byte{}
		if from < configVersion {
			if uint64(len(pushes)) < configVersion {
				return errors.New("the enclave's settings are ahead of this device's")
			}
			walked = pushes[from:configVersion]
		}
		run, err = log.VerifyContinuation(entries, storageTakeRows(networkId, entries, tail.Rows), walked)
		return err
	}); err != nil {
		return nil, err
	}
	return run, nil
}

// Has this device's own clients use the store at destination, which its log went to, and keeps its own store open to give
// the rest.
func (self *Sidecar) followPushedStore(ctx context.Context, destination StorageStoreRef) error {
	uses := func() bool {
		// the enclave may have begun again since, as another device by the log's word
		inUse, initialized := self.storageJoinInUse()
		return initialized && (storageSameStore(inUse, destination) || storageSameStore(inUse, self.storageRefNow(destination)))
	}
	if uses() {
		return nil
	}
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return errors.Join(errStorageMigrateRetryPending, ErrStorageRefused)
	}
	if err := follower.Client().CatchUp(ctx); err != nil && !configLogMoved(err) {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	self.leaveHeldStore(ctx)
	if !uses() {
		return errors.Join(errStorageMigrateRetryPending, fmt.Errorf("%w: this device does not use the enclave's storage", ErrStorageMigrationIncomplete))
	}
	return nil
}

// The enclave's stage of a move, before anything has changed for anybody (the file header's arrives to proven rows).
func (self *storageMigrationRun) enclaveArrives(ctx context.Context) error {
	home := self.home()
	enclave := home.Enclave
	if enclave.ProvenId == nil {
		if self.whole.Restarts == nil {
			return errStorageMigrateWholeIncomplete
		}
		if err := self.whole.Restarts(ctx, self.migration.MigrationId, enclave, self.checkWholeRepos, self.save); err != nil {
			return err
		}
		if err := self.barrier(ctx, StorageMigrateBarrierRestarted, Id{}); err != nil {
			return err
		}
	}
	// from here the storage is that start's, and the log goes there on the next run, which opens its store
	destination := self.migration.Destination.clone()
	provenId := *enclave.ProvenId
	destination.HolderId = &provenId
	self.migration.Destination = &destination
	self.migration.Destinations = []StorageStoreRef{destination.clone()}
	home.Stage, home.Committed = StorageHomeStageArrive, true
	if err := self.save(); err != nil {
		return err
	}
	return errors.Join(errStorageMigrateRetryPending, errStorageEnclaveProven)
}

// The restart is proven, and the next run begins the change-over.
var errStorageEnclaveProven = errors.New("storage: the enclave has proven its restart")

// The barrier once an enclave's restart was seen, nothing of it recorded but the proof.
const StorageMigrateBarrierRestarted StorageMigrateBarrier = "restarted"

// Whether a repo that opened in an enclave stays here as well for now, since not all of them have.
func (self *storageMigrationRun) homeKeeps() bool {
	home := self.home()
	return home != nil && home.Enclave != nil && home.Stage != StorageHomeStageClear
}

// Whether a move from source is made here, by the device that has the storage.
func (self *Sidecar) pushesFrom(source StorageStoreRef) bool {
	identity := self.currentIdentity()
	return identity != nil && source.Mode == StorageModeNetwork && storageMigrateHolder(source) == identity.SidecarId
}

// A store's host whose log is held for the enclave that asks for it. A store that another program of ur.io's page keeps has
// none: the page runs its program with everything in it for as long as a move is open (StorageMoves.NeedsMover).
type storageHandoffHost interface {
	HandoffTo(ctx context.Context, holderId Id) (migrationId Id, err error)
}

var _ storageHandoffHost = storageHeldHost{}
