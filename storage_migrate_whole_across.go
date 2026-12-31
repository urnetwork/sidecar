//go:build !sidecar_http && !ios_extension

// The network store moved whole from the device that holds it to another one (§7.9's Indexers and handoff rows;
// §11.13.1's move row; D-EVS-77, D-TEAM-36).
//
//	named     an Owner's confirmed designation of another device while the store stands files that device's with store
//	          and then the old one's without, in one act (DesignateIndexerSidecar). It moves nothing: the old holder
//	          goes on holding, sequencing and serving, and a designation of it again takes the move back
//	who       the device named, an Owner's: its own service pulls the store, with what its own admission there lets it
//	          read and administer. It proposes the move as its verified log names it (proposeStoreTake), and takes the
//	          proposal back when the log names it no longer
//	place     the store arrives at store/<network_id>-<g8>/, its directory for good (StoresBeside), beside the island
//	          this device founded. A device whose own island founded the store has it back at store/<network_id>/,
//	          where it stands stopped
//	claim     the config repo's cut under the migration's id, as in a move down
//	log       the log is read whole and verified from its Genesis, then its holder stops it at the tip read, by the
//	          asking of the one device it names (POST /network/config/release on evs/store), and only then is it
//	          written here, which continues it. A log that took an entry meanwhile goes on, and is read again. This
//	          device's store judges the run before the holder is asked to stop, as in a move down; one that stopped for
//	          a third device since takes the log back with a run that goes on past that stop
//	back      until the holder has stopped the log, a claim another move holds, a run that does not verify or that this
//	          device's store does not take, a log that names another device by now, or repos that changed since the move
//	          listed them open the config repo again, and nothing moved. From then on the move only goes on
//	repo      as in a move down: the holder's evs stops each repo, its gkm gives the stopped repo's key objects to the
//	          mover, and its copy is freed once this device's holds every object and is active
//	switch    this device's clients take its store once every repo is freed or left behind. The old holder's own clients
//	          follow as its log is released, as any other device does at its first moved answer; its store stays open
//	          to give the rest and to say where it went, in use by no one (StoreLeft)
//
// The network store's first move is this one too: the island whose log names another device holds the network's store in
// place until that device pulls it (storage_give_island.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// Another device is named the store indexer by now, so nothing moves here.
	errStorageWholeNotNamed = fmt.Errorf("%w: the network's settings no longer name this device to hold the storage", ErrStorageMigrationIncomplete)
)

// One whole move between two devices.
type storageWholeAcross struct {
	storageWholeDown
}

// Whether source and destination are two devices' network stores.
func storageWholeAcrossStores(source StorageStoreRef, destination StorageStoreRef) bool {
	from, to := storageMigrateHolder(source), storageMigrateHolder(destination)
	return source.Mode == StorageModeNetwork && destination.Mode == StorageModeNetwork && from != (Id{}) && to != (Id{}) && from != to
}

// Opens both stores of a whole move between two devices into access, which has the switch.
func openStorageWholeAcross(ctx context.Context, sidecar *Sidecar, source StorageStoreRef, destination StorageStoreRef, access *StorageMigrationWholeAccess) (*StorageMigrationWholeAccess, error) {
	whole := &storageWholeAcross{storageWholeDown: storageWholeDown{sidecar: sidecar, source: source, destination: destination}}
	identity, follower, component := sidecar.currentIdentity(), sidecar.ConfigFollower(), sidecar.storageComponent()
	if identity == nil || storageMigrateHolder(destination) != identity.SidecarId {
		return nil, errStorageWholeNotHolder
	}
	if component == nil || !component.holdsStores() {
		return nil, ErrStorageStoreUnreachable
	}
	if follower == nil || follower.Client() == nil {
		return nil, ErrStorageRefused
	}
	handle := sidecar.StoreHandle(sidecar.storageRefNow(source))
	if err := handle.Err(); err != nil {
		return nil, err
	}
	log, ok := handle.logClient.(storageLogReleaser)
	if !ok {
		return nil, ErrStorageStoreUnreachable
	}
	whole.log = log
	if err := follower.Client().CatchUp(ctx); err != nil {
		return nil, errors.Join(errStorageMigrateRetryPending, err)
	}
	state, err := sidecar.storageWholeSourceState(source)
	if err != nil {
		return nil, err
	}
	if err := whole.open(component, state); err != nil {
		return nil, err
	}
	if whole.from, err = sidecar.storageMigrationClient(ctx, source); err != nil {
		return nil, err
	}
	if whole.to, err = sidecar.storageMigrationClient(ctx, destination); err != nil {
		return nil, err
	}
	access.Source, access.Destination = whole.from, whole.to
	access.Repos, access.HandOver, access.Arrive = sidecar.storageWholeRepos, whole.handOver, whole.arrive
	access.StillFrees = whole.stillFrees
	access.Administer = sidecar.administerWholeRepo
	return access, nil
}

// Opens the empty store the network's arrives in, recorded first so a restart opens the same one.
func (self *storageWholeAcross) open(component *storageComponent, state *ConfigState) error {
	identity := self.sidecar.currentIdentity()
	arriving, err := self.sidecar.storageArriving(self.destination)
	if err != nil {
		return err
	}
	if !arriving {
		if !storageWholeNames(state, self.destination) {
			return errStorageWholeNotNamed
		}
		if err := self.sidecar.BeginStoreMoveDurably(); err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		founded := bytes.Equal(state.Genesis().GetOwnerSidecarId(), identity.SidecarId.Bytes())
		kept := storageStateStoreRef(self.destination.clone())
		if err := self.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
			// the network's log names this device by a person's act, whatever kind of host it is
			record.StoreArriving, record.StoreHere = &kept, true
			if !founded && record.storeDirectoryGenesis(kept.GenesisSha256) == nil {
				record.StoresBeside = append(record.StoresBeside, bytes.Clone(kept.GenesisSha256))
			}
		}); err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
	}
	component.reconcile()
	if self.service = component.Service(); self.service == nil || self.service.networkId != identity.NetworkId {
		return ErrStorageStoreUnreachable
	}
	return nil
}

// Whether state names destination's holder the store indexer.
func storageWholeNames(state *ConfigState, destination StorageStoreRef) bool {
	indexer, ok := state.StoreIndexer()
	return ok && indexer.SidecarId == storageMigrateHolder(destination)
}

// Takes the holder's log into this device's store (the file header's claim, log and back rows). Safe to run again at
// any point.
func (self *storageWholeAcross) handOver(ctx context.Context, migrationId Id, check func(repos []*SidecarMigrationRepo) error) error {
	configRepoId, err := self.claim(ctx, migrationId)
	if err == nil {
		err = self.takeLog(ctx, migrationId, configRepoId, check)
	}
	if errors.Is(err, ErrStorageMigrationHandoverRefused) || errors.Is(err, errStorageWholeReposChanged) {
		// the store that was to arrive closes again, until the move's next run
		if component := self.sidecar.storageComponent(); component != nil {
			component.reconcile()
		}
	}
	return err
}

// Reads and verifies the log, has its holder stop it at the tip read and writes it here, reading it again while it
// takes entries.
func (self *storageWholeAcross) takeLog(ctx context.Context, migrationId Id, configRepoId Id, check func(repos []*SidecarMigrationRepo) error) error {
	for {
		run, err := self.releasedRun(ctx, migrationId, configRepoId, check)
		switch {
		case err == nil && run == nil:
			return nil
		case err == nil:
			return self.writeReleased(ctx, run)
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, ErrConfigTipMoved):
		case !storageWholeRunRefused(err):
			return errors.Join(errStorageMigrateRetryPending, err)
		default:
			if backErr := self.giveBack(ctx, migrationId, configRepoId); backErr != nil {
				return errors.Join(errStorageMigrateRetryPending, err, backErr)
			}
			return errors.Join(ErrStorageMigrationHandoverRefused, err)
		}
	}
}

// The verified run the holder stopped its log at the end of, for this device. Nil where this store took it already.
func (self *storageWholeAcross) releasedRun(ctx context.Context, migrationId Id, configRepoId Id, check func(repos []*SidecarMigrationRepo) error) (*ConfigAdoptedRun, error) {
	run, err := self.readRun(ctx, migrationId, configRepoId)
	if err != nil || run == nil {
		return nil, err
	}
	if err := self.stopRun(ctx, migrationId, configRepoId, run, check); err != nil {
		return nil, err
	}
	return run, nil
}

// Has the holder stop its log at the end of run, once run names this device and check takes the repos the log names.
func (self *storageWholeAcross) stopRun(ctx context.Context, migrationId Id, configRepoId Id, run *ConfigAdoptedRun, check func(repos []*SidecarMigrationRepo) error) error {
	if !storageWholeNames(run.state, self.destination) {
		return errors.Join(errStorageWholeNotReleased, errStorageWholeNotNamed)
	}
	if err := self.checkRepos(ctx, migrationId, configRepoId, check); err != nil {
		return err
	}
	released, err := self.askRelease(ctx, run)
	switch {
	case errors.Is(err, ErrConfigTipMoved):
		return err
	case err != nil && configAdoptRefused(err):
		return errors.Join(errStorageWholeNotReleased, err)
	case err != nil:
		return err
	case !equalConfigAdoptionPin(released, run.Tip()):
		// stopped for this device at an earlier tip than the follower has read: no log goes on past its stop
		return errors.Join(errStorageMigrateRetryPending, ErrConfigAdoptDisagrees)
	}
	return nil
}

// Has our servers write this device as the one with the storage, and then its holder stop the log at the end of run, which names
// this device and was read from the holder (storage_holder_tell.go).
func (self *storageWholeAcross) askRelease(ctx context.Context, run *ConfigAdoptedRun) (*bridge.AuthPin, error) {
	tell := &storageHolderTell{HolderId: storageMigrateHolder(self.destination)}
	if err := self.sidecar.passStorageHolder(ctx, tell, storageMigrateHolder(self.source)); errors.Is(err, errStorageHolderUntold) {
		return nil, err
	} else if err != nil {
		return nil, errors.Join(errStorageWholeNotReleased, err)
	}
	return self.storageWholeDown.askRelease(ctx, run)
}

// Records the move of the network store into this device, which its verified log names the store indexer while its
// clients use another device's, and takes a proposal back that the log no longer calls for (the file header's who
// row). Nil with no error for neither.
func (self *Sidecar) proposeStoreTake(ctx context.Context, engine *StorageMigrationEngine, identity *SidecarIdentity, inUse StorageStoreRef, initialized bool, state *ConfigState) (*SidecarMigration, error) {
	component := self.storageComponent()
	var proposal *StorageMigrationProposal
	if component != nil && component.holdsStores() && self.storageModeKnown() && !storageRefHosted(self.currentStoreRef()) &&
		storageMigrateDriverStanding(state, identity.SidecarId, identity.IdentityPublicKey, self.clock.Now()) {
		proposal = storageMoveTakeProposal(identity.SidecarId, inUse, initialized, state)
	}
	removal, err := self.standingStoreRemoval(engine, identity, inUse, state)
	if err != nil {
		return nil, err
	}
	if removal != nil {
		// the store comes here to become this device's island: that move is the one the log's naming is of
		proposal = nil
	}
	recorded, err := engine.List()
	if err != nil {
		return nil, err
	}
	for _, migration := range recorded {
		if !migration.Whole || migration.Reason != SidecarMigrationStoreMoved || migration.State == SidecarMigrationDone ||
			len(migration.Destinations) != 1 || storageMigrateHolder(migration.Destinations[0]) != identity.SidecarId {
			continue
		}
		if migration.LogHandedOver || proposal != nil && storageMoveSameProposal(migration, proposal, true) {
			return migration, nil
		}
		if err := self.takeBackStoreTake(engine, identity, migration, state); err != nil {
			return nil, err
		}
	}
	if proposal == nil {
		return removal, nil
	}
	repos, err := self.storageWholeReposOf(state, identity.SidecarId)
	if err != nil {
		return nil, err
	}
	proposal.Repos, proposal.Count = repos, self.EvsClient() != nil
	migration, err := storageMoveProposeOnce(ctx, engine, proposal, true)
	if err != nil || migration.State != SidecarMigrationPending {
		return migration, err
	}
	// the Owner's signed word in the log is the yes to it, on whichever device they gave it: nobody is asked here again
	if migration, err = engine.beginWhole(migration.MigrationId, identity.SidecarId, func(home *SidecarMigrationHome) {
		home.Named, home.ByLog = true, true
	}); err != nil {
		return nil, err
	}
	self.wakeStorageMoves()
	return migration, nil
}

// Takes back migration, a move of the store into this device that its log calls for no longer: a proposal nobody started,
// and one that the log's naming began, with what it fetched, once the log names another device before its change-over. A
// log that this device can't judge now takes nothing back that is under way.
func (self *Sidecar) takeBackStoreTake(engine *StorageMigrationEngine, identity *SidecarIdentity, migration *SidecarMigration, state *ConfigState) error {
	if migration.State == SidecarMigrationPending {
		return engine.withdrawMigration(migration)
	}
	if migration.Home == nil || !migration.Home.ByLog || !migration.HomeCancels() || state == nil || !storageJoinStateOf(state, migration.Source) {
		return nil
	}
	if indexer, named := state.StoreIndexer(); !named || indexer.SidecarId == identity.SidecarId {
		return nil
	}
	mirrors, err := self.LocalStore().Directory(evsComponentName, evsComponentName)
	if err != nil {
		return err
	}
	if err := engine.cancelHome(mirrors, migration.MigrationId); !errors.Is(err, ErrStorageMigrationRunning) {
		return err
	}
	// its run reads the same word and ends (storageHomeMover.named), and the next pass takes it back
	return nil
}

// The move's proposal: the network store another device holds, in use here, whose verified log state names thisId the
// store indexer. Nil where it does not hold.
func storageMoveTakeProposal(thisId Id, inUse StorageStoreRef, initialized bool, state *ConfigState) *StorageMigrationProposal {
	if state == nil || !initialized || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId == thisId ||
		len(inUse.GenesisSha256) == 0 || !storageJoinStateOf(state, inUse) {
		return nil
	}
	holderId := thisId
	destination := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Clone(state.genesisChain[:])}
	if !storageWholeNames(state, destination) {
		return nil
	}
	source := inUse.clone()
	source.GenesisSha256 = bytes.Clone(state.genesisChain[:])
	return &StorageMigrationProposal{Reason: SidecarMigrationStoreMoved, Source: source, Destinations: []StorageStoreRef{destination}}
}

// Whether this device still holds the network store its log names another device to take over, or has given it to that
// one: it goes on serving it for the others.
func (self *Sidecar) givesHeldStore() bool {
	identity := self.currentIdentity()
	record, err := self.storageStateRecord()
	if identity == nil || err != nil {
		return false
	}
	inUse := self.storageKeptInUse(record)
	return record.StoreLeft || inUse.Mode == StorageModeNetwork && inUse.HolderId != nil && *inUse.HolderId == identity.SidecarId
}

// Offers the move, or takes it back, as soon as this device has read the log's word on who holds the store: the person
// who named this device is told to start it now, not at the next limits answer. What fails is tried at the next pass.
func (self *Sidecar) offerStoreTake(ctx context.Context) {
	component := self.storageComponent()
	identity := self.currentIdentity()
	engine := self.StorageMigrations()
	if component == nil || !component.holdsStores() || identity == nil || engine == nil {
		return
	}
	if _, confined := component.fs.(storageIndexerVolume); confined {
		return
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		// no verified state yet: nothing is known to be due
		return
	}
	inUse, initialized := self.storageJoinInUse()
	if _, err := self.proposeStoreTake(ctx, engine, identity, inUse, initialized, state); err != nil {
		self.log.Warningf("[storage]the store's move to this device was not recorded: %s", err)
	}
}

// Whether the store this device's clients use now is one it holds itself.
func (self *Sidecar) storeInUseOwn() bool {
	tracker := self.storeTracker()
	initialized, inUse := func() (bool, StorageStoreRef) {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		return tracker.initialized, tracker.inUse.clone()
	}()
	if !initialized {
		inUse = self.currentStoreRef()
	}
	identity := self.currentIdentity()
	return identity != nil && inUse.HolderId != nil && *inUse.HolderId == identity.SidecarId
}

// Once the log of the network store this device holds is released to the device it names, has this device's own clients
// follow it there (the file header's switch row). Nothing where no log was released; what fails is tried at the next
// pass.
func (self *Sidecar) leaveHeldStore(ctx context.Context) {
	component := self.storageComponent()
	if component == nil || !self.storeInUseOwn() {
		return
	}
	service := component.Service()
	if service == nil {
		return
	}
	moved, err := service.ConfigSequencer().MovedTo(ctx, service.networkId)
	if err != nil || moved == nil || moved.HolderId == (Id{}) {
		return
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreLeft = true }); err != nil {
		self.log.Warningf("[storage]the store this device gave was not recorded: %s", err)
		return
	}
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	selection := tracker.selection
	tracker.stateLock.Unlock()
	holderId := moved.HolderId
	if _, err := self.followStoreMoved(&selection, StorageMoveClaim{HolderId: &holderId}); err != nil {
		self.log.Infof("[storage]the store this device gave is not followed yet: %s", err)
		return
	}
	component.reconcile()
	self.StorageChanged()
}
