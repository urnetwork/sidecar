//go:build !sidecar_http && !ios_extension

// A whole move down (§7.9's downgrade row; §11.13.1's downgrade row; D-EVS-80): the hosted store of a network whose
// plan ended, into the store this device holds, its island or the network's.
//
//	who       the device that will hold the store, an Owner's, whose own service pulls the log and the key objects. It
//	          is run where the tier names that store alone: a plan that came back leaves the hosted store as it is
//	claim     the config repo's cut under the migration's id comes first. evs takes one migration's cut, so of two
//	          devices moving one store down only one goes on, and no log is ever continued twice
//	log       api appended nothing since the network fell to Community, and on Pro goes on up to the stop below, which it
//	          refuses at any tip but its last: the log is then read again. It is read whole, held to the tip this device had
//	          verified before, verified from its Genesis with the config repo's pushes, and written to this device's
//	          store, which continues it. Before that api stops its log at that tip for good (POST
//	          /network/config/release): it appends nothing until the log is handed back, whatever the network pays. A
//	          store that sequences the log already, a kill having come before the record of it, reads nothing again
//	          before api is asked to stop, this device's store judges the run it is to write and writes nothing
//	          (CheckRunBack), so api never stops for a store that then refuses the log
//	back      a store that holds another log or does not take this one, a claim another migration holds, a run that
//	          does not verify, or repos that changed since the move listed them, as a local Pro's can, opens the config
//	          repo again and leaves the hosted store as it was. Once api has stopped, nothing gives it back: the move
//	          only goes on
//	paid      the plan is asked for again under the claim. One that came back leaves the hosted store as it is; from
//	          there the store is recorded as arriving, and a payment later lets the move end, after which the store
//	          moves up again past api's own tip (storage_migrate_upgrade.go)
//	repo      once it is stopped, gkm serves its key objects to its mover (storage_migrate_hosted_source.go); they are
//	          copied byte for byte and the destination bound to them, as a move up's are
//	switch    this device's clients take the store it holds, under the same Genesis; the hosted copy of each repo was
//	          freed as it arrived
//	left      the log goes on naming a device whose storage was on its way to our servers, and the storage could go to no
//	          other device, nor that one be removed. So this device ends the name of each that gave nothing over: a later
//	          one's store merges into this one now, and the first one only cleans up what is left of it, where all of it
//	          had come. A repo that our servers never held may be on the first one alone, whose name then stays
//	again     a store that moved up from this device and comes back continues the log it stopped at (TakeRunBack), and
//	          its moved repos arrive again (QD-1559)
//
// The store arrives in the directory of the store this device holds. Incomplete: a device whose directory still holds
// another log's store refuses, since the component opens no second store beside it.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One whole move down.
type storageWholeDown struct {
	sidecar     *Sidecar
	source      StorageStoreRef
	destination StorageStoreRef
	service     *StorageService
	from        *EvsClient
	to          *EvsClient
	log         storageLogReleaser
	// The log's state by which this device moves a repo, an Owner's where it is nil.
	state func(source StorageStoreRef) (*ConfigState, error)
}

// Opens both stores of a whole move down into access, which has the switch.
func openStorageWholeDown(ctx context.Context, sidecar *Sidecar, source StorageStoreRef, destination StorageStoreRef, access *StorageMigrationWholeAccess) (*StorageMigrationWholeAccess, error) {
	whole := &storageWholeDown{sidecar: sidecar, source: source, destination: destination}
	identity, follower, component := sidecar.currentIdentity(), sidecar.ConfigFollower(), sidecar.storageComponent()
	if identity == nil || storageMigrateHolder(destination) != identity.SidecarId {
		return nil, errStorageWholeNotHolder
	}
	if component == nil || sidecar.sidecarApi == nil {
		return nil, ErrStorageStoreUnreachable
	}
	if follower == nil || follower.Client() == nil {
		return nil, ErrStorageRefused
	}
	if arriving, err := sidecar.storageArriving(destination); err != nil {
		return nil, err
	} else if !arriving {
		if err := sidecar.storageMovesDownTo(destination); err != nil {
			return nil, err
		}
	}
	if whole.service = component.Service(); whole.service == nil || whole.service.networkId != identity.NetworkId {
		return nil, ErrStorageStoreUnreachable
	}
	if err := follower.Client().CatchUp(ctx); err != nil {
		return nil, errors.Join(errStorageMigrateRetryPending, err)
	}
	if _, err := sidecar.storageWholeSourceState(source); err != nil {
		return nil, err
	}
	var err error
	if whole.from, err = sidecar.storageMigrationClient(ctx, source); err != nil {
		return nil, err
	}
	if whole.to, err = sidecar.storageMigrationClient(ctx, destination); err != nil {
		return nil, err
	}
	whole.log = sidecar.sidecarApi
	access.Source, access.Destination = whole.from, whole.to
	access.Repos, access.HandOver, access.Arrive = sidecar.storageWholeRepos, whole.handOver, whole.arrive
	access.StillFrees = whole.stillFrees
	access.Administer = sidecar.administerWholeRepo
	return access, nil
}

// Takes the hosted log into this device's store (the file header's claim, log and back rows). Safe to run again at any
// point.
func (self *storageWholeDown) handOver(ctx context.Context, migrationId Id, check func(repos []*SidecarMigrationRepo) error) error {
	configRepoId, err := self.claim(ctx, migrationId)
	if err != nil {
		return err
	}
	if err := self.arriving(ctx); err != nil {
		if !errors.Is(err, ErrStorageMoveUnnamed) {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		if backErr := self.giveBack(ctx, migrationId, configRepoId); backErr != nil {
			return errors.Join(errStorageMigrateRetryPending, err, backErr)
		}
		return errors.Join(ErrStorageMigrationHandoverRefused, err)
	}
	if err := self.checkRepos(ctx, migrationId, configRepoId, check); err != nil {
		return err
	}
	err = self.takeLog(ctx, migrationId, configRepoId)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !storageWholeRunRefused(err) {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	if backErr := self.giveBack(ctx, migrationId, configRepoId); backErr != nil {
		return errors.Join(errStorageMigrateRetryPending, err, backErr)
	}
	return errors.Join(ErrStorageMigrationHandoverRefused, err)
}

// Has check judge the repos the log names at its newest entry, before its source is asked to stop. Repos that changed
// since the move listed them say that the log goes on, whatever an earlier run asked of it, so nothing has left the
// source: the config repo opens again there, and no change to the network's settings waits for the person's next answer.
func (self *storageWholeDown) checkRepos(ctx context.Context, migrationId Id, configRepoId Id, check func(repos []*SidecarMigrationRepo) error) error {
	repos, err := self.sidecar.storageWholeRepos(ctx)
	if err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	if err := check(repos); err != nil {
		if backErr := self.giveBack(ctx, migrationId, configRepoId); backErr != nil {
			return errors.Join(errStorageMigrateRetryPending, err, backErr)
		}
		return err
	}
	return nil
}

// Stops the config repo under the move's id (the file header's claim row), the move recorded open first.
func (self *storageWholeDown) claim(ctx context.Context, migrationId Id) (Id, error) {
	state, err := self.sidecar.storageWholeSourceState(self.source)
	if err != nil {
		return Id{}, errors.Join(errStorageMigrateRetryPending, err)
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return Id{}, err
	}
	if err := self.sidecar.BeginStoreMoveDurably(); err != nil {
		return Id{}, errors.Join(errStorageMigrateRetryPending, err)
	}
	err = storageMigrateMove(ctx, self.from, migrationId, configRepoId, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED)
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY) {
		// a device that handed the log back when the plan last returned, and never came back, may have left it stopped
		ended, leftErr := self.sidecar.endHostedLogClaimLeft(ctx, self.from, configRepoId, state.Pin().GetVersion(), state.pinAt)
		if leftErr != nil {
			return Id{}, errors.Join(errStorageMigrateRetryPending, leftErr)
		}
		if ended {
			err = storageMigrateMove(ctx, self.from, migrationId, configRepoId, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED)
		}
	}
	switch {
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY), IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED):
		return Id{}, errors.Join(ErrStorageMigrationHandoverRefused, errStorageWholeClaimed, err, self.sidecar.abandonStoreMove())
	case err != nil:
		// the cut may stand: the next run finds it
		return Id{}, errors.Join(errStorageMigrateRetryPending, err)
	}
	return configRepoId, nil
}

// Under the claim, asks api again that the plan still leaves the store to this device, once, and records the store as
// arriving here: from then the move goes on to its end, whatever the plan does (the file header's paid row).
func (self *storageWholeDown) arriving(ctx context.Context) error {
	if arriving, err := self.sidecar.storageArriving(self.destination); err != nil || arriving {
		return err
	}
	if err := self.sidecar.refreshStorageLimits(ctx, self.sidecar.sidecarApi); err != nil {
		return err
	}
	if err := self.sidecar.storageMovesDownTo(self.destination); err != nil {
		return err
	}
	kept := storageStateStoreRef(self.destination.clone())
	return self.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreArriving = &kept })
}

// Ends the hosted designations of the devices that gave nothing over (the file header's left row), once this device's clients
// use the store here, whose log it is. unplaced are the repos that our servers never held. Safe to run again: it ends what
// stands. A log that doesn't answer is asked again, and one that refuses keeps nobody from the storage, which is home.
func (self *Sidecar) endHostedDesignationsLeft(ctx context.Context, unplaced []Id) error {
	if follower := self.ConfigFollower(); follower != nil && follower.Client() != nil {
		if err := follower.Client().CatchUp(ctx); err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	kept := slices.ContainsFunc(unplaced, func(repoId Id) bool { return !storageSecondDeleted(acl.Repo(repoId)) })
	left := []Id{}
	for index, designation := range slices.Backward(state.HostedStorageSources()) {
		if _, given := state.HostedStoreMerge(designation.SidecarId); !given && !(index == 0 && kept) {
			left = append(left, designation.SidecarId)
		}
	}
	if len(left) == 0 {
		return nil
	}
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	for _, sidecarId := range left {
		if err := addHostedDesignation(act, sidecarId, true); err != nil {
			return err
		}
	}
	if _, err := act.Run(ctx, nil); err != nil && !errors.Is(err, ErrSidecarActPending) {
		// one whose answer was lost is posted again by itself
		if ctx.Err() != nil {
			return ctx.Err()
		}
		self.log.Warningf("[storage]the log still names %d devices whose storage was to go to our servers: %s", len(left), err)
	}
	return nil
}

// Whether a move down already brings the hosted store into destination here.
func (self *Sidecar) storageArriving(destination StorageStoreRef) (bool, error) {
	record, err := self.storageStateRecord()
	if err != nil {
		return false, err
	}
	return record.StoreMoveOpen && record.StoreArriving != nil && storageSameStore(StorageStoreRef(*record.StoreArriving), destination), nil
}

// Refuses a move down the plan does not call for: ErrStorageMoveUnnamed where it keeps the store hosted, which the tier
// alone does not say, since a Pro network's store is its own devices' unless a compute plan hosts it (QD-1933).
// The person's own choice to bring it home (storage_home_mover.go) stands beside a plan that would keep it, as long as api
// takes the move.
func (self *Sidecar) storageMovesDownTo(destination StorageStoreRef) error {
	if self.storageGoesHome() {
		if record, err := self.storageStateRecord(); err == nil && record.StoreHome != nil && storageSameStore(StorageStoreRef(*record.StoreHome), destination) {
			return nil
		}
	}
	if !self.storageModeKnown() || !storageSameStore(self.currentStoreRef(), destination) {
		return fmt.Errorf("%w: the plan keeps the store hosted", ErrStorageMoveUnnamed)
	}
	return nil
}

// Has release stop the hosted log at the tip read answers, and answers that run; nil where this device's store sequences the
// log already. A Pro network's log goes on up to its stop, so it is read again where it moved past a refused tip.
func storageWholeStop(ctx context.Context, release func(ctx context.Context, run *ConfigAdoptedRun) (*bridge.AuthPin, error), read func() (*ConfigAdoptedRun, error)) (*ConfigAdoptedRun, error) {
	var last *bridge.AuthPin
	var refused error
	for {
		run, err := read()
		if err != nil || run == nil {
			return nil, err
		}
		tip := run.Tip()
		if refused != nil && equalConfigAdoptionPin(tip, last) {
			return nil, errors.Join(errStorageWholeNotReleased, refused)
		}
		released, err := release(ctx, run)
		switch {
		case configAdoptRefused(err):
			last, refused = tip, err
		case err != nil:
			// the stop may stand: the next run finds it
			return nil, err
		case !equalConfigAdoptionPin(released, tip):
			return nil, errors.Join(errStorageWholeNotReleased, ErrConfigAdoptDisagrees)
		default:
			return run, nil
		}
	}
}

// Reads and verifies the hosted log, has api stop it at the tip read, and writes it here.
func (self *storageWholeDown) takeLog(ctx context.Context, migrationId Id, configRepoId Id) error {
	run, err := storageWholeStop(ctx, self.askRelease, func() (*ConfigAdoptedRun, error) {
		return self.readRun(ctx, migrationId, configRepoId)
	})
	if err != nil || run == nil {
		return err
	}
	return self.writeReleased(ctx, run)
}

// Writes the run its source has stopped at the end of. No failure gives the store back, since the source sequences the
// log no longer. The join listens for the network's devices from here on, as the log names this device its store: its
// passes since the store opened found no such log, and the next would be up to HolderRetryInterval away.
func (self *storageWholeDown) writeReleased(ctx context.Context, run *ConfigAdoptedRun) error {
	if err := self.service.TakeRunBack(ctx, run, storageMigrateHolder(self.source)); err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	self.sidecar.storageJoin().signal(false)
	return nil
}

// The source's log to the newest entry this device has verified, read whole and verified from its Genesis with the
// config repo's pushes. Nil where this device's store has taken it already: a kill can fall between that and the
// migration's record of it, and other devices may have filed here since.
func (self *storageWholeDown) readRun(ctx context.Context, migrationId Id, configRepoId Id) (*ConfigAdoptedRun, error) {
	client := self.sidecar.ConfigFollower().Client()
	if err := client.CatchUp(ctx); err != nil {
		return nil, err
	}
	state := client.State()
	if state == nil || state.Base() == nil {
		return nil, fmt.Errorf("%w: this device has not verified the source's log", ErrStorageMigrationIncomplete)
	}
	tip, networkId, sequencer := state.Pin(), self.service.networkId, self.service.ConfigSequencer()
	if held, err := sequencer.State(ctx, networkId); err == nil && held != nil {
		if held.genesisChain != state.genesisChain {
			return nil, errStorageWholeKeepsOther
		}
		moved, err := sequencer.MovedTo(ctx, networkId)
		if err != nil {
			return nil, err
		}
		if moved == nil && held.OnChain(tip) {
			return nil, nil
		}
	}
	adoption, err := readConfigHandoffPages(ctx, self.log.ReadConfigProjection, 0, tip)
	if err != nil {
		return nil, err
	}
	if adoption.ConfigPushes, err = readConfigHandoffPushes(ctx, self.from, migrationId, configRepoId, state.Base().GetConfigVersion()); err != nil {
		return nil, err
	}
	run, err := sequencer.VerifyConfigHandoff(adoption.SignedGenesis, adoption.Entries, adoption.Rows, adoption.ConfigPushes)
	if err != nil {
		return nil, errors.Join(errStorageWholeRunInvalid, err)
	}
	if !equalConfigAdoptionPin(run.Tip(), tip) || bridge.GenesisChain(adoption.SignedGenesis) != state.genesisChain {
		return nil, errors.Join(errStorageWholeRunInvalid, ErrConfigAdoptDisagrees)
	}
	return run, nil
}

// Asks the log's source to stop at the end of run, once this device's store has judged the run and takes it.
func (self *storageWholeDown) askRelease(ctx context.Context, run *ConfigAdoptedRun) (*bridge.AuthPin, error) {
	if err := self.service.ConfigSequencer().CheckRunBack(ctx, self.service.networkId, run, storageMigrateHolder(self.source)); err != nil {
		if configRunNotTaken(err) {
			return nil, errors.Join(errStorageWholeNotTaken, err)
		}
		return nil, err
	}
	return self.log.PostConfigRelease(ctx, run.Tip())
}

// What a whole move asks of its source's log, api's or a holder's: its pages, and its stop at tip for this device's
// store, which the same call again answers alike.
type storageLogReleaser interface {
	ConfigProjectionReader
	PostConfigRelease(ctx context.Context, tip *bridge.AuthPin) (*bridge.AuthPin, error)
}

// The source goes on sequencing its log: its plan keeps it, or it is not this device's to take.
var errStorageWholeNotReleased = errors.New("storage: the store's log was not released to this device")

// The hosted log's run does not verify, or is another than the one this device had verified.
var errStorageWholeRunInvalid = errors.New("storage: the hosted log does not verify as this device knows it")

// This device's store does not take the log, asked before the log's source stops for it.
var errStorageWholeNotTaken = errors.New("storage: this device's store does not take the log")

// Whether a log's taking failed for good, with nothing of it written here and its source sequencing it still: the store
// keeps another log, or the run is not one it may continue.
func storageWholeRunRefused(err error) bool {
	if errors.Is(err, errStorageMigrateRetryPending) {
		return false
	}
	return errors.Is(err, errStorageWholeKeepsOther) || errors.Is(err, errStorageWholeRunInvalid) ||
		errors.Is(err, errStorageWholeNotReleased) || errors.Is(err, errStorageWholeNotTaken) || errors.Is(err, ErrConfigAdoptDisagrees) ||
		configLogMoved(err)
}

// The config repo opens again at the hosted store and the move closes, nothing of the store having left it.
func (self *storageWholeDown) giveBack(ctx context.Context, migrationId Id, configRepoId Id) error {
	if err := storageMigrateMove(ctx, self.from, migrationId, configRepoId, protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED); err != nil {
		return err
	}
	if !storageRefHosted(self.source) {
		// our servers may have this device as the one with the storage by now, which the source goes on having
		if err := self.sidecar.keepStorageHolder(ctx, storageMigrateHolder(self.source), storageMigrateHolder(self.destination)); err != nil {
			return err
		}
	}
	return self.sidecar.abandonStoreMove()
}

// Whether this device's store still deletes a copy of the repo that it gave away before this move.
func (self *storageWholeDown) stillFrees(ctx context.Context, repoId Id) (bool, error) {
	cluster, err := self.service.backend.BlobStore().FirstCluster()
	if err != nil {
		return false, err
	}
	return StorageStillFrees(ctx, cluster, repoId)
}

// The repo's arrival after its cut: placed, bound to the stopped source, its key objects copied.
func (self *storageWholeDown) arrive(ctx context.Context, migrationId Id, arrivalId Id, repoId Id) error {
	stateOf := self.state
	if stateOf == nil {
		stateOf = self.sidecar.storageWholeSourceState
	}
	state, err := stateOf(self.source)
	if err != nil {
		return err
	}
	sourceKeys, err := self.sidecar.storageWholeGkmClient(state, self.source, repoId)
	if err != nil {
		return err
	}
	keys, err := self.sidecar.storageWholeGkmClient(state, self.destination, repoId)
	if err != nil {
		return err
	}
	source := newStorageHostedSource(state, migrationId, repoId, self.from, sourceKeys, self.sidecar.clock.Now())
	destination := self.to.Repo(repoId)
	if err := destination.PlaceWholeMigration(ctx, arrivalId); err != nil {
		return err
	}
	if err := destination.BindWholeMigrationArrival(ctx, migrationId, arrivalId, source); err != nil {
		return err
	}
	return newStorageWholeGkmGroups(source, keys, &arrivalId)(ctx, migrationId, self.source, self.destination, repoId)
}
