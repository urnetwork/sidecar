//go:build !sidecar_http && !ios_extension

// The run of a move to the hosted store that a person agreed to (storage_upgrade.go), on the device that holds the
// storage. It goes on from the record, which says each step before the next one begins:
//
//	log       each let-in device's admission and designation, both or neither. Then api reserves the log's tip, the
//	          store's log stops at exactly that tip, and api takes the log over. One that stopped goes on here only once
//	          api said that it ended that move. Then the config repo, as any repo
//	pay       nothing. The runner comes back once the files may go
//	files     every other repo, one after the other (storage_upgrade_repo.go), and at last the ones that were made
//	          meanwhile, once the store here takes no new one
//	cleaning  what is left of them here (storage_upgrade_clean.go)
//
// A repo that can't be moved stays in use here, and the others go on. The move then ends as failed, and the person's next
// try begins with that repo anew.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// This device's designation ended before anything had moved.
var errStorageUpgradeEnded = errors.New("storage: the move was ended before it began")

// How long a step waits before it looks again for what is on its way to this device.
const storageUpgradeRetryWait = time.Second

// A device that the yes let in is still only paired, and nothing that could change that is on its way any more.
var errStorageUpgradeNotLetIn = errors.New("storage: a device that was to be let in was not")

// One call of GoOn.
type storageUpgradeRun struct {
	mover       *storageTeamMover
	engine      *StorageMigrationEngine
	migration   *SidecarMigration
	held        *storageUpgradeSource
	source      *EvsClient
	destination *EvsClient
	// the runner's, nil for a call without one
	door *storageMoveDoor
	// how many versions the hidden copy at hand had after its last round
	arrivedVersionCount uint64
	// where the log stood as the repos were last looked up in it (takeRepos)
	lookedPin *bridge.AuthPin
}

// See StorageTeamMover.
func (self *storageTeamMover) GoOn(ctx context.Context, migrationId Id) error {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return ErrStorageMoveAway
	}
	release, err := engine.claimRun(migrationId)
	if err != nil {
		// its record is being changed at this moment
		return errors.Join(ErrStorageMoveAway, err)
	}
	defer release()
	migration, err := engine.Get(migrationId)
	if err != nil {
		return err
	}
	if migration.State != SidecarMigrationRunning && migration.closedRepo() == nil {
		return nil
	}
	door := storageMoveDoorOf(ctx)
	if hold := engine.args.Hold; hold != nil {
		held, release := hold(ctx)
		defer release()
		ctx = held
	}
	if migration.Upgrade == nil {
		return self.goOnSecond(ctx, engine, migration)
	}
	if migration.Upgrade.LeftStore != "" {
		// its store may be closed or gone already
		return storageUpgradeMissing(self.leaveHome(ctx, engine, migration))
	}
	run, err := self.newRun(ctx, engine, migration)
	if err == nil {
		run.door = door
		err = run.goOn(ctx)
	}
	return storageUpgradeMissing(err)
}

// One run of the move on this device, with the storage it leaves.
func (self *storageTeamMover) newRun(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) (*storageUpgradeRun, error) {
	held, err := self.heldSource(migration)
	if err != nil {
		return nil, err
	}
	source, err := engine.args.Client(ctx, migration.Source)
	if err != nil {
		return nil, err
	}
	// the move alone reaches a repo here that is in use there too
	err = source.SetStoreEndpoint(NewStorageInProcessStoreHandle(migration.Source, held.service, &StoragePeer{
		NetworkId: held.identity.NetworkId, ClientId: held.identity.ClientId, SidecarId: held.identity.SidecarId, InProcess: true, mover: true,
	}).Evs())
	if err != nil {
		return nil, err
	}
	destination, err := engine.args.Client(ctx, *migration.Destination)
	if err != nil {
		return nil, err
	}
	return &storageUpgradeRun{mover: self, engine: engine, migration: migration, held: held, source: source, destination: destination}, nil
}

// The open store that migration moves, whichever store this device uses by now: one that it uses no more, the storage having
// gone on from our servers to another device, stands open as the move's source.
func (self *storageTeamMover) heldSource(migration *SidecarMigration) (*storageUpgradeSource, error) {
	identity, api, component := self.sidecar.currentIdentity(), self.sidecar.computeApi(), self.sidecar.storageComponent()
	if identity == nil || api == nil || component == nil {
		return nil, fmt.Errorf("%w: the store that moves is not open", ErrStorageMoveAway)
	}
	service := component.Service()
	if service == nil {
		service = component.sourceService(migration.Source)
	}
	if service == nil {
		return nil, fmt.Errorf("%w: the store that moves is not open", ErrStorageMoveAway)
	}
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return nil, errors.Join(ErrStorageMoveAway, err)
	}
	if migration.Destination == nil || migration.Source.HolderId == nil || *migration.Source.HolderId != identity.SidecarId ||
		service.networkId != identity.NetworkId || !bytes.Equal(migration.Source.GenesisSha256, state.genesisChain[:]) {
		return nil, fmt.Errorf("%w: this device doesn't hold the store that moves", ErrStorageMigrationState)
	}
	return &storageUpgradeSource{service: service, ref: migration.Source.clone(), state: state, identity: identity, api: api}, nil
}

// err as the runner reads it: what the hosted store or the connection lacks now is no end of the move.
func storageUpgradeMissing(err error) error {
	switch {
	case err == nil, errors.Is(err, errStorageMoveStopped), errors.Is(err, ErrStorageMoveAway), errors.Is(err, ErrStorageMoveApproval), errors.Is(err, ErrStorageMoveUnpaid),
		errors.Is(err, ErrStorageDiskFull), errors.Is(err, syscall.ENOSPC):
		return err
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT):
		return fmt.Errorf("%w: %w", ErrStorageMoveUnpaid, err)
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT), IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL),
		// a request to this device's own store that waited for another one too long, and changed nothing
		errors.Is(err, ErrBlobHeld), errors.Is(err, errStorageDeadline),
		StoreUnanswered(err):
		return fmt.Errorf("%w: %w", ErrStorageMoveAway, err)
	}
	return err
}

// Records where the move is, before its next step.
func (self *storageUpgradeRun) save() error {
	self.door.set(self.migration.closedRepo() != nil)
	return self.engine.save(self.migration)
}

// Goes to the stage, which is written down before anything of it is done.
func (self *storageUpgradeRun) begin(stage StorageMoveStage) error {
	self.migration.Stage = stage
	return self.save()
}

// Does what the move's stage asks for, from where it stopped.
func (self *storageUpgradeRun) goOn(ctx context.Context) error {
	if self.migration.Stage == StorageMoveStageLog {
		if err := self.moveLog(ctx); err != nil {
			return err
		}
		if err := self.moveSettings(ctx); err != nil {
			return err
		}
		return self.begin(StorageMoveStagePay)
	}
	if self.migration.Stage == StorageMoveStagePay {
		if err := self.begin(StorageMoveStageFiles); err != nil {
			return err
		}
	}
	if self.migration.Stage == StorageMoveStageFiles {
		if err := self.moveFiles(ctx); err != nil {
			return err
		}
		if err := self.begin(StorageMoveStageCleaning); err != nil {
			return err
		}
	}
	return self.clean(ctx)
}

// Moves the log, beginning again where it went on meanwhile.
func (self *storageUpgradeRun) moveLog(ctx context.Context) error {
	if err := self.mover.sidecar.PostPendingStatements(ctx); err != nil {
		return err
	}
	for range storageUpgradeTipAttemptCount {
		moved, err := self.stepLog(ctx)
		if moved {
			self.mover.sidecar.storageLogCameBack(ctx)
		}
		if moved || err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: the log goes on too fast", ErrStorageMoveAway)
}

// One try at the log, from wherever the store and api have it. False where the next one has to look again.
func (self *storageUpgradeRun) stepLog(ctx context.Context) (moved bool, err error) {
	service, api, upgrade := self.held.service, self.held.api, self.migration.Upgrade
	moveId, stopped, err := service.HostedLogMove(ctx)
	if err != nil {
		return false, err
	}
	if !stopped {
		return false, self.stopLog(ctx)
	}
	if moveId != upgrade.LogMoveId {
		// only the move that the stop names can end it
		upgrade.LogMoveId = moveId
		if err := self.save(); err != nil {
			return false, err
		}
	}
	hosted, err := api.ConfigLogMove(ctx, &moveId)
	if isConfigLogMoveCode(err, configLogMoveUnknownCode) {
		hosted, err = &ConfigLogMove{}, nil
	}
	if err != nil {
		return false, err
	}
	own := hosted.MoveId == moveId
	switch {
	case hosted.State == ConfigLogMoveAdopted:
		if !bytes.Equal(hosted.GenesisSha256, self.migration.Source.GenesisSha256) {
			return false, ErrConfigHostedLog
		}
		if err := self.handedBack(ctx); err != nil {
			return false, err
		}
		service.WakeHosted()
		return true, nil
	case hosted.State == ConfigLogMoveReleased:
		return false, self.handBack(ctx)
	case own && (hosted.State == ConfigLogMoveReserved || hosted.State == ConfigLogMoveWriting):
		upload, _, err := self.mover.readLog(ctx, self.held)
		if err != nil {
			return false, err
		}
		_, err = api.AdoptConfigLog(ctx, moveId, upload)
		if err == nil || isConfigLogMoveCode(err, configLogMoveEndedCode) {
			// the next look says what became of it
			return false, nil
		}
		if refusal := (*SidecarApiError)(nil); !errors.As(err, &refusal) || refusal.Status != http.StatusConflict && refusal.Status != http.StatusForbidden {
			return false, err
		}
		// refused for good. Nobody could change who is in the network while the log stands still
		if taken := self.takeBackLog(ctx, moveId, true); taken != nil || !isConfigLogMoveCode(err, configLogTipMovedCode) {
			return false, errors.Join(err, taken)
		}
		return false, nil
	}
	// api holds nothing that this store's stop fits
	return false, self.takeBackLog(ctx, moveId, !own || hosted.State != ConfigLogMoveEnded)
}

// Has the store's log go on here, once api has said for good that it takes nothing under moveId.
func (self *storageUpgradeRun) takeBackLog(ctx context.Context, moveId Id, ask bool) error {
	if ask {
		if err := self.held.api.CancelConfigLogMove(ctx, &moveId); err != nil {
			return err
		}
	}
	if err := self.held.service.TakeBackLog(ctx, moveId); err != nil {
		return err
	}
	self.migration.Upgrade.LogMoveId = NewId()
	return self.save()
}

// Has api reserve the log's tip, and stops the store's log there.
func (self *storageUpgradeRun) stopLog(ctx context.Context) error {
	if err := self.finishLetIn(ctx); err != nil {
		return err
	}
	service, api, upgrade := self.held.service, self.held.api, self.migration.Upgrade
	upload, _, err := self.mover.readLog(ctx, self.held)
	if err != nil {
		return err
	}
	tip, err := api.ReserveConfigLogMove(ctx, upgrade.LogMoveId, upload)
	switch {
	case isConfigLogMoveCode(err, configLogMoveEndedCode):
		upgrade.LogMoveId = NewId()
		return self.save()
	case isConfigLogMoveCode(err, configLogAdoptedCode), isConfigLogMoveCode(err, configLogMoveWritingCode):
		hosted, err := hostedLogStand(ctx, api)
		if err != nil {
			return err
		}
		if hosted.State == ConfigLogMoveReleased && bytes.Equal(hosted.GenesisSha256, self.migration.Source.GenesisSha256) {
			// the log went home from there, and comes back
			return self.stopLogAgain(ctx, hosted.Tip)
		}
		// this store is from before its log went, and learns it from api
		return service.AskHostedLog(ctx)
	case err != nil:
		return err
	}
	err = service.StopLogForHosted(ctx, self.held.identity.SidecarId, upgrade.LogMoveId, tip)
	if errors.Is(err, ErrConfigTipMoved) {
		// the next reservation under the same id moves api's tip along
		return nil
	}
	return err
}

// Has each device that the yes let in stand in the log with its designation, before the log stops.
func (self *storageUpgradeRun) finishLetIn(ctx context.Context) error {
	service := self.held.service
	state, err := service.sequencer.State(ctx, service.networkId)
	if err != nil {
		return err
	}
	designated := map[Id]bool{}
	for _, designation := range state.HostedStorageSources() {
		designated[designation.SidecarId] = true
	}
	if !designated[self.held.identity.SidecarId] {
		return self.endBeforeStop(ctx, errStorageUpgradeEnded, false)
	}
	proposed := map[Id]bool{}
	for _, proposal := range state.AdmissionProposals() {
		proposed[proposal.SidecarId] = true
	}
	missing := []Id{}
	waiting := false
	for _, device := range self.migration.Upgrade.LetIn {
		row := state.SidecarRow(device.SidecarId)
		switch {
		case row == nil || row.GetRevokedAt() != 0:
			// it left the network since the yes, and stays out
		case configRowPaired(row) && proposed[device.SidecarId]:
			waiting = true
		case configRowPaired(row):
			// the yes can't be kept any more
			return self.endBeforeStop(ctx, errStorageUpgradeNotLetIn, true)
		case !designated[device.SidecarId]:
			missing = append(missing, device.SidecarId)
		}
	}
	if len(missing) != 0 {
		if _, err := self.mover.awaitLog(ctx, state.Pin()); err != nil {
			return err
		}
		act, err := self.mover.sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			return err
		}
		for _, sidecarId := range missing {
			if err := addHostedDesignation(act, sidecarId, false); err != nil {
				return err
			}
		}
		pins, err := act.Run(ctx, nil)
		if errors.Is(err, ErrSidecarActPending) {
			return errors.Join(ErrStorageMoveAway, err)
		}
		if err != nil {
			return err
		}
		if _, err := self.mover.awaitLog(ctx, pins[len(pins)-1]); err != nil {
			return err
		}
	}
	if waiting {
		return ErrStorageMoveApproval
	}
	return nil
}

// Ends a move whose log never stopped, cause saying why. A cut may have left its reservation at api, which goes first, then
// this device's designation where it still stands: all is as before the yes. The record stays as failed with cause, which the person reads, and the
// next yes takes its place. Where api has gone on from the reservation this store is from before that, and learns it.
func (self *storageUpgradeRun) endBeforeStop(ctx context.Context, cause error, designated bool) error {
	upgrade := self.migration.Upgrade
	err := self.held.api.CancelConfigLogMove(ctx, &upgrade.LogMoveId)
	switch {
	case isConfigLogMoveCode(err, configLogMoveUnknownCode), isConfigLogMoveCode(err, configLogMoveEndedCode):
	case isConfigLogMoveCode(err, configLogMoveWritingCode), isConfigLogMoveCode(err, configLogAdoptedCode):
		hosted, err := hostedLogStand(ctx, self.held.api)
		if err != nil {
			return err
		}
		if hosted.State == ConfigLogMoveReleased {
			// it went home from there, so nothing was reserved, and it has not stopped here
			break
		}
		if err := self.held.service.AskHostedLog(ctx); err != nil {
			return err
		}
		return fmt.Errorf("%w: our servers hold the log already", ErrStorageMoveAway)
	case err != nil:
		return err
	}
	if designated {
		if err := self.mover.endDesignations(ctx, self.held); err != nil {
			return err
		}
	}
	upgrade.Ended = true
	return errors.Join(cause, self.save())
}

// Moves the config repo, which every device reads its settings from: right after the log and before anything is paid.
func (self *storageUpgradeRun) moveSettings(ctx context.Context) error {
	upgrade := self.migration.Upgrade
	if upgrade.Config == nil {
		repoId, err := IdFromBytes(self.held.state.Genesis().GetConfigRepoId())
		if err != nil {
			return err
		}
		upgrade.Config = &SidecarMigrationRepo{RepoId: repoId, Kind: protocol.RepoKind_REPO_KIND_CONFIG, Admin: true}
		if err := self.save(); err != nil {
			return err
		}
	}
	stays, err := self.try(ctx, upgrade.Config, self.moveRepo)
	return errors.Join(stays, err)
}

// Has step take repo on. stays says why the repo stays in use here, which is no end for the others; err ends the call.
func (self *storageUpgradeRun) try(ctx context.Context, repo *SidecarMigrationRepo, step func(context.Context, *SidecarMigrationRepo) error) (stays error, err error) {
	for {
		cause := step(ctx, repo)
		if cause == nil {
			return nil, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if missing := storageUpgradeMissing(cause); !storageUpgradeRepoFailed(missing) {
			goesOn, err := self.hold(ctx, repo, missing)
			if goesOn {
				continue
			}
			return nil, err
		}
		moves, err := self.giveUp(ctx, repo, cause)
		if err != nil {
			return nil, err
		}
		if !moves {
			return cause, nil
		}
	}
}

// Moves every repo that is still here, and answers nil once the store holds none in use and takes no new one.
func (self *storageUpgradeRun) moveFiles(ctx context.Context) error {
	failed := map[Id]error{}
	for {
		if err := self.takeRepos(ctx); err != nil {
			return err
		}
		open := slices.DeleteFunc(slices.Clone(self.migration.Repos), func(repo *SidecarMigrationRepo) bool {
			return repo.Finished() || repo.Stays != nil || failed[repo.RepoId] != nil
		})
		if closed := self.migration.closedRepo(); closed != nil {
			// it may be closed no longer than it has to be, so the others wait
			stays, err := self.try(ctx, closed, self.moveRepo)
			if err != nil {
				return err
			}
			if stays != nil {
				failed[closed.RepoId] = stays
			}
			if self.migration.closedRepo() == nil && !self.door.allows(ctx) {
				return errStorageMoveStopped
			}
			continue
		}
		if len(open) == 0 {
			if self.migration.Upgrade.Closed || len(failed) != 0 {
				break
			}
			if err := self.closeToNewRepos(ctx); err != nil {
				return err
			}
			// one that was made just before
			continue
		}
		// every repo has its hidden place before the first one's files, so that the hosted store knows them all
		for _, step := range []func(context.Context, *SidecarMigrationRepo) error{self.placeRepo, self.moveRepo} {
			for _, repo := range open {
				if failed[repo.RepoId] != nil {
					continue
				}
				stays, err := self.try(ctx, repo, step)
				if err != nil {
					return err
				}
				if stays != nil {
					failed[repo.RepoId] = stays
				}
			}
		}
	}
	errs := []error{}
	for repoId, err := range failed {
		errs = append(errs, fmt.Errorf("repo %s: %w", repoId, err))
	}
	return errors.Join(errs...)
}

// Whether err is about the repo at hand alone, so that the others go on.
func storageUpgradeRepoFailed(err error) bool {
	for _, wait := range []error{errStorageMoveStopped, ErrStorageMoveAway, ErrStorageMoveApproval, ErrStorageMoveUnpaid, ErrStorageDiskFull, syscall.ENOSPC} {
		if errors.Is(err, wait) {
			return false
		}
	}
	// an answer of api's or a connection to it, which the runner waits for too
	return storageMoveAwayWait(err) == StorageMoveWaitNone
}

// Brings the record's repos up to the log: those that were made since come in, and one that was deleted before it opened
// with the hosted store leaves, its hidden copy taken back. One that is another member's to bring leaves once the store here
// has its deletion too. A deleted repo that is restored comes in again.
func (self *storageUpgradeRun) takeRepos(ctx context.Context) error {
	state, err := self.mover.sidecar.verifiedConfigState()
	if err != nil {
		return errors.Join(ErrStorageMoveAway, err)
	}
	self.lookedPin = state.Pin()
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	deleted := func(repoId Id) bool {
		deletion := acl.Repo(repoId).GetDeletion()
		return deletion != nil && deletion.GetRestoredAt() == 0
	}
	kept := []*SidecarMigrationRepo{}
	for _, repo := range self.migration.Repos {
		if repo.Admin && deleted(repo.RepoId) && !storageUpgradeOpened(repo.Step) {
			if err := self.takeBack(ctx, repo); err != nil {
				return err
			}
			continue
		}
		if repo.Step == SidecarMigrationStepNone || repo.Step == SidecarMigrationStepInventoried {
			home, err := self.homeRepo(ctx, repo.RepoId)
			if err != nil {
				return err
			}
			if home.GetState() == protocol.EvsRepoState_EVS_REPO_KEYING {
				// as one that nobody has written to below, though the yes listed it
				continue
			}
			if deleted(repo.RepoId) && !storageUpgradeInUse(home) {
				// another member's own: this move has nothing of it with the hosted store, which would refuse this device
				continue
			}
		}
		kept = append(kept, repo)
	}
	self.migration.Repos = kept
	repos, err := storageMigrationReposFrom(state, self.held.identity.SidecarId, self.mover.sidecar.clock.Now())
	if err != nil {
		return err
	}
	_, administers, err := self.heldRights(ctx)
	if err != nil {
		return err
	}
	for _, repo := range repos {
		if self.migration.repo(repo.RepoId) != nil || deleted(repo.RepoId) {
			continue
		}
		repo.Admin = administers(repo.RepoId)
		object, err := self.homeRepo(ctx, repo.RepoId)
		if err != nil {
			return err
		}
		if !storageUpgradeInUse(object) {
			// nobody has written to it, and it is made again wherever it is used first
			continue
		}
		if repo.Admin {
			err := storageMigrateListObjects(ctx, self.source, repo.RepoId, func(object *protocol.EvsListedObject) error {
				repo.ObjectCount += 1
				repo.ByteCount += int64(object.GetByteCount())
				return nil
			})
			if err != nil {
				return err
			}
		}
		if object.GetState() == protocol.EvsRepoState_EVS_REPO_MOVING {
			// by a move whose record is lost
			repo.Closed = &SidecarMigrationClosed{AtMillis: self.nowMillis()}
		}
		self.migration.Repos = append(self.migration.Repos, repo)
	}
	if err := self.judgeRights(ctx); err != nil {
		return err
	}
	self.migration.ByteCount = 0
	for _, repo := range self.migration.Repos {
		self.migration.ByteCount += repo.ByteCount
	}
	return self.save()
}

// Has the store here take no new repo any more, durably, before the last look at which ones there are.
func (self *storageUpgradeRun) closeToNewRepos(ctx context.Context) error {
	genesis := bytes.Clone(self.migration.Source.GenesisSha256)
	if err := self.mover.sidecar.updateStorageStateRecordFor(&self.held.service.networkId, func(record *StorageStateRecord) {
		record.NewReposAtHosted = genesis
	}); err != nil {
		return err
	}
	if err := self.held.service.CloseToNewRepos(ctx); err != nil {
		return err
	}
	self.migration.Upgrade.Closed = true
	return self.save()
}

// Waits a moment for what is on its way to this device.
func (self *storageUpgradeRun) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-self.mover.sidecar.clock.After(storageUpgradeRetryWait):
		return nil
	}
}

// The held store frozen as it is, once this device has verified the log up to where the store has it.
func (self *storageUpgradeRun) snapshot(ctx context.Context) (*StorageExportSnapshot, error) {
	for range storageUpgradeTipAttemptCount {
		snapshot, err := self.mover.sidecar.OpenStorageWholeGkmSource(ctx, self.migration.Source)
		if !errors.Is(err, ErrStorageMigrationIncomplete) {
			return snapshot, err
		}
		// one of the two has read further on in the log than the other
		self.held.service.WakeHosted()
		if err := self.wait(ctx); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: the store and this device read different ends of the log", ErrStorageMoveAway)
}
