//go:build !sidecar_http && !ios_extension

// What a Sidecar gives its engine for a whole move up, a move down's being storage_migrate_whole_down.go's
// and one between two devices storage_migrate_whole_across.go's (§7.9's upgrade row; §11.13.1's copy row; D-EVS-80, D-TEAM-36):
// the store this device holds, an island or the network's, into the network's empty hosted store.
//
//	who       the device that holds the store, an Owner's, whose own sidecar the log's Genesis names, since api adopts
//	          a log from that device alone (§7.9's who). Any other whole move is refused before anything is recorded
//	renewal   a log api still holds the start of, which moved down from it and comes back, is handed over by the Owner's
//	          device that holds it, whoever founded it: what follows api's own tip, or that tip alone where nothing
//	          does (QD-1569)
//	log       the move is recorded open first (BeginStoreMoveDurably), then the held log stops at its tip, durably, then
//	          its whole run goes to api with the config repo's pushes from version 1. api verifies it from its Genesis
//	back      an adoption api refuses while it holds no log of the network's gives the log back: it sequences on at the
//	          tip it stopped at, the move closes, and nothing moved. So does one refused because api holds another log,
//	          which this store can join only by a merge
//	unclear   an answer that was lost, or one api gave while it holds part of the run, leaves the log stopped: the
//	          same run goes again at the next resume, and never do two sequencers append to one log
//	alone     a tip handed over alone leaves no trace in what api holds, and api refuses the same tip again once the
//	          plan has fallen since or the log it goes on with admits this device no longer. A log of api's that went on
//	          past the tip was handed over; else this store's goes on only once api has stopped at that tip
//	reserve   an island's repos are placed at the hosted store as soon as the log is handed over, and one left behind there
//	          is given back as moved to the island (storage_migrate_whole.go's reserve row). The log of a network's store
//	          names its holder, whom a device that joins asks itself (storage_follow.go's joined row)
//	repo      after the repo's cut, its key service takes no write while one snapshot of the store is read: the
//	          destination reserves the arrival, is bound to the source's exact generation floor and group forms, and
//	          takes the repo's key objects byte for byte
//	switch    once every repo is freed or left behind, this device's clients take the hosted store, under the same
//	          Genesis, and the store it held closes, opening again only as the finished move's source

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Gives the engine the whole moves this leg can run.
func init() {
	storageMigrationWholeAccess = openStorageWholeAccess
}

// One whole move's two stores.
type storageWholeAccess struct {
	sidecar     *Sidecar
	source      StorageStoreRef
	destination StorageStoreRef
	service     *StorageService
	from        *EvsClient
	to          *EvsClient
	adopter     ConfigLogAdopter
	log         storageLogReleaser
	// where api's own copy of this log ends, one that moved down from it: it takes what follows alone. Nil where api
	// holds none
	past *bridge.AuthPin
}

// Opens both stores of a whole move; with no source needed, only what the switch asks.
func openStorageWholeAccess(ctx context.Context, sidecar *Sidecar, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationWholeAccess, error) {
	if err := storageWholeBuilt(source, destination); err != nil {
		return nil, err
	}
	access := &StorageMigrationWholeAccess{Switch: func(ctx context.Context) error { return sidecar.switchWholeStore(ctx, destination) }}
	if source.Mode == StorageModeIsland && storageRefHosted(destination) {
		access.GiveBack = func(ctx context.Context, migrationId Id, repoId Id) error {
			hosted, err := sidecar.storageMigrationClient(ctx, destination)
			if err != nil {
				return errors.Join(errStorageMigrateRetryPending, err)
			}
			err = hosted.Repo(repoId).GiveBackWholeMigration(ctx, migrationId, protocol.EvsStoreMode_EVS_STORE_ISLAND)
			if err != nil {
				sidecar.log.Infof("[storage]the hosted store did not take back the place of a repo left behind: %s", err)
			}
			return err
		}
	}
	if !sourceNeeded {
		access.SourceOver = sidecar.wholeStoreSwitched(destination)
		return access, nil
	}
	if storageRefHosted(source) {
		return openStorageWholeDown(ctx, sidecar, source, destination, access)
	}
	if storageWholeAcrossStores(source, destination) {
		return openStorageWholeAcross(ctx, sidecar, source, destination, access)
	}
	if sidecar.sidecarApi == nil {
		return nil, ErrStorageStoreUnreachable
	}
	whole := &storageWholeAccess{
		sidecar: sidecar, source: source, destination: destination, adopter: sidecar.sidecarApi, log: sidecar.sidecarApi,
	}
	follower := sidecar.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil, ErrStorageRefused
	}
	// the source's policy is judged at its own newest entry, which a stopped log still serves
	if err := follower.Client().CatchUp(ctx); err != nil {
		return nil, errors.Join(errStorageMigrateRetryPending, err)
	}
	held, state, err := sidecar.storageWholeGkmSource(source)
	if err != nil {
		return nil, err
	}
	service, ok := held.(*StorageService)
	if !ok {
		// only the program that holds the store's log itself can hand it over
		return nil, ErrStorageStoreUnreachable
	}
	if whole.past, err = sidecar.storageWholePast(ctx, service, state); err != nil {
		return nil, errors.Join(errStorageMigrateRetryPending, err)
	}
	identity := sidecar.currentIdentity()
	if identity == nil || whole.past == nil && !bytes.Equal(state.Genesis().GetOwnerSidecarId(), identity.SidecarId.Bytes()) {
		return nil, errStorageWholeNotFounder
	}
	if whole.past != nil && !sidecar.storageGraceOwnerDevice() {
		return nil, errStorageWholeNotOwner
	}
	whole.service = service
	if whole.from, err = sidecar.storageMigrationClient(ctx, source); err != nil {
		return nil, err
	}
	if whole.to, err = sidecar.storageMigrationClient(ctx, destination); err != nil {
		return nil, err
	}
	access.Source, access.Destination = whole.from, whole.to
	access.Repos, access.HandOver, access.Arrive = whole.repos, whole.handOver, whole.arrive
	access.Administer = sidecar.administerWholeRepo
	if access.GiveBack != nil {
		access.Reserve = func(ctx context.Context, migrationId Id, repoId Id) error {
			err := whole.to.Repo(repoId).PlaceWholeMigration(ctx, migrationId)
			if err != nil {
				sidecar.log.Infof("[storage]a repo still to move is not announced at the hosted store: %s", err)
			}
			return err
		}
	}
	return access, nil
}

// Every repo the held log names, as this device has verified it to its newest entry.
func (self *storageWholeAccess) repos(ctx context.Context) ([]*SidecarMigrationRepo, error) {
	return self.sidecar.storageWholeRepos(ctx)
}

// Every repo the log of the store in use names, as this device has verified it to its newest entry.
func (self *Sidecar) storageWholeRepos(ctx context.Context) ([]*SidecarMigrationRepo, error) {
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	client := follower.Client()
	if err := client.CatchUp(ctx); err != nil {
		return nil, err
	}
	identity, state := self.currentIdentity(), client.State()
	if identity == nil || state == nil {
		return nil, ErrSidecarActNoAuthority
	}
	return self.storageWholeReposOf(state, identity.SidecarId)
}

// Has this device join repoId's admins in the log of the store in use, for a move its person confirmed: that log takes
// it of a config writer, and in an owner-bound repo of a consented device of its owner, alone (§8.8's RepoAdmin row).
func (self *Sidecar) administerWholeRepo(ctx context.Context, repoId Id) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	return self.ConfirmedStatements(nil)(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		RepoId: repoId.Bytes(), SidecarId: identity.SidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
}

// Hands the held log to api (the file header's log, back and unclear rows). Safe to run again at any point.
func (self *storageWholeAccess) handOver(ctx context.Context, migrationId Id, check func(repos []*SidecarMigrationRepo) error) error {
	networkId := self.service.networkId
	sequencer := self.service.ConfigSequencer()
	if err := self.sidecar.BeginStoreMoveDurably(); err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	moved, err := sequencer.StopMovedPast(ctx, networkId, Id{}, self.past)
	if err != nil {
		if !configLogMoved(err) && !errors.Is(err, ErrConfigRestoreRequired) && !errors.Is(err, errConfigHandoffRun) &&
			!errors.Is(err, ErrConfigAdoptDisagrees) {
			// the stop may stand: the next run reads it
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		// the log did not stop here: it is another holder's, waits for its restore, or has no run
		return errors.Join(ErrStorageMigrationHandoverRefused, err, self.sidecar.abandonStoreMove())
	}
	tip := moved.Tip
	repos, err := self.repos(ctx)
	if err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	if err := check(repos); err != nil {
		// the same stop judged the same repos before any run was sent, so nothing of the log left the store
		if backErr := self.sequenceOn(ctx); backErr != nil {
			return errors.Join(errStorageMigrateRetryPending, err, backErr)
		}
		return err
	}
	adoption, err := self.readRun(ctx, migrationId, moved)
	if err != nil {
		// nothing was sent by this run, but an earlier one may have been
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	adopted, adoptErr := self.adopter.PostConfigAdopt(ctx, adoption)
	if adoptErr == nil && equalConfigAdoptionPin(adopted, tip) {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if adoptErr == nil {
		adoptErr = fmt.Errorf("%w: api answered another tip than the one handed over", ErrConfigAdoptDisagrees)
	}
	if adoption.Pin != nil {
		return self.settleTip(ctx, tip, adoptErr)
	}
	held, err := configLogHeldAt(ctx, self.adopter, adoption, tip)
	if err == nil && held == configLogHeldPart && moved.From != nil && configAdoptRefused(adoptErr) {
		// api refused what follows its own tip: with that tip still its newest, nothing of the run was written
		if past, pastErr := self.adopter.ReadConfigProjection(ctx, 0); pastErr == nil && equalConfigAdoptionPin(past.Tip, moved.From) {
			held = configLogHeldNone
		}
	}
	switch {
	case err != nil:
		return errors.Join(errStorageMigrateRetryPending, adoptErr, err)
	case held == configLogHeldRun:
		return nil
	case held == configLogHeldOther:
		return self.giveBack(ctx, errors.Join(errStorageWholeOtherLog, adoptErr))
	case held == configLogHeldNone && configAdoptRefused(adoptErr):
		return self.giveBack(ctx, adoptErr)
	}
	return errors.Join(errStorageMigrateRetryPending, adoptErr)
}

// Settles a handover of tip alone that api did not answer with it (the file header's alone row): nil once api has the
// log, and this store sequences on only beside a log of api's that is stopped or gone.
func (self *storageWholeAccess) settleTip(ctx context.Context, tip *bridge.AuthPin, adoptErr error) error {
	if !configAdoptRefused(adoptErr) {
		return errors.Join(errStorageMigrateRetryPending, adoptErr)
	}
	held, err := self.adopter.ReadConfigProjection(ctx, 0)
	refused := (*SidecarApiError)(nil)
	switch {
	case errors.As(err, &refused) && refused.localStore():
		// api keeps no log of the network's any more
		return self.giveBack(ctx, adoptErr)
	case err != nil:
		return errors.Join(errStorageMigrateRetryPending, adoptErr, err)
	case tip.GetVersion() < held.Tip.GetVersion():
		return nil
	}
	// api answers the stop at tip while its log waits there or its plan leaves the store to its own devices, and refuses
	// it while it sequences the log
	stopped, err := self.log.PostConfigRelease(ctx, tip)
	if err == nil && !equalConfigAdoptionPin(stopped, tip) {
		err = fmt.Errorf("%w: api stopped at another tip than the one handed over", ErrConfigAdoptDisagrees)
	}
	if err != nil {
		return errors.Join(errStorageMigrateRetryPending, adoptErr, err)
	}
	return self.giveBack(ctx, adoptErr)
}

// The stopped log's run with the config repo's pushes its newest base names, from version 1.
func (self *storageWholeAccess) readRun(ctx context.Context, migrationId Id, moved *ConfigSequencerMoved) (*ConfigAdoption, error) {
	client := self.sidecar.ConfigFollower().Client()
	if err := client.CatchUp(ctx); err != nil {
		return nil, err
	}
	state := client.State()
	if state == nil || state.Base() == nil || !equalConfigAdoptionPin(state.Pin(), moved.Tip) {
		return nil, fmt.Errorf("%w: this device has not verified the log to the tip it stopped at", ErrStorageMigrationIncomplete)
	}
	adoption, err := readConfigHandoff(ctx, self.service.ConfigSequencer(), self.service.networkId, moved)
	if err != nil || adoption.Pin != nil {
		return adoption, err
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return nil, err
	}
	adoption.ConfigPushes, err = readConfigHandoffPushes(ctx, self.from, migrationId, configRepoId, state.Base().GetConfigVersion())
	return adoption, err
}

// The config repo's pushes from version 1 through through, read from its store into the move's own mirror.
func readConfigHandoffPushes(ctx context.Context, from *EvsClient, migrationId Id, configRepoId Id, through uint64) ([][]byte, error) {
	mirror, err := newEvsMigrationMirror(from, configRepoId, migrationId, DefaultEvsMirrorSettings())
	if err != nil {
		return nil, err
	}
	if _, err := mirror.syncMigration(ctx); err != nil {
		return nil, err
	}
	return configHandoffPushes(ctx, mirror, configRepoId, through)
}

// The config repo's signed pushes from version 1 through through, from the move's own mirror.
func configHandoffPushes(ctx context.Context, mirror *EvsMirror, configRepoId Id, through uint64) ([][]byte, error) {
	var pushes [][]byte
	err := mirror.store.visitMigrationRefsErasureFirst(ctx, evsMigrationCopiedRefs, func(ref EvsMirrorRef) error {
		if ref.RefId == EvsErasureRefId(configRepoId) || pushes != nil {
			return nil
		}
		if ref.Version < through {
			return fmt.Errorf("%w: the config repo ends at %d, before the base's %d", ErrStorageMigrateCopy, ref.Version, through)
		}
		for version := uint64(1); version <= through; version += 1 {
			reader, err := mirror.store.Open(EvsMirrorStatementKey(ref.RefId, version))
			if err != nil {
				return fmt.Errorf("config push %d: %w", version, err)
			}
			push, err := io.ReadAll(reader)
			if err = errors.Join(err, reader.Close()); err != nil {
				return fmt.Errorf("config push %d: %w", version, err)
			}
			pushes = append(pushes, push)
		}
		return nil
	})
	return pushes, err
}

// Has the log sequence on where it stopped and closes the move, nothing having left the store.
func (self *storageWholeAccess) giveBack(ctx context.Context, cause error) error {
	if err := self.sequenceOn(ctx); err != nil {
		return errors.Join(errStorageMigrateRetryPending, cause, err)
	}
	return errors.Join(ErrStorageMigrationHandoverRefused, cause)
}

// The held log sequences on at the tip it stopped at, and the move closes.
func (self *storageWholeAccess) sequenceOn(ctx context.Context) error {
	if err := self.service.ContinueLog(ctx); err != nil {
		return err
	}
	return self.sidecar.abandonStoreMove()
}

// The repo's arrival after its cut: placed, bound to the frozen source, its key objects copied (the header's repo row).
func (self *storageWholeAccess) arrive(ctx context.Context, migrationId Id, repoId Id) error {
	moved, err := self.service.ConfigSequencer().MovedTo(ctx, self.service.networkId)
	if err != nil {
		return err
	}
	if moved == nil {
		return fmt.Errorf("%w: the source's log was not handed over", ErrStorageMigrationState)
	}
	release, err := self.sidecar.FreezeStorageWholeGkmWrites(ctx, self.source)
	if err != nil {
		return err
	}
	defer release()
	snapshot, err := self.sidecar.OpenStorageWholeGkmSource(ctx, self.source)
	if errors.Is(err, ErrStorageExportHeld) {
		// an export of the person's holds the store's one snapshot
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	if err != nil {
		return err
	}
	defer snapshot.Release()
	destination := self.to.Repo(repoId)
	if err := destination.PlaceWholeMigration(ctx, migrationId); err != nil {
		return err
	}
	if err := destination.BindWholeMigrationSource(ctx, migrationId, snapshot); err != nil {
		return err
	}
	keys, err := self.sidecar.OpenStorageWholeGkmDestination(self.source, self.destination, moved.Tip, repoId)
	if err != nil {
		return err
	}
	return NewStorageWholeGkmGroups(snapshot, keys)(ctx, migrationId, self.source, self.destination, repoId)
}

// This device's clients take a whole move's destination, and the component opens or closes the store it holds. ctx is
// the run's, for which this is the last act on a store.
func (self *Sidecar) switchWholeStore(ctx context.Context, destination StorageStoreRef) error {
	if _, err := self.CompleteStoreMoveTo(destination); err != nil {
		// the tier moved meanwhile, or the selection was not kept: the content stands at its destination
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	if component := self.storageComponent(); component != nil {
		// a run another device drives came through the store that closes here, whose close waits for the route's jobs
		leaveStorageMigrateDriverRoute(ctx)
		component.reconcile()
	}
	self.StorageChanged()
	return nil
}

// Whether this device's clients took a whole move's destination already, which ends its open move in the same record.
func (self *Sidecar) wholeStoreSwitched(destination StorageStoreRef) bool {
	record, err := self.storageStateRecord()
	return err == nil && !record.StoreMoveOpen && storageSameStore(self.storageKeptInUse(record), destination)
}

// Where api's own copy of the held log ends, for its handover. A log stopped for api keeps where that was, since api's own
// may have gone on past every entry this store holds once it took the log.
func (self *Sidecar) storageWholePast(ctx context.Context, service *StorageService, state *ConfigState) (*bridge.AuthPin, error) {
	moved, err := service.ConfigSequencer().MovedTo(ctx, service.networkId)
	if err != nil {
		return nil, err
	}
	if moved != nil && moved.HolderId == (Id{}) && moved.From != nil {
		return moved.From, nil
	}
	return self.storageHostedLogPast(ctx, state)
}

// Where api's own log of the network ends, where it is state's log up to there: one that moved down from the hosted
// store and comes back. Nil where api holds no log, or another one.
func (self *Sidecar) storageHostedLogPast(ctx context.Context, state *ConfigState) (*bridge.AuthPin, error) {
	held, err := self.sidecarApi.ReadConfigProjection(ctx, 0)
	refused := &SidecarApiError{}
	if errors.As(err, &refused) && refused.localStore() {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if held.Tip == nil || len(held.SignedGenesis) == 0 || bridge.GenesisChain(held.SignedGenesis) != state.genesisChain || !state.OnChain(held.Tip) {
		return nil, nil
	}
	return held.Tip, nil
}

// Whether a held log is the run handed over, another log, or none.
type configLogHeld int

const (
	configLogHeldNone configLogHeld = iota
	configLogHeldRun
	configLogHeldOther
	// Some of the run stands there: the same run goes again.
	configLogHeldPart
)

// What the destination holds of adoption, which stops at tip: read after an answer that did not say.
func configLogHeldAt(ctx context.Context, reader ConfigLogAdopter, adoption *ConfigAdoption, tip *bridge.AuthPin) (configLogHeld, error) {
	first, err := reader.ReadConfigProjection(ctx, 0)
	var refused *SidecarApiError
	if errors.As(err, &refused) && refused.Status == http.StatusConflict && refused.Code == storageLogLocalCode {
		// api serves no log for a network whose log a local store keeps
		return configLogHeldNone, nil
	}
	if err != nil {
		return 0, err
	}
	switch {
	case len(first.SignedGenesis) == 0 && first.Tip == nil && len(first.Entries) == 0:
		return configLogHeldNone, nil
	case sha256.Sum256(first.SignedGenesis) != sha256.Sum256(adoption.SignedGenesis):
		return configLogHeldOther, nil
	case first.Tip == nil || first.Tip.GetVersion() < tip.GetVersion():
		return configLogHeldPart, nil
	}
	page, err := reader.ReadConfigProjection(ctx, tip.GetVersion()-1)
	if err != nil {
		return 0, err
	}
	if len(page.Entries) == 0 {
		return configLogHeldPart, nil
	}
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(page.Entries[0], entry); err != nil {
		return 0, err
	}
	if entry.GetN() != tip.GetVersion() {
		return configLogHeldPart, nil
	}
	if !bytes.Equal(page.Entries[0], adoption.Entries[len(adoption.Entries)-1]) {
		return configLogHeldOther, nil
	}
	return configLogHeldRun, nil
}

// Whether err is api's answer that it takes no such adoption, rather than one it could not give.
func configAdoptRefused(err error) bool {
	var refused *SidecarApiError
	if !errors.As(err, &refused) {
		return errors.Is(err, ErrSidecarApiArgs)
	}
	switch refused.Status {
	case http.StatusUnauthorized, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return 400 <= refused.Status && refused.Status < 500
}

// Closes an open move that moved nothing: InUse stays where it is, and may move at a join or another move again.
func (self *Sidecar) abandonStoreMove() error {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.StoreMoveOpen, record.StoreArriving = false, nil
	}); err != nil {
		return err
	}
	tracker.stateLock.Lock()
	tracker.moving = false
	tracker.stateLock.Unlock()
	return nil
}
