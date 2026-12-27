//go:build !ios_extension && !sidecar_http

// Whole moves (§11.13.1's moves row; D-TEST-20; §20's upgrade and downgrade): a store's every repo with its log and its
// config, in §19.10's order, into a destination with no log of its own, which verifies the log from its Genesis and
// continues it (§7.9's handoff row): the designating device's island into the store indexer, a store move, a store
// indexer's removal into one device's island, the first local store into an upgraded network's hosted store, a
// downgrade and an import into a new holder.
//
//	propose  ProposeWhole records the move pending with its repos in §19.10's order, so the bar shows it (§11.13.1's
//	         bar row) and the wizard can name it: the source's Genesis must be known, and the destination's, where
//	         given, must be the same, since the destination continues the source's log; a destination that names none
//	         (the hosted store before an upgrade's first move) takes the source's
//	run      up, a store this device holds into the network's empty hosted store; down, the hosted store of a network
//	         whose plan ended into the store this device holds; and across, the network store another device holds into
//	         this one, which its log names (storageWholeBuilt). The log is handed over once, before
//	         any repo, and the record says so before the first repo is cut. Then each repo, the config repo first and a
//	         move down's mail repos before it: its history synced to this device's mirror while the source still takes
//	         pushes, then its cut, its arrival with its key objects (storage_migrate_whole_access.go), its last history,
//	         its verification, its activation and its free. A repo waits in the device's write queue from its cut until the
//	         switch, since the arrival opens its intake only on a frozen source. Once every repo is freed or left
//	         behind, this device's clients switch
//	reserve  a device that joins the network once the log is handed over reads that log from the destination, and finds the
//	         repos named there that have yet to move. Where the store that moves is an island, no device but the mover can be
//	         asked for them, so as soon as the log is handed over each repo is placed at the destination as arriving, and
//	         the destination says so to who asks (storage_follow.go's arrives row). A repo the source holds nothing of is
//	         not, since its own device creates it at the destination. One left behind is given back there, before the
//	         clients switch. A place that cannot be kept now is the repo's arrival's to open, and holds nothing up
//	repos    listed from the source's log at the start and again where it stopped. One this device does not administer
//	         joins the repo's admins by its own statement as the move starts, where it is bound to this device's own
//	         member, as their vault is (§15.7). Any other is a clash before the log leaves: its admin grants this device
//	         the right, the person has this device join its admins, which the source's log takes of a config writer
//	         alone (§8.8) and which is offered only there, or leaves it behind
//	back     a handover its destination refuses leaves the store as it was: the migration is pending again, its
//	         destination unchosen, naming why
//	others   every other direction is refused (errStorageMigrateWholeIncomplete) before anything moves or is recorded,
//	         at Start and at any later run
//
//	removal  the network's store into one device's island (store_removed) is the move across to that device, where it
//	         does not stand there yet, and then that device's own last step (storage_migrate_keep.go)
//
// An island moves into another device's store by the move across: it becomes the network's store in place first
// (storage_give_island.go).
//
// Incomplete: an island's whole move into the indexer enclave, which pulls no store. A move up of a store another device
// holds waits for that holder's key objects and freeze over its routes.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A whole move in a direction with no run, refused before anything moves: see the file header.
	errStorageMigrateWholeIncomplete = fmt.Errorf("%w: a whole move runs only between a device's store and the hosted one, or to the device the network now names to hold its storage", ErrStorageMigrationIncomplete)
	// api takes its own log back from an Owner's device alone.
	errStorageWholeNotOwner = fmt.Errorf("%w: only an Owner's device hands a store's log back", ErrStorageMigrationIncomplete)
	// api adopts a log from the device its Genesis names alone, so that device moves the store.
	errStorageWholeNotFounder = fmt.Errorf("%w: only the device that started this store's log can hand it over", ErrStorageMigrationIncomplete)
	// A store moves to the device that will hold it by that device's own hand.
	errStorageWholeNotHolder = fmt.Errorf("%w: only the device that will hold the store can move it there", ErrStorageMigrationIncomplete)
	// The destination's directory holds another log's store, which joins the network's store by a merge.
	errStorageWholeKeepsOther = fmt.Errorf("%w: this device still keeps a store of another log", ErrStorageMigrationIncomplete)
	// A repo the source did not hold has not been asked for again, so what its device pushed there since is not known.
	errStorageWholeUnasked = fmt.Errorf("%w: the store that is left was not asked again for a repo it did not hold", ErrStorageMigrationIncomplete)
	// Another migration stopped the config repo first, so another device is moving the store.
	errStorageWholeClaimed = fmt.Errorf("%w: another device is moving the store", ErrStorageMigrationIncomplete)
	// The destination holds another log: this store joins it by a merge.
	errStorageWholeOtherLog = fmt.Errorf("%w: the hosted store already holds another log of this network", ErrStorageMigrationIncomplete)
	// A repo was made, or its rights changed, while the log was stopping: it goes on, and the move lists them again.
	errStorageWholeReposChanged = fmt.Errorf("%w: the store's repos changed as its log stopped", errStorageMigrateRetryPending)
	// Why this device cannot be made an admin of a repo it moves: api takes no entry of a network whose plan has ended.
	errStorageWholeLogClosed = errors.New("the network's log takes no entry since its plan ended; take a plan again to move this, or leave it where it is")
	// The destination refused the log and nothing moved: the migration waits as it did before its start.
	ErrStorageMigrationHandoverRefused = errors.New("storage: the destination did not take the store's log")
)

// What a whole move's run needs of its two stores.
type StorageMigrationWholeAccess struct {
	Source      *EvsClient
	Destination *EvsClient
	// Every repo the source's log names at its newest entry, the config repo first.
	Repos func(ctx context.Context) ([]*SidecarMigrationRepo, error)
	// Has this device join repoId's admins in the source's log by its own statement, which that log judges; nil where a
	// person may not have it do so. A repo whose log already names it an admin stays as it is.
	Administer func(ctx context.Context, repoId Id) error
	// Hands the source's log over whole, once and again to the same end: nil once the destination sequences it. check
	// judges the repos the log names where it stopped, and its error gives the log back before anything is sent. An
	// ErrStorageMigrationHandoverRefused leaves the source sequencing as before.
	HandOver func(ctx context.Context, migrationId Id, check func(repos []*SidecarMigrationRepo) error) error
	// Places a repo the source has cut at the destination and copies its key objects there, idempotently.
	Arrive func(ctx context.Context, migrationId Id, repoId Id) error
	// Places a repo at the destination ahead of its arrival, idempotently: from then on the destination says that the repo is
	// on its way. Nil where nothing needs that, whose repos are placed as they arrive.
	Reserve func(ctx context.Context, migrationId Id, repoId Id) error
	// Gives back the place of a repo that the move left behind, idempotently, which needs no open source. Nil where Reserve is.
	GiveBack func(ctx context.Context, migrationId Id, repoId Id) error
	// Has this device's clients use the destination, idempotently.
	Switch func(ctx context.Context) error
	// Whether the source has nothing left to say before the switch: this device's clients use the destination already,
	// after a run cut off between its switch and its end, or the source is gone.
	SourceOver bool
	// Releases what the access opened, nil for nothing.
	Close func()
}

// Opens a whole move's stores; sourceNeeded is false once every repo is finished. The engine asks again with it true
// where a repo the source did not hold is asked for once more before the switch, unless the source is over.
type StorageMigrationWholeAccessFunction func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationWholeAccess, error)

// The whole moves a Sidecar runs, set by the leg that holds stores; nil elsewhere, where every whole move is refused.
var storageMigrationWholeAccess func(ctx context.Context, sidecar *Sidecar, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationWholeAccess, error)

// nil for a direction with a run: a store a device holds into the hosted one, the hosted one into a device's, or the
// network store from one device to another.
func storageWholeBuilt(source StorageStoreRef, destination StorageStoreRef) error {
	if storageRefHosted(source) == storageRefHosted(destination) && !storageWholeAcrossStores(source, destination) ||
		storageRefHosted(source) && storageMigrateHolder(destination) == (Id{}) ||
		len(source.GenesisSha256) != sha256.Size || !bytes.Equal(source.GenesisSha256, destination.GenesisSha256) {
		return errStorageMigrateWholeIncomplete
	}
	return nil
}

// Why migration, a whole move, has no run; nil for one that has, and for a move that is not whole.
func (self *SidecarMigration) wholeRefusal() error {
	if !self.Whole {
		return nil
	}
	if self.removesStoreHere() {
		return nil
	}
	if self.Destination != nil {
		return storageWholeBuilt(self.Source, *self.Destination)
	}
	for _, destination := range self.Destinations {
		if err := storageWholeBuilt(self.Source, self.removalArrival(destination)); err != nil {
			return err
		}
	}
	return nil
}

// Whether a whole move goes on without a repo its source did not hold when it was last asked.
func (self *SidecarMigration) unplaced() bool {
	return slices.ContainsFunc(self.Repos, func(repo *SidecarMigrationRepo) bool { return repo.Unplaced })
}

// Why the store's holder does not run migration for the device that drives it: a store moves to another device by that
// one's own hand alone. Nil for a move the holder runs, whole or not.
func (self *SidecarMigration) heldRefusal() error {
	if self.Whole && slices.ContainsFunc(self.Destinations, func(destination StorageStoreRef) bool {
		return storageWholeAcrossStores(self.Source, self.removalArrival(destination))
	}) {
		return errStorageWholeNotHolder
	}
	return self.wholeRefusal()
}

// Opens a whole move's run.
func (self *StorageMigrationEngine) newWholeRun(ctx context.Context, migration *SidecarMigration) (*storageMigrationRun, error) {
	if err := migration.wholeRefusal(); err != nil {
		return nil, err
	}
	if self.args.WholeAccess == nil {
		return nil, errStorageMigrateWholeIncomplete
	}
	sourceNeeded := !storageMigrationInventoried(migration) || slices.ContainsFunc(migration.Repos, func(repo *SidecarMigrationRepo) bool {
		return !repo.Finished()
	})
	here := migration.removesStoreHere()
	if migration.removesStore() && !migration.LogHandedOver {
		if err := self.nameRemoval(ctx, migration); err != nil {
			return nil, err
		}
	}
	if here {
		// the network's store stands here already, so nothing moves
		return &storageMigrationRun{engine: self, migration: migration, whole: &StorageMigrationWholeAccess{
			Switch: func(context.Context) error { return nil },
		}}, nil
	}
	access, err := self.args.WholeAccess(ctx, migration.Source.clone(), migration.Destination.clone(), sourceNeeded)
	if err != nil {
		return nil, err
	}
	if !sourceNeeded && migration.unplaced() && access != nil && !access.SourceOver {
		// however long the move stood still since the source was asked, it is asked right before the switch
		asked, err := self.args.WholeAccess(ctx, migration.Source.clone(), migration.Destination.clone(), true)
		refused := (*SidecarApiError)(nil)
		switch {
		case err == nil:
			if access.Close != nil {
				access.Close()
			}
			access, sourceNeeded = asked, true
		case storageRefHosted(migration.Source) && errors.As(err, &refused) && refused.localStore():
			// api keeps no copy of the log past the grace's end, once the hosted repos are gone (§7.9's downgrade row)
			access.SourceOver = true
		default:
			if access.Close != nil {
				access.Close()
			}
			return nil, err
		}
	}
	if access == nil || access.Switch == nil ||
		sourceNeeded && (access.Source == nil || access.Destination == nil || access.Repos == nil || access.HandOver == nil || access.Arrive == nil) {
		if access != nil && access.Close != nil {
			access.Close()
		}
		return nil, errStorageMigrateWholeIncomplete
	}
	return &storageMigrationRun{
		engine: self, migration: migration, source: access.Source, destination: access.Destination, whole: access,
	}, nil
}

// A whole move whose stores did not open: it waits where it stands for a store that does not answer, or once its log is
// handed over, and is pending again where the source cannot be moved from here.
func (self *StorageMigrationEngine) wholeUnopened(migration *SidecarMigration, cause error) (*SidecarMigration, error) {
	if handled, err := self.homeUnopened(migration, cause); handled {
		return migration.clone(), err
	}
	run := &storageMigrationRun{engine: self, migration: migration}
	var err error
	if migration.LogHandedOver || storageMigrateWholeRetryable(cause) || errors.Is(cause, ErrStorageStoreUnreachable) {
		migration.State, migration.Error = SidecarMigrationPaused, cause.Error()
		err = run.save()
	} else {
		err = run.returnToPending(cause)
	}
	return migration.clone(), errors.Join(cause, err)
}

// Lists a whole move's repos again before its log is handed over: one made since the proposal joins it, one gone
// leaves it, and each's rights are read afresh, after this device joined the admins of its own member's and of each
// the person answered with take. That comes before the review, since only an admin may list what the review counts. One
// it does not administer is a clash that waits for its answer before anything moves, since a log handed over leaves no
// way to grant the right in the source.
func (self *storageMigrationRun) takeWholeRepos(ctx context.Context) error {
	migration := self.migration
	if migration.LogHandedOver {
		return nil
	}
	listed, err := self.whole.Repos(ctx)
	if err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	refused, err := self.administerWholeRepos(ctx, listed)
	if err != nil {
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	if refused != nil {
		if listed, err = self.whole.Repos(ctx); err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
	}
	repos, listedErrors := make([]*SidecarMigrationRepo, 0, len(listed)), map[Id]string{}
	for _, repo := range listed {
		listedErrors[repo.RepoId] = repo.Error
		held := migration.repo(repo.RepoId)
		if held == nil {
			// the person's start named none made since, their own among them
			held = repo.clone()
			held.Step, held.Own = SidecarMigrationStepNone, false
		}
		held.Name, held.Kind, held.Vault, held.Mail = repo.Name, repo.Kind, repo.Vault, repo.Mail
		held.Admin, held.AdminDeviceId, held.Joins, held.Own = repo.Admin, repo.AdminDeviceId, repo.Joins, held.Own && repo.Own
		repos = append(repos, held)
	}
	migration.Repos = repos
	migration.Clashes = nil
	for _, repo := range repos {
		repo.Error, repo.Take = "", false
		if repo.Admin || repo.Finished() {
			continue
		}
		clash := &storageMigrateClashError{reason: SidecarMigrationClashNoAdmin, err: errors.New("this device is no admin of the repo")}
		repo.Error = clash.Error()
		raised := &SidecarMigrationClash{
			RepoId: repo.RepoId, Reason: clash.reason, Name: repo.Name, Kind: repo.Kind, Error: listedErrors[repo.RepoId],
			Required: migration.requires(repo),
		}
		if self.whole.Administer != nil && repo.Joins {
			raised.Choices = []SidecarMigrationResolution{SidecarMigrationTake}
		}
		if cause := refused[repo.RepoId]; cause != nil {
			raised.Error = cause.Error()
		}
		migration.Clashes = append(migration.Clashes, raised)
	}
	if len(migration.Clashes) == 0 {
		return self.save()
	}
	migration.State = SidecarMigrationClashed
	if err := self.save(); err != nil {
		return err
	}
	return errStorageMigrateClashOpen
}

// Has this device join the admins of each listed repo of its own member's that the move named to the person before its
// start, and of each they answered with take, but for one left out of the move. Answers what the source's log refused, by repo; nil where none was due. A statement
// whose answer was lost is asked for again by the next run, which finds the right standing or files it once more.
func (self *storageMigrationRun) administerWholeRepos(ctx context.Context, listed []*SidecarMigrationRepo) (map[Id]error, error) {
	var refused map[Id]error
	for _, repo := range listed {
		held := self.migration.repo(repo.RepoId)
		if repo.Admin || self.whole.Administer == nil || held == nil || held.Finished() || !(held.Own && repo.Own) && !held.Take {
			continue
		}
		if refused == nil {
			refused = map[Id]error{}
		}
		err := self.whole.Administer(ctx, repo.RepoId)
		if api := (*SidecarApiError)(nil); errors.As(err, &api) && api.localStore() {
			// the plan ended since the repos were listed: no later try lands before the move does
			refused[repo.RepoId] = errStorageWholeLogClosed
			continue
		}
		if errors.Is(err, ErrConfigRefused) || errors.Is(err, ErrSidecarActRefused) || errors.Is(err, ErrSidecarActPresence) {
			refused[repo.RepoId] = err
			continue
		}
		if err != nil {
			return nil, err
		}
	}
	return refused, nil
}

// Judges the repos the stopped log names against the move's: one it does not hold, or holds no longer by right, came
// in since they were listed, so the next run lists them again.
func (self *storageMigrationRun) checkWholeRepos(repos []*SidecarMigrationRepo) error {
	for _, repo := range repos {
		if held := self.migration.repo(repo.RepoId); held == nil || !repo.Admin && !held.Finished() {
			return errStorageWholeReposChanged
		}
	}
	return nil
}

// Hands the log over before the first repo moves, recorded before the first cut.
func (self *storageMigrationRun) handOverLog(ctx context.Context) error {
	if self.migration.LogHandedOver {
		return nil
	}
	if err := self.whole.HandOver(ctx, self.migration.MigrationId, self.checkWholeRepos); err != nil {
		return err
	}
	if err := self.barrier(ctx, StorageMigrateBarrierHandedOver, Id{}); err != nil {
		return err
	}
	self.migration.LogHandedOver = true
	return self.save()
}

// See the file header's reserve row. Only an end of ctx and a record that was not kept stop the run here.
func (self *storageMigrationRun) reserveRepos(ctx context.Context) error {
	if self.whole.Reserve == nil {
		return nil
	}
	reserved := false
	for _, repo := range self.migration.Repos {
		if repo.Reserved || repo.Step != SidecarMigrationStepNone && repo.Step != SidecarMigrationStepInventoried {
			continue
		}
		if repo.ObjectCount == 0 {
			// the inventory counts a repo of none so too, whose place would keep its own device from creating it
			objectCount, _, err := storageMigrateCountObjects(ctx, self.source, repo.RepoId)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil || objectCount == 0 {
				continue
			}
		}
		err := self.whole.Reserve(ctx, self.migration.MigrationId, repo.RepoId)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil && !errors.Is(err, errStorageWholeStillFreeing) && (storageMigrateWholeRetryable(err) || storageWholePlaceLagging(err)) {
			// no answer now, nor for the next
			break
		}
		if err != nil {
			// this repo's alone: the copy that the destination gave away earlier is still deleted, or the repo has no place
			// there, which its arrival says
			continue
		}
		repo.Reserved, reserved = true, true
	}
	if !reserved {
		return nil
	}
	return self.save()
}

// Gives back the place of each repo left behind (the file header's reserve row).
func (self *storageMigrationRun) giveBackLeft(ctx context.Context) error {
	if self.whole == nil || self.whole.GiveBack == nil {
		return nil
	}
	for _, repo := range self.migration.Repos {
		if !repo.Reserved || repo.Step != SidecarMigrationStepSkipped {
			continue
		}
		err := self.whole.GiveBack(ctx, self.migration.MigrationId, repo.RepoId)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil && storageMigrateWholeRetryable(err) && !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY) {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		// a destination that refuses it holds no place of this move's, and keeps nobody from the store it moved to
		repo.Reserved = false
		if err := self.save(); err != nil {
			return err
		}
	}
	return nil
}

// Asks the source again for each repo it did not hold, since its device may have reached the store after the move asked:
// one that is there by now moves as any other, on the next run. Only the source's own word that it holds nothing of a
// repo lets the clients switch without it.
func (self *storageMigrationRun) checkUnplaced(ctx context.Context) error {
	if !self.migration.unplaced() || self.whole != nil && self.whole.SourceOver {
		return nil
	}
	if self.source == nil {
		return errors.Join(errStorageMigrateRetryPending, errStorageWholeUnasked)
	}
	placed := false
	for _, repo := range self.migration.Repos {
		if !repo.Unplaced {
			continue
		}
		objectCount, byteCount, err := storageMigrateCountObjects(ctx, self.source, repo.RepoId)
		if err != nil {
			empty, err := self.emptyAtSource(ctx, repo.RepoId, err)
			if empty || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED) {
				// still not there or without a key, or deleted since, and so with nothing in it
				continue
			}
			if err != nil {
				// no word on what the source holds, which may be what its device pushed there meanwhile
				return errors.Join(errStorageMigrateRetryPending, err)
			}
			if objectCount, byteCount, err = storageMigrateCountObjects(ctx, self.source, repo.RepoId); err != nil {
				return errors.Join(errStorageMigrateRetryPending, err)
			}
		}
		repo.Unplaced, repo.Step = false, SidecarMigrationStepInventoried
		repo.ObjectCount, repo.ByteCount = objectCount, byteCount
		self.migration.ByteCount += byteCount
		placed = true
	}
	if !placed {
		return nil
	}
	if err := self.save(); err != nil {
		return err
	}
	return errors.Join(errStorageMigrateRetryPending, errStorageWholeReposChanged)
}

// Ends a whole move whose every repo is freed or left behind: the clients switch, then the record says done.
func (self *storageMigrationRun) switchStores(ctx context.Context) error {
	if err := self.giveBackLeft(ctx); err != nil {
		return err
	}
	if err := self.checkUnplaced(ctx); err != nil {
		return err
	}
	if err := self.barrier(ctx, StorageMigrateBarrierSwitch, Id{}); err != nil {
		return err
	}
	if err := self.whole.Switch(ctx); err != nil {
		return err
	}
	if self.migration.removesStore() {
		if err := self.keepRemoval(ctx); err != nil {
			return err
		}
	}
	self.migration.State = SidecarMigrationDone
	return self.save()
}

// The migration as it was before its start, its destination having refused the log. A removal still knows where it named
// this device, for that stands in the log: a person who names the device again gives up this removal too.
func (self *storageMigrationRun) returnToPending(cause error) error {
	migration := self.migration
	migration.State, migration.Destination, migration.Error = SidecarMigrationPending, nil, cause.Error()
	migration.NeedsReview, migration.Reviewed, migration.Detected = false, false, false
	migration.RoomByteCount = -1
	for _, repo := range migration.Repos {
		repo.Step = SidecarMigrationStepNone
	}
	return self.save()
}

// A whole move's step after repo's recorded one (the file header's run row).
func (self *storageMigrationRun) wholeStep(ctx context.Context, repo *SidecarMigrationRepo) (SidecarMigrationStep, error) {
	switch repo.Step {
	case SidecarMigrationStepNone, SidecarMigrationStepInventoried:
		// most of the history is read before the source stops taking pushes
		mirror, err := self.mirror(repo.RepoId)
		if err != nil {
			return SidecarMigrationStepCut, err
		}
		if _, err := mirror.syncMigration(ctx); err != nil {
			empty, err := self.emptyAtSource(ctx, repo.RepoId, err)
			if empty {
				// nothing to move or to free, and asked for once more before the clients switch
				repo.Unplaced = true
				return SidecarMigrationStepFreed, nil
			}
			if err == nil {
				_, err = mirror.syncMigration(ctx)
			}
			if err != nil {
				return SidecarMigrationStepCut, err
			}
		}
		return SidecarMigrationStepCut, self.cutOver(ctx, repo)
	case SidecarMigrationStepCut:
		// recorded with the clash that an arrival which fails raises, so a repo left behind then has its place given back
		repo.Reserved = repo.Reserved || self.whole.GiveBack != nil
		return SidecarMigrationStepPlaced, self.whole.Arrive(ctx, self.migration.MigrationId, repo.RepoId)
	case SidecarMigrationStepPlaced:
		return SidecarMigrationStepFinal, self.copyRound(ctx, repo)
	case SidecarMigrationStepFinal:
		return SidecarMigrationStepVerified, self.homeVerify(ctx, repo)
	case SidecarMigrationStepVerified:
		if err := self.activate(ctx, repo); err != nil {
			return SidecarMigrationStepFreed, err
		}
		// the place is filled: there is nothing to give back
		repo.Reserved = false
		if err := self.barrier(ctx, StorageMigrateBarrierActivate, repo.RepoId); err != nil {
			return SidecarMigrationStepFreed, err
		}
		return SidecarMigrationStepFreed, self.free(ctx, repo)
	}
	return repo.Step, fmt.Errorf("%w: step %q", ErrStorageMigrationState, repo.Step)
}

// Whether err leaves a whole move to be tried again where it stands: a store that did not answer, or one stopped
// between two states the next run settles.
func storageMigrateWholeRetryable(err error) bool {
	return errors.Is(err, errStorageMigrateRetryPending) || StoreUnanswered(err)
}

// Records a whole move of proposal's source pending: every repo, in §19.10's order, after the log and the config. A
// proposal of an id already held answers the held migration, unchanged.
func (self *StorageMigrationEngine) ProposeWhole(ctx context.Context, proposal *StorageMigrationProposal) (*SidecarMigration, error) {
	if proposal == nil || len(proposal.Source.GenesisSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: a whole move needs its source's Genesis", errInvalidSettings)
	}
	whole := *proposal
	whole.Destinations = storageMigrateCloneStores(proposal.Destinations)
	for i, destination := range whole.Destinations {
		switch {
		case len(destination.GenesisSha256) == 0:
			whole.Destinations[i].GenesisSha256 = bytes.Clone(proposal.Source.GenesisSha256)
		case !bytes.Equal(destination.GenesisSha256, proposal.Source.GenesisSha256):
			return nil, fmt.Errorf("%w: a whole move's destination continues its source's Genesis", errInvalidSettings)
		}
		if storageSameStore(proposal.Source, destination) && proposal.Reason != SidecarMigrationStoreRemoved {
			return nil, fmt.Errorf("%w: a whole move needs two distinct store holders", errInvalidSettings)
		}
	}
	return self.propose(ctx, &whole, true)
}

// §19.10's order of a whole move's repos: on a downgrade or a lapse the mail repos first, so the person's mail is never
// the part a stopped move leaves behind; otherwise as listed. Stable.
func storageMigrateWholeOrder(reason SidecarMigrationReason, repos []*SidecarMigrationRepo) []*SidecarMigrationRepo {
	ordered := slices.Clone(repos)
	if reason == SidecarMigrationDowngrade || reason == SidecarMigrationLapse {
		slices.SortStableFunc(ordered, func(a *SidecarMigrationRepo, b *SidecarMigrationRepo) int {
			switch {
			case a.Mail == b.Mail:
				return 0
			case a.Mail:
				return -1
			}
			return 1
		})
	}
	return ordered
}
