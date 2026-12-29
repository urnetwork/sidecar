//go:build !sidecar_http && !ios_extension

// One repo's way to the hosted store (storage_upgrade_run.go), by the migration engine's own steps:
//
//	placed     a hidden place there, which nobody reads. A repo that moved before arrives as such: its place takes
//	           nothing before the closed repo here is bound to it
//	copied     rounds of its history while it is in use here
//	cut        closed here, with the key service's writes held for that moment
//	final      the closed repo's key objects as they lie here, and the last round
//	verified   every object here is there too, with the same bytes
//	activated  open there. From here on it is with the hosted store alone
//	freed      freed here, and this device's copy of it for the way
//
// Until it is open there the repo here is the one in use, and whatever goes wrong opens it again, once the hosted store has
// said that the hidden copy never opens. What was taken back there arrives under another id next time. When a repo may close
// here, and for how long, is storage_upgrade_closed.go's.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"syscall"

	"github.com/urnetwork/sidecar/protocol"
)

// The hosted store has the repo open, and something of the one on this device isn't in it.
var errStorageUpgradeBothOpen = errors.New("storage: our servers and this device each hold this repo, and what they hold differs")

// Whether the repo opened with the hosted store, or may have: its way back is closed.
func storageUpgradeOpened(step SidecarMigrationStep) bool {
	return step == SidecarMigrationStepVerified || step == SidecarMigrationStepActivated || step == SidecarMigrationStepFreed
}

// Whether the store here holds the repo open or closed for a move.
func storageUpgradeInUse(object *protocol.EvsRepoObject) bool {
	state := object.GetState()
	return state == protocol.EvsRepoState_EVS_REPO_ACTIVE || state == protocol.EvsRepoState_EVS_REPO_MOVING
}

// The engine's run for one repo, under the id that it arrives by.
func (self *storageUpgradeRun) one(repo *SidecarMigrationRepo) *storageMigrationRun {
	migration := &SidecarMigration{
		MigrationId: self.migration.MigrationId, Reason: self.migration.Reason, State: self.migration.State, Whole: true,
		Source: self.migration.Source, Destination: self.migration.Destination, Repos: []*SidecarMigrationRepo{repo},
	}
	if repo.ArrivalId != nil {
		migration.MigrationId = *repo.ArrivalId
	}
	return &storageMigrationRun{engine: self.engine, migration: migration, source: self.source, destination: self.destination}
}

// repo/ here, nil for one that the store doesn't hold in use: none, deleted or moved.
func (self *storageUpgradeRun) homeRepo(ctx context.Context, repoId Id) (*protocol.EvsRepoObject, error) {
	object, err := self.source.Repo(repoId).object(ctx)
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE) {
		return self.homeRepoOnDisk(ctx, repoId)
	}
	if storageUpgradeGone(err) {
		return nil, nil
	}
	return object, err
}

// homeRepo of one that the store's own log gives this device no right to: another member's own, or one that was made with
// the hosted store since the log went there, which the store here reads on only a while later (followHostedLog). Whether
// either is in use here is for the disk to say, and no reason to end the move.
func (self *storageUpgradeRun) homeRepoOnDisk(ctx context.Context, repoId Id) (*protocol.EvsRepoObject, error) {
	cluster, err := self.held.service.backend.BlobStore().FirstCluster()
	if err != nil {
		return nil, err
	}
	object, _, err := ReadEvsRepoObject(ctx, cluster, repoId)
	if errors.Is(err, ErrEvsRepoNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !storageUpgradeInUse(object) && object.GetState() != protocol.EvsRepoState_EVS_REPO_KEYING {
		return nil, nil
	}
	return object, nil
}

// Gives the repo its hidden place, where it has none.
func (self *storageUpgradeRun) placeRepo(ctx context.Context, repo *SidecarMigrationRepo) error {
	if repo.Step != SidecarMigrationStepNone && repo.Step != SidecarMigrationStepInventoried {
		return nil
	}
	return self.step(ctx, repo)
}

// Moves repo from its recorded step to its end.
func (self *storageUpgradeRun) moveRepo(ctx context.Context, repo *SidecarMigrationRepo) error {
	for !repo.Finished() {
		if err := self.step(ctx, repo); err != nil {
			return err
		}
	}
	return nil
}

// Takes repo one step on, and records it.
func (self *storageUpgradeRun) step(ctx context.Context, repo *SidecarMigrationRepo) error {
	if !repo.Admin {
		return fmt.Errorf("%w: this device is no admin of the repo", ErrStorageRefused)
	}
	if repo.Closed != nil && repo.Closed.Reopens {
		// a cut in the middle of that
		if err := self.takeBack(ctx, repo); err != nil {
			return err
		}
		if repo.Step != SidecarMigrationStepActivated && !self.settings(repo) && !self.door.allows(ctx) {
			return errStorageMoveStopped
		}
		return nil
	}
	one := self.one(repo)
	if repo.Step == SidecarMigrationStepPlaced {
		self.engine.runHooks(ctx, one.migration, repo, StorageMigrationHookCopying)
	}
	next, err := self.nextStep(ctx, one, repo)
	self.arrivedVersionCount = one.arrivedVersionCount
	if err != nil {
		return err
	}
	repo.Step = next
	switch {
	case next == SidecarMigrationStepActivated, next == SidecarMigrationStepFreed:
		repo.Closed = nil
	case repo.Closed != nil:
		repo.Closed.HeldMillis = 0
	}
	if err := self.save(); err != nil {
		return err
	}
	if next == SidecarMigrationStepActivated {
		self.engine.runHooks(ctx, one.migration, repo, StorageMigrationHookActivated)
		return self.barrier(ctx, StorageMigrateBarrierActivate, repo.RepoId)
	}
	if next == SidecarMigrationStepCut {
		self.engine.runHooks(ctx, one.migration, repo, StorageMigrationHookCut)
	}
	if barrier := storageMigrateBarrierAfter(next); barrier != "" {
		return self.barrier(ctx, barrier, repo.RepoId)
	}
	return nil
}

// Where a test stops the run, by the migration's own id.
func (self *storageUpgradeRun) barrier(ctx context.Context, barrier StorageMigrateBarrier, repoId Id) error {
	testHookBarrier("storage_upgrade.barrier", string(barrier)+" "+repoId.String())
	if err := ctx.Err(); err != nil {
		return err
	}
	if hook := self.engine.args.Barrier; hook != nil {
		return hook(barrier, self.migration.MigrationId, repoId)
	}
	return nil
}

// Does the repo's next step, and says which one it has done.
func (self *storageUpgradeRun) nextStep(ctx context.Context, one *storageMigrationRun, repo *SidecarMigrationRepo) (SidecarMigrationStep, error) {
	switch repo.Step {
	case SidecarMigrationStepNone, SidecarMigrationStepInventoried:
		return self.place(ctx, repo)
	case SidecarMigrationStepPlaced:
		if repo.WholeArrival {
			return SidecarMigrationStepCopied, nil
		}
		err := one.copyRounds(ctx, repo)
		if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY) {
			// its keys come with the closed repo, and the rest of its history after them
			err = nil
		}
		return SidecarMigrationStepCopied, err
	case SidecarMigrationStepCopied:
		return SidecarMigrationStepCut, self.close(ctx, one, repo)
	case SidecarMigrationStepCut:
		return SidecarMigrationStepFinal, self.copyClosed(ctx, one, repo)
	case SidecarMigrationStepFinal:
		key, err := one.compare(ctx, repo.RepoId)
		if err == nil && key != "" {
			repo.MismatchKey = key
			err = ErrStorageMigrateMismatch
		}
		return SidecarMigrationStepVerified, err
	case SidecarMigrationStepVerified:
		return SidecarMigrationStepActivated, self.destination.Repo(repo.RepoId).callLifecycle(ctx, evsActivateCall(repo.RepoId))
	case SidecarMigrationStepActivated:
		if err := self.barrier(ctx, StorageMigrateBarrierFree, repo.RepoId); err != nil {
			return "", err
		}
		if err := one.move(ctx, self.source, repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsStoreMode_EVS_STORE_HOSTED); err != nil {
			return "", err
		}
		return SidecarMigrationStepFreed, one.dropCopy(repo.RepoId)
	}
	return "", fmt.Errorf("%w: step %q", ErrStorageMigrationState, repo.Step)
}

// Whether object says that its repo moved before. Such a repo arrives whole, with nothing of it on the way before it is
// closed here, and so does one with a generation floor.
func storageUpgradeMovedBefore(object *protocol.EvsListedObject) bool {
	return strings.HasPrefix(object.GetKey(), "reseed/")
}

// The hidden place. What it takes is chosen by the repo here and recorded before it is asked for, since the hosted store
// keeps to the first choice.
func (self *storageUpgradeRun) place(ctx context.Context, repo *SidecarMigrationRepo) (SidecarMigrationStep, error) {
	home, err := self.homeRepo(ctx, repo.RepoId)
	if err != nil {
		return "", err
	}
	if home.GetState() == protocol.EvsRepoState_EVS_REPO_KEYING {
		// made meanwhile and never written: the next look leaves it out, until somebody uses it
		return "", fmt.Errorf("%w: a repo is being made", ErrStorageMoveAway)
	}
	if !storageUpgradeInUse(home) {
		return self.placeGone(ctx, repo)
	}
	if home.GetState() == protocol.EvsRepoState_EVS_REPO_MOVING && len(home.GetMigrationSourceCut()) == 0 {
		// closed by a move whose record is lost: it goes on under that one's id, which its copy there has too
		arrivalId, err := IdFromBytes(home.GetMigrationId())
		if err != nil {
			return "", err
		}
		repo.ArrivalId = &arrivalId
		if repo.Closed == nil {
			repo.Closed = &SidecarMigrationClosed{AtMillis: self.nowMillis()}
		}
	}
	whole := home.GetMovedGkmFloor() != 0
	if !whole {
		err := storageMigrateListObjects(ctx, self.source, repo.RepoId, func(object *protocol.EvsListedObject) error {
			if storageUpgradeMovedBefore(object) {
				whole = true
				return errStorageMigrateStop
			}
			return nil
		})
		if err != nil && !errors.Is(err, errStorageMigrateStop) {
			return "", err
		}
	}
	repo.WholeArrival, repo.MismatchKey, repo.Error = whole, "", ""
	if err := self.save(); err != nil {
		return "", err
	}
	for retried := false; ; retried = true {
		one := self.one(repo)
		destination := self.destination.Repo(repo.RepoId)
		if whole {
			err = destination.PlaceWholeMigration(ctx, one.migration.MigrationId)
		} else {
			call := evsPlaceCall(repo.RepoId)
			call.path += "?migration=" + evsUrlId(one.migration.MigrationId)
			err = destination.callLifecycle(ctx, call)
		}
		if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED) || retried {
			return SidecarMigrationStepPlaced, err
		}
		standing, stands := destination.object(ctx)
		if stands == nil && standing.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE {
			return SidecarMigrationStepFinal, self.meetOpened(ctx, one, repo)
		}
		// an earlier arrival under this id was taken back, or stands as the other kind
		if err := self.takeBack(ctx, repo); err != nil {
			return "", err
		}
		repo.WholeArrival = whole
		if err := self.save(); err != nil {
			return "", err
		}
	}
}

// The repo is open with the hosted store already, and the record of that is lost. The one here takes nothing more and goes,
// once all of it is there too. Where something of it isn't, as where the store here is from a backup, this device has two
// that went on apart: neither is touched, and the person learns which repo it is.
func (self *storageUpgradeRun) meetOpened(ctx context.Context, one *storageMigrationRun, repo *SidecarMigrationRepo) error {
	key, err := one.compare(ctx, repo.RepoId)
	if err != nil {
		return err
	}
	if key != "" {
		repo.MismatchKey = key
		return errStorageUpgradeBothOpen
	}
	if err := self.recordClosed(repo, true); err != nil {
		return err
	}
	return self.cut(ctx, one, repo)
}

// A repo that the store here no longer holds in use has nothing to move: it is with the hosted store, or it was deleted,
// which the next look at the log says.
func (self *storageUpgradeRun) placeGone(ctx context.Context, repo *SidecarMigrationRepo) (SidecarMigrationStep, error) {
	standing, err := self.destination.Repo(repo.RepoId).object(ctx)
	if err != nil {
		return "", err
	}
	if standing.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		return "", fmt.Errorf("%w: the repo is in neither store", ErrStorageMoveAway)
	}
	return SidecarMigrationStepFreed, nil
}

// Closes the repo here. The key service writes nothing meanwhile, and finds it closed afterwards.
func (self *storageUpgradeRun) cut(ctx context.Context, one *storageMigrationRun, repo *SidecarMigrationRepo) error {
	release, err := self.mover.sidecar.FreezeStorageWholeGkmWrites(ctx, self.migration.Source)
	if err != nil {
		return err
	}
	defer release()
	return one.cutOver(ctx, repo)
}

// Brings the closed repo's key objects, and what its history got since the last round.
func (self *storageUpgradeRun) copyClosed(ctx context.Context, one *storageMigrationRun, repo *SidecarMigrationRepo) error {
	snapshot, err := self.snapshot(ctx)
	if err != nil {
		return err
	}
	defer snapshot.Release()
	arrivalId := one.migration.MigrationId
	if err := self.destination.Repo(repo.RepoId).BindWholeMigrationSource(ctx, arrivalId, snapshot); err != nil {
		return err
	}
	keys, err := self.mover.sidecar.OpenStorageWholeGkmDestination(self.migration.Source, *self.migration.Destination, snapshot.Tip(), repo.RepoId)
	if err != nil {
		return err
	}
	if err := NewStorageWholeGkmGroups(snapshot, keys)(ctx, arrivalId, self.migration.Source, *self.migration.Destination, repo.RepoId); err != nil {
		return err
	}
	return one.copyRound(ctx, repo)
}

// Notes why the repo didn't move, and has it in use here again. One that did open there goes on instead, and moves is
// true.
func (self *storageUpgradeRun) giveUp(ctx context.Context, repo *SidecarMigrationRepo, cause error) (moves bool, err error) {
	if repo.Admin && repo.Step != SidecarMigrationStepActivated {
		mismatchKey := repo.MismatchKey
		if err := self.takeBack(ctx, repo); err != nil {
			return false, err
		}
		if repo.Step == SidecarMigrationStepActivated {
			return true, nil
		}
		repo.MismatchKey = mismatchKey
	}
	self.mover.sidecar.log.Warningf("[storage]a repo stays on this device: %s", cause)
	repo.Error = cause.Error()
	return false, self.save()
}

// Has the hosted store take back the repo's hidden copy, then opens the repo here again. Nil where neither stood. A repo
// whose opening there had no answer, and which is open, is recorded so.
func (self *storageUpgradeRun) takeBack(ctx context.Context, repo *SidecarMigrationRepo) error {
	if repo.Closed != nil && !repo.Closed.Reopens {
		repo.Closed.Reopens = true
		if err := self.save(); err != nil && !errors.Is(err, ErrStorageDiskFull) && !errors.Is(err, syscall.ENOSPC) {
			return err
		}
	}
	one := self.one(repo)
	err := one.move(ctx, self.destination, repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVED, storageMigrateStoreMode(self.migration.Source.Mode))
	if refusal, ok := EvsErrorOf(err); ok && (refusal.Status == http.StatusConflict || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)) {
		standing, readErr := self.destination.Repo(repo.RepoId).object(ctx)
		if readErr != nil && !storageUpgradeGone(readErr) {
			// it may be open there: until our servers say that it isn't, the one here stays as it is
			return errors.Join(err, readErr)
		}
		opened := readErr == nil && standing.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE
		if opened && repo.Step == SidecarMigrationStepVerified {
			repo.Step, repo.Closed = SidecarMigrationStepActivated, nil
			return self.save()
		}
		if opened || refusal.Status == http.StatusConflict || repo.Step == SidecarMigrationStepNone && repo.Closed == nil {
			// no copy of this arrival's is hidden there. One that is open there without this move having opened it stays as it
			// is, and so does the one here. Neither does one go that is hidden under the id of a record that is lost: the repo
			// stays here as one that didn't move
			err = nil
		}
	}
	if err != nil && !storageUpgradeNoRepo(err) {
		return err
	}
	// first, since what is missing may be the room that it takes
	dropErr := one.dropCopy(repo.RepoId)
	home, err := self.homeRepo(ctx, repo.RepoId)
	if err != nil {
		return err
	}
	if home.GetState() == protocol.EvsRepoState_EVS_REPO_MOVING {
		err := one.move(ctx, self.source, repo.RepoId, protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED)
		if err != nil {
			return err
		}
	}
	arrivalId := NewId()
	repo.ArrivalId, repo.Step, repo.Closed = &arrivalId, SidecarMigrationStepNone, nil
	return errors.Join(self.save(), dropErr)
}

// Removes this device's copy of the repo for the way.
func (self *storageMigrationRun) dropCopy(repoId Id) error {
	mirror, err := self.mirror(repoId)
	if err != nil {
		return err
	}
	return mirror.Store().Forget()
}
