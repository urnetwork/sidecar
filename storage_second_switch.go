//go:build !sidecar_http && !ios_extension

// The change-over of a second device from its own store to the hosted one (storage_upgrade_second.go):
//
//	quiet     no session answers here, no mail is on its way out, and no write waits. Else it isn't begun
//	closed    the store here takes no write, each repo that moves is closed for the move, and the store's log stops at its tip
//	compared  one last round, every object in both directions, and the keys
//	filed     what each hidden copy holds, signed, and the digest of it, which the hosted store checks and holds. From the
//	          entry on any Owner's device can open exactly that, whatever becomes of this one
//	asked     at the stopped tip once more: removed devices, repos that the network's log shows as deleted, new ones here,
//	          and readers there whom the person's yes didn't name
//	sent      the merge entry (storage_merge_entry.go). Until it was sent, every fault, end or refusal opens the store
//	          here again, as it was
//	opened    once the entry stands: each hidden copy opens, which is never compared with home again and never deleted, and
//	          this device follows the network's log from then on. What was written meanwhile waited in the queue, and
//	          lands there
//
// After "sent" every error is a wait: the store here stays closed to writes and can be read.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The most that the change-over waits for the writes under way here to end.
	storageSecondCloseTimeout = 30 * time.Second
	// The most that opening the store here again takes, whatever became of the caller.
	storageSecondReopenTimeout = time.Minute
	// How long the change-over waits for this device to follow the network's log before it leaves that to the next run.
	storageSecondFollowTimeout = 15 * time.Second
)

// Something here has to end before the change-over.
var errStorageSecondBusy = fmt.Errorf("%w: something is still written on this device", ErrStorageMoveAway)

// An error after the entry was sent: nothing ends the move any more.
func storageSecondPending(err error) error {
	if err == nil || errors.Is(err, ErrStorageMoveAway) || errors.Is(storageUpgradeMissing(err), ErrStorageMoveUnpaid) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrStorageMoveAway, err)
}

// Stops where a session answers, mail goes out or a write waits on this device.
func (self *storageSecondRun) quiet(ctx context.Context) error {
	sidecar := self.mover.sidecar
	if running := self.mover.runningSessions(); 0 < len(running) {
		sessionId := running[0].Id()
		self.migration.Second.AskedSessionId = &sessionId
		if err := self.save(); err != nil {
			return err
		}
		return &StorageMoveSessionError{Name: running[0].Name(), Count: len(running)}
	}
	evs := sidecar.EvsClient()
	if evs == nil || sidecar.EndingStopsMail() {
		return errStorageSecondBusy
	}
	record, err := sidecar.Record()
	if err != nil {
		return errors.Join(errStorageSecondBusy, err)
	}
	if err := record.writer.Flush(ctx); err != nil {
		return errors.Join(errStorageSecondBusy, err)
	}
	if record.writer.backlogged() {
		return errStorageSecondBusy
	}
	status, err := evs.QueueStatus()
	if err != nil {
		return err
	}
	if 0 < status.Count {
		return errStorageSecondBusy
	}
	return nil
}

// Changes over, or goes on with it from what the hosted store's log says.
func (self *storageSecondRun) changeOver(ctx context.Context) error {
	// nobody else judges the store until this ends
	self.component.merge.judgeLock.Lock()
	defer self.component.merge.judgeLock.Unlock()
	home, err := self.component.judgeMergeWithLock(ctx, self.service, self.network)
	if self.migration.Second.Closed && !self.sent() {
		// a change-over that was cut. The store here opens first, with a connection or without, and the next call begins anew
		return self.reopenHome(ctx)
	}
	if err != nil {
		return err
	}
	switch home {
	case storageMergeHomeInUse:
		look, err := self.look(ctx)
		if err != nil {
			return err
		}
		if !storageSecondDesignated(look) {
			return self.begin(StorageMoveStageWait)
		}
		if err := self.checkRemoved(look); err != nil {
			return err
		}
		goesOn, err := self.giveOver(ctx)
		if err != nil || !goesOn {
			return err
		}
	case storageMergeHomeWaits:
		// it was sent, and its answer was lost or it was refused: the same move's entry anew
		if err := self.open(ctx); err != nil {
			return storageSecondPending(err)
		}
		if err := self.sendEntry(ctx); err != nil {
			if !self.sent() {
				// its designation ended, and the store here is in use again
				return errors.Join(err, self.reopenHome(ctx))
			}
			return storageSecondPending(err)
		}
	case storageMergeHomeGiven:
	default:
		return ErrStorageMergeNotDesignated
	}
	if !self.migration.Second.Given {
		self.migration.Second.Given = true
		if err := self.save(); err != nil {
			return storageSecondPending(err)
		}
	}
	return storageSecondPending(self.takeUp(ctx))
}

// Closes the store here, compares, and files the merge entry. goesOn is false where the record went back a stage, for a
// repo that was made here meanwhile. Any error leaves the store here in use, unless the entry was sent.
func (self *storageSecondRun) giveOver(ctx context.Context) (goesOn bool, err error) {
	if err := self.quiet(ctx); err != nil {
		return false, err
	}
	if err := self.open(ctx); err != nil {
		return false, err
	}
	for _, repo := range self.migration.Repos {
		if repo.Finished() {
			continue
		}
		if repo.Step != SidecarMigrationStepCopied {
			return false, self.begin(StorageMoveStageFiles)
		}
		// what is new since goes over while the store still takes writes, so that it's closed for as short as it can be
		if err := self.moveOf(repo).copyRounds(ctx, repo); err != nil {
			if errors.Is(err, errEvsReplayOrderPassed) {
				return false, self.copyAnew(repo, "refs", err)
			}
			if gone, goneErr := self.deletedHere(ctx, repo.RepoId); goneErr == nil && gone {
				err = self.leaveDeleted(ctx, repo)
			}
			if err != nil {
				return false, err
			}
		}
	}
	// the record says so first, so that no cut leaves something closed that nobody opens again
	self.migration.Second.Closed = true
	if err := self.save(); err != nil {
		return false, err
	}
	closeCtx, cancel := context.WithTimeout(ctx, storageSecondCloseTimeout)
	openWrites, err := self.service.writes.close(closeCtx)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, errors.Join(errStorageSecondBusy, err)
	}
	defer openWrites()
	goesOn, err = self.giveClosed(ctx)
	if err == nil && goesOn {
		return true, nil
	}
	if self.sent() {
		return false, storageSecondPending(err)
	}
	// The run's own end doesn't keep the store closed. The judgement lets its log go on, by the mark alone where the
	// hosted store gives no answer
	reopenCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storageSecondReopenTimeout)
	defer cancel()
	_, judgeErr := self.component.judgeMergeWithLock(reopenCtx, self.service, self.network)
	if self.sent() {
		return false, storageSecondPending(errors.Join(err, judgeErr))
	}
	if reopenErr := self.reopenHome(reopenCtx); reopenErr != nil {
		return false, errors.Join(err, reopenErr)
	}
	var mismatch *storageSecondMismatchError
	if errors.As(err, &mismatch) && ctx.Err() == nil {
		return false, self.copyAnew(mismatch.repo, mismatch.key, err)
	}
	return false, err
}

// Whether the merge entry was sent, or stands, by the mark on the disk; true too where that can't be read.
func (self *storageSecondRun) sent() bool {
	record, err := self.mover.sidecar.storageStateRecord()
	return err != nil || record.StoreMerge.home() != storageMergeHomeInUse
}

// giveOver from the closed store on.
func (self *storageSecondRun) giveClosed(ctx context.Context) (goesOn bool, err error) {
	// whatever came between the first look and the closing
	if err := self.quiet(ctx); err != nil {
		return false, err
	}
	for _, repo := range self.migration.Repos {
		if repo.Finished() {
			continue
		}
		repo.Step = SidecarMigrationStepCut
		if err := self.save(); err != nil {
			return false, err
		}
		if err := self.moveOf(repo).cutOver(ctx, repo); err != nil {
			return false, err
		}
		if err := self.save(); err != nil {
			return false, err
		}
	}
	if err := self.component.stopMergedLog(ctx, self.service, self.network, self.migration.MigrationId); err != nil {
		return false, err
	}
	for _, repo := range self.migration.Repos {
		if repo.Finished() {
			continue
		}
		if err := self.moveOf(repo).copyRound(ctx, repo); err != nil {
			return false, err
		}
		if err := self.compareClosed(ctx, repo); err != nil {
			return false, err
		}
		filed, err := self.moveOf(repo).fileMoved(ctx, repo.RepoId)
		if err != nil {
			return false, err
		}
		filed.keep(repo)
		repo.Step = SidecarMigrationStepVerified
		if err := self.save(); err != nil {
			return false, err
		}
	}
	// at the stopped tip nothing changes here any more
	look, err := self.look(ctx)
	if err != nil {
		return false, err
	}
	if err := self.checkRemoved(look); err != nil {
		return false, err
	}
	split, own, _, err := self.split(ctx)
	if err != nil {
		return false, err
	}
	if err := split.check(); err != nil {
		return false, err
	}
	for _, repo := range split.moving {
		if known := self.migration.repo(repo.RepoId); known == nil || known.Step != SidecarMigrationStepVerified {
			// made here since the copies: it's entered and copied first
			return false, self.begin(StorageMoveStageWait)
		}
	}
	for _, pair := range split.pairs {
		if !slices.ContainsFunc(self.migration.Second.Pairs, func(known *SidecarMigrationPair) bool { return known.RepoId == pair.RepoId }) {
			return false, self.begin(StorageMoveStageWait)
		}
	}
	if err := self.checkEntered(own); err != nil {
		return false, err
	}
	asks, err := self.asksForReaders(own)
	if err != nil {
		return false, err
	}
	if asks {
		// let in there since the yes. The store here is in use while the person is asked again
		return false, self.begin(StorageMoveStageAsk)
	}
	if err := self.sendEntry(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// Whether the hidden copy is the closed repo, its content and its keys. It changes nothing on either side.
func (self *storageSecondRun) compareClosed(ctx context.Context, repo *SidecarMigrationRepo) error {
	key, err := self.moveOf(repo).compare(ctx, repo.RepoId)
	if err != nil {
		return err
	}
	if key == "" {
		err := self.move.keys.checkCutover(ctx, self.arrivalId(repo), repo.RepoId)
		if !errors.Is(err, ErrGkmReformRefused) {
			return err
		}
		// somebody was removed here since the copy got its keys
		key = "gkm"
	}
	return &storageSecondMismatchError{repo: repo, key: key}
}

// Opens the repos here again that a change-over closed, before anything was sent. It needs no connection. The store's log
// is taken back by the judgement (settleMergedLog).
func (self *storageSecondRun) reopenHome(ctx context.Context) error {
	if self.migration.Second.Given || self.sent() {
		return fmt.Errorf("%w: a store that was given over is never opened again", ErrStorageMigrationState)
	}
	var home *EvsClient
	if self.move != nil {
		home = self.move.source
	} else {
		clients, err := self.mover.sidecar.openStorageMergeSource(ctx, self.migration.Source.clone())
		if err != nil {
			return err
		}
		defer clients.Close()
		home = clients.Evs
	}
	const unspecified = protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED
	for _, repo := range self.migration.Repos {
		if repo.Step != SidecarMigrationStepCut && repo.Step != SidecarMigrationStepVerified {
			continue
		}
		// what was filed is filed anew at the next closing: the repo takes writes until then
		repo.BoundaryFiled, repo.ActivationDigest = false, nil
		if repo.SourceCutId == nil {
			object, err := home.Repo(repo.RepoId).object(ctx)
			if err != nil {
				return err
			}
			if object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING {
				repo.Step = SidecarMigrationStepCopied
				if err := self.save(); err != nil {
					return err
				}
				continue
			}
			// closed by a call whose answer was lost: the same call names its cut
			cutId, err := home.Repo(repo.RepoId).moveProtectedSource(ctx, self.arrivalId(repo), Id{}, protocol.EvsRepoState_EVS_REPO_MOVING, unspecified)
			if err != nil {
				return err
			}
			repo.SourceCutId = &cutId
		}
		if _, err := home.Repo(repo.RepoId).moveProtectedSource(ctx, self.arrivalId(repo), *repo.SourceCutId, protocol.EvsRepoState_EVS_REPO_ACTIVE, unspecified); err != nil {
			return err
		}
		repo.Step, repo.SourceCutId = SidecarMigrationStepCopied, nil
		if err := self.save(); err != nil {
			return err
		}
	}
	self.migration.Second.Closed = false
	return self.save()
}

// Files the merge entry, with what was filed of each repo's copy and the writers of this device's sessions that the network's
// log doesn't know.
func (self *storageSecondRun) sendEntry(ctx context.Context) error {
	writers := []ConfigHostedMergeWriter{}
	for _, pair := range self.migration.Second.Pairs {
		if pair.Kind != protocol.RepoKind_REPO_KIND_VAULT {
			continue
		}
		seam, err := self.vaultSeam()
		if err != nil {
			return err
		}
		sessionWriters, err := seam.Writers(ctx, self.mergeArgs(pair))
		if err != nil {
			return err
		}
		writers, _ = RecordMergeEntryWriters(sessionWriters)
	}
	repos, err := self.broughtRepos(ctx)
	if err != nil {
		return err
	}
	return self.component.giveStoreOver(ctx, self.service, self.api, self.network, self.migration.MigrationId, writers, repos)
}

// Every repo that opens under the entry, as its copy was filed. After it nothing but this counts as brought by the move. A
// record that doesn't hold what was filed, one of an earlier version's, has it filed again: the store here is closed, so
// the copy is the same, and no entry of this record names anything yet.
func (self *storageSecondRun) broughtRepos(ctx context.Context) ([]ConfigHostedMergeRepo, error) {
	repos := []ConfigHostedMergeRepo{}
	for _, repo := range self.migration.Repos {
		if repo.Finished() {
			continue
		}
		if !storageSecondFiled(repo) {
			return nil, fmt.Errorf("%w: repo %s isn't filed", ErrStorageMigrationIncomplete, repo.RepoId)
		}
		brought, ok := repo.brought(self.arrivalId(repo), self.migration.Source.GenesisSha256)
		if !ok {
			filed, err := self.moveOf(repo).fileMoved(ctx, repo.RepoId)
			if err != nil {
				return nil, err
			}
			filed.keep(repo)
			if err := self.save(); err != nil {
				return nil, err
			}
			if brought, ok = repo.brought(self.arrivalId(repo), self.migration.Source.GenesisSha256); !ok {
				return nil, fmt.Errorf("%w: what was filed of repo %s", ErrStorageMigrationIncomplete, repo.RepoId)
			}
		}
		repos = append(repos, brought)
	}
	return repos, nil
}

// Opens the hidden copies under the standing entry, and has this device follow the network's log.
func (self *storageSecondRun) takeUp(ctx context.Context) error {
	if err := self.open(ctx); err != nil {
		return err
	}
	// a record that was lost, or a disk from a backup: the hosted store alone knows what was given over
	behind := self.migration.Second.Rebuilt || slices.ContainsFunc(self.migration.Repos, func(repo *SidecarMigrationRepo) bool {
		return !storageSecondOpened(repo) && !storageSecondFiled(repo)
	})
	entry := ConfigHostedMerge{MigrationId: self.migration.MigrationId}
	if behind {
		hosted, err := self.hosted.Refresh(ctx)
		if err != nil {
			return err
		}
		given := false
		if entry, given = hosted.HostedStoreMerge(self.identity.SidecarId); !given {
			return fmt.Errorf("%w: the network's log doesn't hold this device's merge entry", ErrStorageMigrationState)
		}
		if err := self.openUnknown(ctx, hosted, entry); err != nil {
			return err
		}
	}
	var failed error
	for _, repo := range self.migration.Repos {
		if storageSecondOpened(repo) {
			continue
		}
		var err error
		if storageSecondFiled(repo) {
			err = self.openCopy(ctx, repo)
		} else {
			err = self.openHeld(ctx, repo, entry.MigrationId)
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !StoreUnanswered(err) && self.deletedThere(repo.RepoId) {
				// it doesn't keep the others closed
				if err := self.leaveHere(repo); err != nil {
					return err
				}
				continue
			}
			failed = errors.Join(failed, fmt.Errorf("repo %s: %w", repo.RepoId, err))
			continue
		}
		if err := self.save(); err != nil {
			return err
		}
		// told only now: a change-over that isn't through may be taken back
		self.engine.runHooks(ctx, self.migration, repo, StorageMigrationHookCut)
		self.engine.runHooks(ctx, self.migration, repo, StorageMigrationHookActivated)
	}
	if failed != nil {
		return failed
	}
	if err := self.follow(ctx); err != nil {
		return err
	}
	return self.begin(StorageMoveStageTogether)
}

// Whether the network's log shows the repo as deleted, as far as this run read it.
func (self *storageSecondRun) deletedThere(repoId Id) bool {
	if self.hosted == nil {
		return false
	}
	state := self.hosted.Config.State()
	if state == nil {
		return false
	}
	acl, err := state.Acl()
	return err == nil && storageSecondDeleted(acl.Repo(repoId))
}

// Leaves a repo that the network deleted on this device, closed, and counts it. Nothing of it is freed here.
func (self *storageSecondRun) leaveHere(repo *SidecarMigrationRepo) error {
	repo.Step = SidecarMigrationStepSkipped
	self.migration.KeptCount += 1
	self.migration.KeptByteCount += repo.ByteCount
	return self.save()
}

// Whether the repo is open with the hosted store, or isn't brought over.
func storageSecondOpened(repo *SidecarMigrationRepo) bool {
	return repo.Finished() || repo.canDeliverWithoutSource()
}

// Whether the record holds what was filed of the repo's copy before the entry.
func storageSecondFiled(repo *SidecarMigrationRepo) bool {
	return repo.Step == SidecarMigrationStepVerified && repo.SourceCutId != nil && len(repo.ActivationDigest) != 0
}

// The engine's activation (storageMigrationRun.activate) under a standing entry, where no mismatch may open the store here
// again or drop the copy: it stays pending, whatever it is. Another Owner's device may have opened it meanwhile.
func (self *storageSecondRun) openCopy(ctx context.Context, repo *SidecarMigrationRepo) error {
	move := self.moveOf(repo)
	migrationId, destination := move.migration.MigrationId, move.destination.Repo(repo.RepoId)
	if err := move.keys.prepareGivenDeliveries(ctx, migrationId, repo.RepoId); err != nil {
		return err
	}
	err := destination.callMergeActivation(ctx, http.MethodPost, migrationId, repo.ActivationDigest)
	if err == nil {
		repo.Step = SidecarMigrationStepFreeing
	}
	if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE) {
		return err
	}
	// its boundaries were filed anew since: the same ones, or nothing opens
	filed, fileErr := move.fileMoved(ctx, repo.RepoId)
	if fileErr != nil {
		return errors.Join(err, fileErr)
	}
	if !bytes.Equal(filed.activation[:], repo.ActivationDigest) {
		return errors.Join(errStorageMigrateActivationChanged, err)
	}
	if err := destination.callMergeActivation(ctx, http.MethodPost, migrationId, repo.ActivationDigest); err != nil {
		return err
	}
	repo.Step = SidecarMigrationStepFreeing
	return nil
}

// Opens the repo's copy by what the hosted store holds of it, where the record here doesn't say what was filed. The repo
// here is freed only if it's still closed for this very copy and its keys are on this device: a disk from a backup may have
// taken writes since. Else it stays, counted.
func (self *storageSecondRun) openHeld(ctx context.Context, repo *SidecarMigrationRepo, moveId Id) error {
	arrivalId, digest, err := self.move.destination.Repo(repo.RepoId).openHeldMerge(ctx, moveId)
	if err != nil {
		return err
	}
	repo.ArrivalId, repo.BoundaryFiled, repo.ActivationDigest = nil, true, digest
	if arrivalId != self.migration.MigrationId {
		repo.ArrivalId = &arrivalId
	}
	cutId, gone, err := self.closedCut(ctx, repo.RepoId, arrivalId)
	if err != nil {
		return err
	}
	keysErr := self.move.keys.takeUpForm(arrivalId, repo.RepoId)
	if keysErr == nil && !gone {
		keysErr = self.move.keys.prepareGivenDeliveries(ctx, arrivalId, repo.RepoId)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if StoreUnanswered(keysErr) {
		return keysErr
	}
	repo.SourceCutId = cutId
	if cutId != nil && keysErr == nil {
		repo.Step = SidecarMigrationStepFreeing
		return nil
	}
	repo.Step = SidecarMigrationStepDelivering
	if !gone {
		self.migration.KeptCount += 1
		self.migration.KeptByteCount += repo.ByteCount
		self.mover.sidecar.log.Warningf("[storage]repo %s is open with our servers and stays on this device too: closed here for that copy %t, its keys: %v", repo.RepoId, cutId != nil, keysErr)
	}
	return nil
}

// The cut by which the store here closed the repo for the copy arrivalId, nil where it isn't closed for that; gone where
// there is nothing here to free.
func (self *storageSecondRun) closedCut(ctx context.Context, repoId Id, arrivalId Id) (cutId *Id, gone bool, err error) {
	home := self.move.source.Repo(repoId)
	object, err := home.object(ctx)
	if storageUpgradeGone(err) || storageUpgradeNoRepo(err) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING || !bytes.Equal(object.GetMigrationId(), arrivalId.Bytes()) {
		return nil, false, nil
	}
	// the same call names its cut
	heldId, err := home.moveProtectedSource(ctx, arrivalId, Id{}, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED)
	if err != nil {
		return nil, false, err
	}
	return &heldId, false, nil
}

// Opens the copies of this device's merge that its record doesn't know and that aren't on this disk: made after the backup
// that the disk is from. One that isn't whole is named.
func (self *storageSecondRun) openUnknown(ctx context.Context, hosted *ConfigState, entry ConfigHostedMerge) error {
	acl, err := hosted.Acl()
	if err != nil {
		return err
	}
	for _, repoId := range acl.RepoIds() {
		repo := acl.Repo(repoId)
		if storageSecondDeleted(repo) || !storageRepoAdminIs(repo, self.identity.SidecarId) || self.migration.repo(repoId) != nil {
			continue
		}
		_, _, err := self.move.destination.Repo(repoId).openHeldMerge(ctx, entry.MigrationId)
		switch {
		case err == nil, IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED):
			// opened, or no copy of this merge
		case storageMergeNotWhole(err):
			self.mover.sidecar.log.Warningf("[storage]the copy of repo %s with our servers isn't whole and stays closed: %s", repoId, err)
		default:
			return fmt.Errorf("repo %s: %w", repoId, err)
		}
	}
	return nil
}

// This device's clients use the hosted store from here on and follow its log, and take up the groups that the merge formed
// there before anything else is written.
func (self *storageSecondRun) follow(ctx context.Context) error {
	sidecar := self.mover.sidecar
	if inUse, _ := sidecar.storageJoinInUse(); !storageRefHosted(inUse) {
		if _, err := sidecar.CompleteStoreMoveTo(self.migration.Destination.clone()); err != nil {
			return err
		}
	}
	followCtx, cancel := context.WithTimeout(ctx, storageSecondFollowTimeout)
	defer cancel()
	for {
		if err := self.mover.changeFollower(followCtx, self.migration.Destination.GenesisSha256); err != nil {
			return err
		}
		state, err := sidecar.verifiedConfigState()
		if err == nil && bytes.Equal(state.genesisChain[:], self.migration.Destination.GenesisSha256) {
			self.mover.followerChanged()
			break
		}
		select {
		case <-followCtx.Done():
			return errors.Join(fmt.Errorf("%w: this device doesn't follow the network's log yet", ErrStorageMoveAway), err)
		case <-sidecar.clock.After(storageUpgradeRetryWait):
		}
	}
	evs := sidecar.EvsClient()
	if evs == nil {
		return ErrStorageMoveAway
	}
	groups, ok := evs.args.Gkm.(interface {
		AdoptReform(ctx context.Context, repoId Id) (adopted bool, err error)
	})
	if !ok {
		return fmt.Errorf("%w: this device's keys can't follow the merge", ErrStorageMigrationIncomplete)
	}
	for _, repo := range self.migration.Repos {
		if repo.Step == SidecarMigrationStepSkipped {
			continue
		}
		if _, err := groups.AdoptReform(ctx, repo.RepoId); err != nil && !self.deletedThere(repo.RepoId) {
			return fmt.Errorf("repo %s: %w", repo.RepoId, err)
		}
	}
	return nil
}
