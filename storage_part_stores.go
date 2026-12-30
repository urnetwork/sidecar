//go:build !sidecar_http && !ios_extension

// What the stores say of a member's own part (storage_own_part.go), and what that part does with it where it can't go on:
//
//	given up  first the other store gives up the copy that is hidden there, under the id that it arrived by. That store
//	          refuses it where no such copy is hidden, and says then where the repo stands
//	opened    a repo that is open there and whose copy was proven to its source went over: only the answer of that was lost,
//	          or another device of the person's opened it under the same id, of which this one's record says nothing. It is
//	          freed at its source. One whose copy was proven and that has gone on from there is asked for in the store that
//	          is in use now, and is freed once it is open there. As long as nobody says that, it stays closed at its
//	          source, which has it whole
//	unproven  a repo that is open there without a proof didn't get there by this move, as one that was sent back from a
//	          device's mirror after a loss. It may lack versions, so its source keeps them and opens again. A device's own
//	          store asks for no proof before it frees what goes to our servers, so this is judged here
//	by        where another device opened it, the store that closed the repo has every row of the copy as proven. A run
//	          that finds the repo open compares it to the end itself, and frees it at its source
//	back      every other repo opens at its source again. "Moved" at the other store alone frees nothing: it may be from an
//	          earlier stay there, or from the copy that was given up
//	silent    a store that never answers again keeps no repo closed whose copy wasn't proven, since no store opened that one.
//	          Not where the store in use has the repo open, by another device of the person's
//	deleted   a repo that was deleted meanwhile opens at its source too, whose store deletes what is open and no other

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The stores that a part is judged by, with this device's clients.
type StoragePartStores struct {
	From *EvsClient
	// nil where it can't be reached at all
	To *EvsClient
	// The network's store by now.
	InUse *EvsClient
}

// Where a repo stands at a store.
type storagePartStanding int

const (
	// the store holds nothing of it
	storagePartAbsent storagePartStanding = iota
	// a copy is hidden there, on its way
	storagePartArriving
	storagePartOpen
	// closed for a move
	storagePartClosed
	// moved away or deleted
	storagePartGone
)

// Where a repo stands at one store during a part's move: present, arriving, closed, gone or absent.
func storagePartStandingAt(ctx context.Context, client *EvsClient, repoId Id) (storagePartStanding, *protocol.EvsRepoObject, error) {
	object, err := client.Repo(repoId).object(ctx)
	switch {
	case storageUpgradeGone(err):
		return storagePartGone, nil, nil
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING):
		return storagePartArriving, nil, nil
	case err != nil:
		return storagePartAbsent, nil, err
	}
	switch object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_STATE_UNSPECIFIED:
		return storagePartAbsent, nil, nil
	case protocol.EvsRepoState_EVS_REPO_ACTIVE:
		return storagePartOpen, object, nil
	case protocol.EvsRepoState_EVS_REPO_MOVING:
		return storagePartClosed, object, nil
	case protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsRepoState_EVS_REPO_DELETED, protocol.EvsRepoState_EVS_REPO_SHREDDING,
		protocol.EvsRepoState_EVS_REPO_SHREDDED:
		return storagePartGone, object, nil
	}
	// being made, or a hidden copy
	return storagePartArriving, object, nil
}

// Which of mine this device brings now. takenId is the id of a move that another device began and left, whose one repo goes
// on under it: known says which ids this device has a record of. remains says that something is left to look for later.
func LookAtStoragePart(ctx context.Context, stores *StoragePartStores, mine []*SidecarMigrationRepo, now time.Time, known func(migrationId Id) bool) (takenId *Id, repos []*SidecarMigrationRepo, remains bool, err error) {
	for _, repo := range mine {
		there, _, err := storagePartStandingAt(ctx, stores.To, repo.RepoId)
		if err != nil {
			return nil, nil, true, err
		}
		if there == storagePartOpen || there == storagePartClosed {
			continue
		}
		here, object, err := storagePartStandingAt(ctx, stores.From, repo.RepoId)
		if err != nil {
			if ctx.Err() != nil || StoreUnanswered(err) {
				return nil, nil, true, err
			}
			// that store's log says nothing of this device's right: another device of the person's brings it
			remains = true
			continue
		}
		switch here {
		case storagePartOpen:
			remains = true
			if there != storagePartArriving {
				repos = append(repos, repo)
			}
			// else a copy is hidden there whose id only a lost record knew: the repo stays in use where it is
		case storagePartClosed:
			remains = true
			heldId, err := IdFromBytes(object.GetMigrationId())
			if err != nil || len(repos) != 0 || now.Sub(time.UnixMilli(object.GetStateMs())) < storagePartLeftTime || known(heldId) {
				continue
			}
			// another device of the person's closed it and never came back: its move goes on here, alone and under its id
			return &heldId, []*SidecarMigrationRepo{repo}, true, nil
		}
	}
	return nil, repos, remains, nil
}

// Ends the part, with each of its repos in use at one place (the file header), then forgets it and what was copied here.
// stands says whether the network's log still has a repo.
func (self *StorageMigrationEngine) SettlePart(ctx context.Context, mirrors SidecarStore, migrationId Id, stores *StoragePartStores, stands func(repoId Id) bool) error {
	release, err := self.claimRun(migrationId)
	if err != nil {
		// it runs at this moment, and stops by itself where it can't go on
		return err
	}
	defer release()
	part, err := self.Get(migrationId)
	if err != nil || part.State == SidecarMigrationDone {
		return err
	}
	for _, repo := range part.Repos {
		if repo.Finished() {
			continue
		}
		if err := settlePartRepo(ctx, part, repo, stores, stands(repo.RepoId)); err != nil {
			return fmt.Errorf("repo %s: %w", repo.RepoId, err)
		}
	}
	for _, repo := range part.Repos {
		store, err := evsMigrationMirrorStore(mirrors, repo.RepoId, migrationId)
		if err != nil {
			return err
		}
		if err := store.Forget(); err != nil {
			return err
		}
	}
	return self.forget(migrationId)
}

// Puts right one repo of an abandoned part that the source store still holds closed for this move.
func settlePartRepo(ctx context.Context, part *SidecarMigration, repo *SidecarMigrationRepo, stores *StoragePartStores, stands bool) error {
	here, object, err := storagePartStandingAt(ctx, stores.From, repo.RepoId)
	if err != nil {
		if !repo.partClosed() {
			// nothing says that this part closed it, and a later look finds it where it did
			return nil
		}
		return err
	}
	if here != storagePartClosed || !bytes.Equal(object.GetMigrationId(), part.MigrationId.Bytes()) {
		return nil
	}
	free := func() error {
		return storageMigrateMove(ctx, stores.From, part.MigrationId, repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVED, storageMigrateStoreMode(part.Destination.Mode))
	}
	open := func() error {
		return storageMigrateMove(ctx, stores.From, part.MigrationId, repo.RepoId, protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED)
	}
	givenUp := ErrStorageStoreUnreachable
	if stores.To != nil {
		givenUp = storageMigrateMove(ctx, stores.To, repo.arrivesUnder(part.MigrationId), repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVED,
			storageMigrateStoreMode(part.Source.Mode))
	}
	if givenUp == nil || storageUpgradeNoRepo(givenUp) || !stands {
		return open()
	}
	if ctx.Err() != nil {
		return givenUp
	}
	// busy is that store's word, and no silence: it has no copy hidden under this id, or was held up over it
	busy := IsEvsRefusal(givenUp, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	verified, silent := repo.Step == SidecarMigrationStepVerified, errors.Is(givenUp, ErrStorageStoreUnreachable) || !busy && StoreUnanswered(givenUp)
	if !silent {
		there, _, err := storagePartStandingAt(ctx, stores.To, repo.RepoId)
		if err != nil {
			return errors.Join(givenUp, err)
		}
		verified = verified || storagePartProven(object, part.MigrationId)
		if !verified && there == storagePartOpen {
			// who opens it in this move proves it to the source before that, maybe since the source was read above
			if _, object, err = storagePartStandingAt(ctx, stores.From, repo.RepoId); err != nil {
				return errors.Join(givenUp, err)
			}
			verified = storagePartProven(object, part.MigrationId)
		}
		switch {
		case busy && there == storagePartArriving:
			// as after a silence: that copy may be this part's own
		case !verified:
			// also beside one that is open there, which may lack what the source has
			return open()
		case there == storagePartOpen:
			return free()
		case there != storagePartClosed && there != storagePartGone:
			return open()
		}
	}
	next, _, err := storagePartStandingAt(ctx, stores.InUse, repo.RepoId)
	switch {
	case err != nil:
		return err
	case verified && next == storagePartOpen:
		return free()
	case !verified && next != storagePartOpen:
		return open()
	}
	return errors.Join(errStoragePartUnsaid, givenUp)
}

// Whether the store that closed the repo for the move migrationId has taken every row of its copy as proven, by whichever
// device of the person's that went on with it under the id.
func storagePartProven(object *protocol.EvsRepoObject, migrationId Id) bool {
	proof := object.GetMoveProof()
	return proof.GetWhole() && bytes.Equal(proof.GetMigrationId(), migrationId.Bytes())
}

// The step to verified of a repo that its store refuses as placed: nil where another device of the person's opened it there
// in this same move, after which only its source is left to free. The repo is compared and proven as this device's own
// copy would be, whatever that store has taken since. Any other repo that stands there ends the part with refused.
func (self *storageMigrationRun) partOpened(ctx context.Context, repo *SidecarMigrationRepo, refused error) error {
	there, _, err := storagePartStandingAt(ctx, self.destination, repo.RepoId)
	if err != nil {
		return err
	}
	if there != storagePartOpen {
		return refused
	}
	key, err := self.prove(ctx, repo.RepoId)
	if err != nil {
		return err
	}
	if key != "" {
		return errors.Join(refused, fmt.Errorf("%w: %s", ErrStorageMigrateMismatch, key))
	}
	self.home().repo(repo.RepoId).Proven = true
	return self.homeForget(repo.RepoId)
}

// No store says that it has the repo open whose copy was proven, or the one in use has it by another device's part: it stays
// closed at its source, which has it whole.
var errStoragePartUnsaid = fmt.Errorf("%w: no store says that it has the folder open", errStorageMigrateRetryPending)
