// repo/'s lifecycle on evs (§11.12's deletion rows, D-EVS-19; EVS1-M2-19): the If-Match transitions that the routes
// (repo.go), the shred (shred.go) and the reconciler (reconcile.go) write, on the root's state machine
// (evs_repo_state.go).
//
// A transition reads repo/ from the cluster, never the cache, decides from what it read, and writes If-Match that
// read's ETag; a 412 reads again and decides again, at most RepoTransitionRetryCount times. An answer lost on the way
// back reads again too: §19.6's settle rule orders that read after the write, which landed or never will, so each
// decision answers the state it reads, and one that finds its own target state there answers done. That makes every
// transition idempotent, which a retried route and a rerun job both need.
//
// Each write's class is its caller's: P0 lifecycle for DELETE and restore, P0 shred for the shred's own steps, and P1
// for activate, which its route pays before it calls (plan-EVSB-write-classes).

package evsservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A lifecycle answer that refuses, with the code §11.20 gives it.
type EvsRepoRefusal struct {
	Code   protocol.EvsRefusalCode
	Reason string
	// MOVED's destination mode, as repo/ names it (§11.12's Migration).
	MovedTo protocol.EvsStoreMode
	// BUSY's wait where it is known, else 0.
	RetryAfter time.Duration
	// REPO_KEYING of a repo that the move of its whole store brings here.
	Arriving bool
}

// The code and why.
func (self *EvsRepoRefusal) Error() string {
	return fmt.Sprintf("evs repo lifecycle refused %s: %s", self.Code, self.Reason)
}

// A refusal with code.
func newEvsRepoRefusal(code protocol.EvsRefusalCode, format string, args ...any) *EvsRepoRefusal {
	return &EvsRepoRefusal{Code: code, Reason: fmt.Sprintf(format, args...)}
}

// A transition that lost RepoTransitionRetryCount races, or as many lost answers: 429 BUSY on a route, a retry for a
// job. It wrote nothing that stands as its own.
var ErrEvsRepoBusy = errors.New("evs repo transition busy")

// The refusal §11.12's refused row gives a route that works only on an active repo, for a repo/ in another state:
// keying 409 REPO_KEYING, deleted 409 REPO_DELETED, shredding and shredded 409 SHREDDING; and §11.12's Migration's:
// arriving 409 REPO_KEYING, as keying's (every route but the migration's), a whole move's saying so, moving 409 MOVING (a
// write's; its reads are served as before, which the guard passes), and moved 409 MOVED naming the destination's mode. nil
// for active.
func repoStateRefusal(object *protocol.EvsRepoObject) *EvsRepoRefusal {
	switch object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_ACTIVE:
		return nil
	case protocol.EvsRepoState_EVS_REPO_KEYING:
		return newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, "repo/ keying")
	case protocol.EvsRepoState_EVS_REPO_DELETED:
		return newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED, "repo/ deleted")
	case protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED,
		protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED:
		refusal := newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, "repo/ arriving")
		refusal.Arriving = sidecar.EvsRepoWholeArrival(object.GetState())
		return refusal
	case protocol.EvsRepoState_EVS_REPO_MOVING:
		return newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_MOVING, "repo/ moving")
	case protocol.EvsRepoState_EVS_REPO_MOVED:
		refusal := newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, "repo/ moved")
		refusal.MovedTo = object.GetMovedTo()
		return refusal
	}
	return newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING, "repo/ %s", object.GetState())
}

// What a transition decides from the repo/ it read: the object to write, or nil and nil for done with nothing to
// write, or an error, an *EvsRepoRefusal for an answer that refuses.
type repoDecide func(read *EvsRepoRead) (*protocol.EvsRepoObject, error)

// The deletion repo/ names, false for none.
func evsRepoDeletionId(object *protocol.EvsRepoObject) (sidecar.Id, bool) {
	deletionId, err := sidecar.IdFromBytes(object.GetDeletionId())
	return deletionId, err == nil
}

// Whether repo/ names deletionId.
func evsRepoNamesDeletion(object *protocol.EvsRepoObject, deletionId sidecar.Id) bool {
	named, ok := evsRepoDeletionId(object)
	return ok && named == deletionId
}

// Whether repo/ is deleted under a RepoDelete whose entry precedes deletion's. The log takes a RepoDelete without now
// only of a repo that is not deleted, so the RepoRestore of the one repo/ shows stands between the two and never
// reached repo/. False for a deletion the projection does not date, and for one no later than repo/'s, which a
// projection that trails repo/ holds.
func evsRepoDeletedBefore(object *protocol.EvsRepoObject, deletion *EvsRepoDeletionFacts) bool {
	return object.GetState() == protocol.EvsRepoState_EVS_REPO_DELETED && !deletion.Time.IsZero() &&
		!evsRepoNamesDeletion(object, deletion.DeletionId) && object.GetStateMs() < deletion.Time.UnixMilli()
}

// A copy of a repo/ object to build the next write on.
func cloneEvsRepoObject(object *protocol.EvsRepoObject) *protocol.EvsRepoObject {
	return proto.Clone(object).(*protocol.EvsRepoObject)
}

// One transition's run: see the file header. classify gives the ctx each write is issued under, its class paid. The
// answer is repo/ as written, or as read when the decision wrote nothing.
func transitionRepo(ctx context.Context, cluster sidecar.BlobCluster, repos *RepoCache, repoId sidecar.Id, retryCount int, classify func(ctx context.Context, objectByteCount int) context.Context, decide repoDecide) (*EvsRepoRead, error) {
	barrierKey := barrierRepoKey(repoId)
	for attempt := 0; ; attempt += 1 {
		read, err := repos.ReadFresh(ctx, cluster, repoId)
		if err != nil {
			return nil, err
		}
		next, err := decide(read)
		if err != nil || next == nil {
			return read, err
		}
		if read.Object.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE && next.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
			next.MigrationActivationReceipt = nil
		}
		if err := sidecar.CheckEvsRepoTransition(read.Object, next); err != nil {
			return nil, err
		}
		nextBytes, err := sidecar.MarshalEvsRepoObject(next)
		if err != nil {
			return nil, err
		}
		testHookBarrier(BarrierRepoCasBefore, barrierKey)
		etag, err := cluster.PutIfMatch(classify(ctx, len(nextBytes)), RepoKey(repoId), read.Etag, nextBytes, nil)
		testHookBarrier(BarrierRepoCasAfter, barrierKey)
		repos.Forget(repoId)
		var unknown *sidecar.BlobUnknownError
		switch {
		case err == nil:
			return &EvsRepoRead{Object: next, Etag: etag, ReadAt: read.ReadAt}, nil
		case errors.Is(err, sidecar.ErrBlobPrecondition), errors.As(err, &unknown):
			// another write came first, or this one's answer was lost: the next read decides again
			if retryCount <= attempt {
				return nil, ErrEvsRepoBusy
			}
		default:
			return nil, err
		}
	}
}

// activate's decision (§11.20's activate row): keying to active at at, active done, any later state its refusal.
// groupReady runs only for a keying repo, since it reads gkm's objects: false refuses 409 GROUP_NOT_READY.
func decideActivate(groupReady func() (bool, error), at time.Time) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		object := read.Object
		switch object.GetState() {
		case protocol.EvsRepoState_EVS_REPO_ACTIVE:
			return nil, nil
		case protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_ARRIVING:
			// an arriving repo turns active through the same row once its group has landed (§11.12's Migration)
		default:
			return nil, repoStateRefusal(object)
		}
		ready, err := groupReady()
		if err != nil {
			return nil, err
		}
		if !ready {
			return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY, "no GroupForm or no gen/1")
		}
		next := cloneEvsRepoObject(object)
		next.State = protocol.EvsRepoState_EVS_REPO_ACTIVE
		next.StateMs = at.UnixMilli()
		next.MigrationId = nil
		return next, nil
	}
}

// The cut row's decision (§11.12's Migration; POST .../move, move.go) under migrationId:
//
//	to moving   active to moving{migrationId}; moving under it done; moving under another, or moved, refused
//	to moved    moving under it to moved{migrationId, movedTo}; moved under it done; active refused 409 BUSY, since the
//	            completion follows the cut-over, never skips it. At the destination an arrival under it that never
//	            opened is given up (takeBackArrival): the move left the repo where it was, in the store of mode movedTo
//	to active   moving under it back to active (the abort); active done; moved refused MOVED, the completion final
//
// A state no migration moves (keying, deleted, shredding, shredded, any other arrival) answers its own refusal: a deleted
// repo moves deleted by the migration engine's copy, never by a cut, and a shredding one does not move.
func decideMove(migrationId sidecar.Id, to protocol.EvsRepoState, movedTo protocol.EvsStoreMode, at time.Time) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		object := read.Object
		state := object.GetState()
		sameMigration := bytes.Equal(object.GetMigrationId(), migrationId.Bytes())
		next := cloneEvsRepoObject(object)
		next.StateMs = at.UnixMilli()
		otherMigration := func() error {
			return newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "repo/ %s under another migration", state)
		}
		switch to {
		case protocol.EvsRepoState_EVS_REPO_MOVING:
			switch {
			case state == protocol.EvsRepoState_EVS_REPO_ACTIVE:
				next.State = protocol.EvsRepoState_EVS_REPO_MOVING
				next.MigrationId = migrationId.Bytes()
				next.MoveProof = nil
				return next, nil
			case state == protocol.EvsRepoState_EVS_REPO_MOVING && sameMigration:
				return nil, nil
			case state == protocol.EvsRepoState_EVS_REPO_MOVING:
				return nil, otherMigration()
			}
		case protocol.EvsRepoState_EVS_REPO_MOVED:
			switch {
			case state == protocol.EvsRepoState_EVS_REPO_MOVING && sameMigration:
				if err := evsMoveProven(object, migrationId, movedTo); err != nil {
					return nil, err
				}
				next.State = protocol.EvsRepoState_EVS_REPO_MOVED
				next.MovedTo = movedTo
				return next, nil
			case evsRepoHiddenCopy(state) && sameMigration:
				return takeBackArrival(object, movedTo, at), nil
			case evsRepoHiddenCopy(state):
				return nil, otherMigration()
			case state == protocol.EvsRepoState_EVS_REPO_MOVED && sameMigration:
				return nil, nil
			case state == protocol.EvsRepoState_EVS_REPO_MOVING:
				return nil, otherMigration()
			case state == protocol.EvsRepoState_EVS_REPO_ACTIVE:
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "a completion with no cut-over")
			}
		case protocol.EvsRepoState_EVS_REPO_ACTIVE:
			switch {
			case state == protocol.EvsRepoState_EVS_REPO_MOVING && sameMigration:
				next.State = protocol.EvsRepoState_EVS_REPO_ACTIVE
				next.MigrationId = nil
				next.MigrationSourceCut, next.MoveProof = nil, nil
				return next, nil
			case state == protocol.EvsRepoState_EVS_REPO_ACTIVE:
				return nil, nil
			case state == protocol.EvsRepoState_EVS_REPO_MOVING:
				return nil, otherMigration()
			}
		default:
			return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID, "a move to %s", to)
		}
		return nil, repoStateRefusal(object)
	}
}

// Whether a repo is the hidden copy of an ordinary or a whole move, or of a merge from another log, which nobody but its
// migration reads. A merge's is given up only until its store was given over (mergeMayBeGivenUp).
func evsRepoHiddenCopy(state protocol.EvsRepoState) bool {
	return state == protocol.EvsRepoState_EVS_REPO_ARRIVING || sidecar.EvsRepoWholeArrival(state) || sidecar.EvsRepoMergeArrival(state)
}

// The tombstone of a hidden copy that never opened and never will: the repo stays where it was, at movedTo. The copy isn't
// whole, so its frees count as begun from the first moment, and the repo arrives again only once they ended.
func takeBackArrival(object *protocol.EvsRepoObject, movedTo protocol.EvsStoreMode, at time.Time) *protocol.EvsRepoObject {
	next := cloneEvsRepoObject(object)
	if sidecar.EvsRepoWholeArrival(object.GetState()) {
		next.MigrationGroupForms = nil
		next.MigrationWitnessRevision = 0
		next.MigrationWitnessUpdate = nil
		next.MovedGkmFloor = 0
	}
	if sidecar.EvsRepoMergeArrival(object.GetState()) {
		next.MigrationSourceGenesis = nil
		next.MigrationWitnessUpdate = nil
		next.MigrationActivationReceipt = nil
		next.MovedGkmFloor = 0
	}
	next.State = protocol.EvsRepoState_EVS_REPO_MOVED
	next.MovedTo = movedTo
	next.MovedFrees = protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN
	next.StateMs = at.UnixMilli()
	return next
}

// The reconciler's decision for a hidden copy whose repo the log deletes before it opened: it is given up, and the
// deletion runs where the repo is.
func decideTakeBackDeleted(at time.Time) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		if !evsRepoHiddenCopy(read.Object.GetState()) {
			return nil, nil
		}
		return takeBackArrival(read.Object, protocol.EvsStoreMode_EVS_STORE_ISLAND, at), nil
	}
}

// What a return is told to wait while the frees delete the history it left. No hold keeps them from their end (held.go).
const evsReturnRetryAfter = time.Minute

// The wait of an arrival at a tombstone whose frees ended a moment ago, since a delete of theirs may still land
// (evsRemovalMayLand). The tombstone stays as it is meanwhile: once it is arriving nothing tells how it stood, and a driver
// that lost the first answer would be let in by the second. One written by a clock that was set back since, as a device's
// may be, tells nothing by its time: it turns arriving, and the arrival waits instead (awaitRemovedCopy).
func refuseFreesJustEnded(tombstone *EvsRepoRead, at time.Time) error {
	if tombstone.Object.GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE || tombstone.WrittenAt.IsZero() ||
		evsShredSettleWait <= at.Sub(tombstone.WrittenAt).Abs() {
		return nil
	}
	refusal := newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "the copy that moved away was removed a moment ago")
	refusal.RetryAfter = evsShredSettleWait
	return refusal
}

// A move back up's decision (QD-1559; place.go): a moved tombstone under another migration turns arriving under
// migrationId; arriving under it done; one whose frees have begun and not ended, or ended a moment ago, waits, 429 BUSY;
// anything else refused 409 REPO_PLACED, a placed repo this store already holds. A whole arrival begins in an empty place:
// it waits for the end of the frees, begun or not, and is refused where the tombstone keeps a generation floor.
func decideArriveAgain(migrationId sidecar.Id, whole bool, at time.Time) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		object := read.Object
		sameMigration := bytes.Equal(object.GetMigrationId(), migrationId.Bytes())
		switch {
		case evsRepoArrives(object.GetState(), whole) && sameMigration:
			return nil, nil
		case object.GetState() == protocol.EvsRepoState_EVS_REPO_MOVED && !sameMigration && !(whole && object.GetMovedGkmFloor() != 0):
			frees := object.GetMovedFrees()
			if frees == protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN || whole && frees != protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE {
				refusal := newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "the copy that moved away is still being removed")
				refusal.RetryAfter = evsReturnRetryAfter
				return nil, refusal
			}
			if err := refuseFreesJustEnded(read, at); err != nil {
				return nil, err
			}
			next := cloneEvsRepoObject(object)
			next.MovedFrees = protocol.EvsMovedFrees_EVS_MOVED_FREES_UNSPECIFIED
			next.State = protocol.EvsRepoState_EVS_REPO_ARRIVING
			if whole {
				next.State = protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING
			}
			next.MigrationId = migrationId.Bytes()
			next.MovedTo = protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED
			next.MigrationSourceCut, next.MoveProof = nil, nil
			next.StateMs = at.UnixMilli()
			return next, nil
		}
		return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED, "repo/ %s is no tombstone to arrive in", object.GetState())
	}
}

// The arrival of a merge's copy made anew: the tombstone of the copy before it, which was given up and is gone, turns
// arriving under the id that follows its own. A copy that is still being removed waits, 429 BUSY. Any other tombstone is a
// repo of this network's own that moved away, and nothing of another log arrives there: 409 REPO_PLACED.
func decideMergeArriveAgain(migration evsMigrationPlacement, at time.Time) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		object := read.Object
		if evsMergeArrivesUnder(object, migration) {
			return nil, nil
		}
		givenUpId, err := sidecar.IdFromBytes(object.GetMigrationId())
		if err != nil || object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED || object.GetMovedGkmFloor() != 0 ||
			len(object.GetMigrationSourceCut()) != 0 || sidecar.NextHostedMergeArrivalId(givenUpId) != migration.id {
			return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED, "repo/ %s, by no copy before this one", object.GetState())
		}
		if object.GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE {
			refusal := newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "the copy that was given up is still being removed")
			refusal.RetryAfter = evsReturnRetryAfter
			return nil, refusal
		}
		if err := refuseFreesJustEnded(read, at); err != nil {
			return nil, err
		}
		next := cloneEvsRepoObject(object)
		next.State = protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING
		next.MovedFrees = protocol.EvsMovedFrees_EVS_MOVED_FREES_UNSPECIFIED
		next.MovedTo = protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED
		next.MigrationId = migration.id.Bytes()
		next.MoveProof = nil
		next.MigrationSourceGenesis = migration.sourceGenesis
		next.StateMs = at.UnixMilli()
		return next, nil
	}
}

// Whether repo/ is the hidden copy that this very merge brings.
func evsMergeArrivesUnder(object *protocol.EvsRepoObject, migration evsMigrationPlacement) bool {
	return sidecar.EvsRepoMergeArrival(object.GetState()) && bytes.Equal(object.GetMigrationId(), migration.id.Bytes()) &&
		bytes.Equal(object.GetMigrationSourceGenesis(), migration.sourceGenesis)
}

// Whether state is an arrival of the kind that whole says.
func evsRepoArrives(state protocol.EvsRepoState, whole bool) bool {
	if whole {
		return sidecar.EvsRepoWholeArrival(state)
	}
	return state == protocol.EvsRepoState_EVS_REPO_ARRIVING
}

// The frees' own writes of a moved repo (shred.go): how far they have come, under the migration they run for. Refused
// once the repo is no longer moved under it.
func decideMovedFrees(migrationId sidecar.Id, frees protocol.EvsMovedFrees) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		object := read.Object
		if !evsRepoMovedUnder(object, migrationId) {
			return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "repo/ %s, not moved under the frees' migration", object.GetState())
		}
		if object.GetMovedFrees() == frees {
			return nil, nil
		}
		next := cloneEvsRepoObject(object)
		next.MovedFrees = frees
		return next, nil
	}
}

// DELETE's decision (§11.12's delete and refused rows) on the projection's newest RepoDelete, which the route has held
// to its own now: an active repo goes to deleted{its id, its entry's time and signer}, or with now straight to
// shredding{its id, at}; a deleted one under a newer RepoDelete{now} to shredding, and under a later one without now to
// deleted{that one's id, time and signer}, since the log takes such a statement only once the deletion before it was
// restored, which repo/ then never heard of; the deletion repo/ already shows is done, a retry's answer; a keying repo
// refuses REPO_KEYING, a deleted one under an earlier RepoDelete, which a projection that trails repo/ holds,
// REPO_DELETED, and a repo shredding or shredded for another deletion SHREDDING. A repo's deleted state names
// the entry's time and signer, which rows carry on any day (QD-743, QD-798), the signer from the log's entry or else
// the row's, so a RepoDelete whose entry the gate's log no longer keeps, or never held, is applied all the same, as
// taskworker's reconciler applies one the route never got; a projection that tells neither, from a row no fold writes,
// refuses STATEMENT_MISSING and writes no guessed value.
func decideDelete(deletion *EvsRepoDeletionFacts, at time.Time) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		object := read.Object
		sameDeletion := evsRepoNamesDeletion(object, deletion.DeletionId)
		next := cloneEvsRepoObject(object)
		next.DeletionId = deletion.DeletionId.Bytes()
		// shredding's time is the transition's, which step 1's wait counts from
		next.StateMs = at.UnixMilli()
		next.StateSigner = nil
		// deleted under this deletion, from the entry's own time and signer
		deleted := func() (*protocol.EvsRepoObject, error) {
			if deletion.Time.IsZero() || deletion.SignerSidecarId == (sidecar.Id{}) {
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING, "neither the projection's log nor its row names the RepoDelete's time and signer")
			}
			next.State = protocol.EvsRepoState_EVS_REPO_DELETED
			next.StateMs = deletion.Time.UnixMilli()
			next.StateSigner = deletion.SignerSidecarId.Bytes()
			return next, nil
		}
		switch object.GetState() {
		case protocol.EvsRepoState_EVS_REPO_KEYING:
			return nil, repoStateRefusal(object)
		case protocol.EvsRepoState_EVS_REPO_ACTIVE:
			if !deletion.Now {
				return deleted()
			}
			next.State = protocol.EvsRepoState_EVS_REPO_SHREDDING
			return next, nil
		case protocol.EvsRepoState_EVS_REPO_DELETED:
			switch {
			case sameDeletion && !deletion.Now:
				return nil, nil
			case deletion.Now:
				next.State = protocol.EvsRepoState_EVS_REPO_SHREDDING
				return next, nil
			case evsRepoDeletedBefore(object, deletion):
				return deleted()
			}
			return nil, repoStateRefusal(object)
		}
		if sameDeletion {
			return nil, nil
		}
		return nil, repoStateRefusal(object)
	}
}

// restore's decision (§11.12's restore row) on the projection's newest RepoDelete, which the route has held to a
// projected RepoRestore of it: deleted under that deletion, or under an earlier one, to active at at, since the log
// takes a RepoDelete without now only once the deletion before it was restored; active done, the restore having landed;
// a repo past deleted 409 SHREDDING; keying REPO_KEYING; deleted under a later deletion STATEMENT_MISSING, since the
// projection trails repo/ and holds no restore of the deletion it shows.
func decideRestore(deletion *EvsRepoDeletionFacts, at time.Time) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		object := read.Object
		switch object.GetState() {
		case protocol.EvsRepoState_EVS_REPO_ACTIVE:
			return nil, nil
		case protocol.EvsRepoState_EVS_REPO_DELETED:
		default:
			return nil, repoStateRefusal(object)
		}
		if !evsRepoNamesDeletion(object, deletion.DeletionId) && !evsRepoDeletedBefore(object, deletion) {
			return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING, "no RepoRestore of the deletion repo/ shows")
		}
		next := cloneEvsRepoObject(object)
		next.State = protocol.EvsRepoState_EVS_REPO_ACTIVE
		next.DeletionId = nil
		next.StateSigner = nil
		next.StateMs = at.UnixMilli()
		return next, nil
	}
}

// The shred's start (§11.12's start row): deleted under deletionId to shredding{deletionId, at}, which restore can
// no longer undo; shredding or shredded under it done; any other state or deletion a stale job's, which writes
// nothing and refuses SHREDDING or the state's own refusal, so the caller ends without deleting.
func decideStartShred(deletionId sidecar.Id, at time.Time) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		object := read.Object
		if !evsRepoNamesDeletion(object, deletionId) {
			return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING, "repo/ shows another deletion")
		}
		switch object.GetState() {
		case protocol.EvsRepoState_EVS_REPO_SHREDDING, protocol.EvsRepoState_EVS_REPO_SHREDDED:
			return nil, nil
		case protocol.EvsRepoState_EVS_REPO_DELETED:
		default:
			return nil, repoStateRefusal(object)
		}
		next := cloneEvsRepoObject(object)
		next.State = protocol.EvsRepoState_EVS_REPO_SHREDDING
		next.StateSigner = nil
		next.StateMs = at.UnixMilli()
		return next, nil
	}
}

// The shred's last step (§11.12's phase 7): shredding under deletionId to the shredded tombstone; shredded under it
// done; any other a stale job's refusal.
func decideFinishShred(deletionId sidecar.Id, at time.Time) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		object := read.Object
		if !evsRepoNamesDeletion(object, deletionId) {
			return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING, "repo/ shows another deletion")
		}
		switch object.GetState() {
		case protocol.EvsRepoState_EVS_REPO_SHREDDED:
			return nil, nil
		case protocol.EvsRepoState_EVS_REPO_SHREDDING:
		default:
			return nil, repoStateRefusal(object)
		}
		next := cloneEvsRepoObject(object)
		next.State = protocol.EvsRepoState_EVS_REPO_SHREDDED
		next.StateMs = at.UnixMilli()
		return next, nil
	}
}
