//go:build !sidecar_http && !ios_extension

// repo/<repo> (§11.8's repo/ row, §11.12, D-EVS-11, D-EVS-19, evs-1): one repo's server-held record on its metadata
// cluster: its kind and owner, fixed at creation from the projection, its network (plan-EVSB-repo-network), its object
// format (§11.6), its sealed display name and its lifecycle state. evs writes it, and evs, gkm and taskworker reread
// it before they act (§10.6's checks row, §11.13's skip row), so the codec and the state machine live here, in the
// root, where each engine imports them.
//
// The state machine (§11.12's deletion rows), every transition one If-Match on repo/, the creation If-None-Match:
//
//	(none)    -> keying                         the create, PUT /evs/v1/repos/<id>
//	(none)    -> deleted{id, time, signer}      the create in a recovery, reseed on, of a repo whose RepoDelete stands
//	                                            unrestored inside the restore window (§19.10's groups row; QD-1062)
//	keying    -> active                         activate, once KF1's group has its first generation
//	active    -> deleted{id, time, signer}      DELETE with its projected RepoDelete
//	active    -> shredding{id, time}            DELETE with its projected RepoDelete{now}
//	deleted   -> active                         restore with a projected RepoRestore of its deletion id, or of a later one
//	deleted   -> deleted{id, time, signer}      DELETE with a later RepoDelete, the RepoRestore between the two never
//	                                            having reached repo/
//	deleted   -> shredding{id, time}            the 7-day start, or DELETE under a newer RepoDelete{now}
//	shredding -> shredded{id, time}             the shred's last step: a tombstone kept with place/
//
// and a migration's three (§11.12's Migration; D-EVS-77; owner decision 816), each naming its migration id:
//
//	(none)    -> arriving{migration}            the destination's PUT /evs/v1/repos/<id>?migration=
//	(none)    -> whole arriving{migration}      a fresh whole destination, closed to intake until bound
//	moved     -> arriving{migration'}           a move back up into a store that keeps the repo's tombstone (QD-1559)
//	arriving  -> moved{migration, mode}         a hidden copy given up before it opened, a whole or a merged one too: the
//	                                            mode of the store that keeps the repo
//	moved     -> merge arriving{migration'}     a merged copy made anew, once the one given up is gone, under the id that
//	                                            follows that one's (NextHostedMergeArrivalId)
//	arriving  -> active                         activate, once its group and history have landed and verified
//	active    -> moving{migration}              the source's cut-over (POST .../move {to: moving})
//	moving    -> active                         an abort back from the cut-over, under the same migration
//	moving    -> moved{migration, mode}         the completion, its destination's mode kept: the store's tombstone
//
// One step is not the machine's and evs never takes it: the end of a repo whose network is gone, from any open state to
// shredding (evs_repo_gone_network.go).
//
// Every state past active carries the deletion id of the RepoDelete that began it, the incarnation a shred job
// rereads, so a stale job of an earlier deletion deletes nothing. The repo id, kind, owner and network never change,
// and the format only rises, from 1 to 2. A parse is lenient about which state carries which deletion fields, since
// a reader acts on the state alone and a shred acts only on a matching deletion id, which a missing one never is; a
// transition is held to them.
//
// A host file's tag, as evs_repo_place.go's: it names BlobCluster. Package-level functions are safe for concurrent
// use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The family's prefix, on each repo's own metadata cluster.
const EvsRepoObjectKeyPrefix = "repo/"

// §11.8's bound on repo/'s bytes.
const EvsRepoObjectMaxByteCount = 4 * 1024

// The most refs repo/ names that came back without some of their content (evsservice/repo_lost.go).
const EvsRepoLostRefMaxCount = 64

// How many bytes of a previous witness ETag a cross-log arrival holds.
const EvsMergeWitnessEtagMaxByteCount = 256

// A whole arrival's pending witness registration binds its ref and immutable candidate hash.
const EvsWholeWitnessUpdateByteCount = len(Id{}) + sha256.Size

var (
	// No repo/ object: a placed repo whose create has not written it yet, or a key never created.
	ErrEvsRepoNotFound = errors.New("evs repo not found")
	// A repo/ object whose bytes break its shape: a fault that alarms, never a state to act on.
	ErrEvsRepoInvalid = errors.New("evs repo object invalid")
	// A next repo/ the state machine does not take from the prior one: the caller's bug, never written.
	ErrEvsRepoTransition = errors.New("evs repo transition refused")
)

// repo/<repo_id>.
func EvsRepoObjectKey(repoId Id) string {
	return EvsRepoObjectKeyPrefix + EvsKeyId(repoId)
}

// Whether the EVS object codec recognizes this kind. The authorization projection still gates feature repo creation.
func EvsRepoKindKnown(kind protocol.RepoKind) bool {
	return aclRepoKindKnown(kind)
}

// Whether kind binds an owner member (D-EVS-11): vault, mailbox and secret, and agents and agent (DESIGN-COMPUTE §20.4).
func EvsRepoKindOwnerBound(kind protocol.RepoKind) bool {
	return aclRepoKindOwnerBound(kind)
}

// repo/'s bytes held to their shape: its bound, a 16-byte repo id equal to the key's, a kind acl.proto has, a state
// EvsRepoState has, format 1 or 2, and ids of 16 bytes or none: the network (plan-EVSB-repo-network: absent reads as
// held), the owner, the deletion id and the deletion's signer.
func ParseEvsRepoObject(repoId Id, objectBytes []byte) (*protocol.EvsRepoObject, error) {
	if EvsRepoObjectMaxByteCount < len(objectBytes) {
		return nil, fmt.Errorf("%w: %d bytes", ErrEvsRepoInvalid, len(objectBytes))
	}
	object := &protocol.EvsRepoObject{}
	if err := proto.Unmarshal(objectBytes, object); err != nil {
		return nil, fmt.Errorf("%w: does not parse", ErrEvsRepoInvalid)
	}
	if !bytes.Equal(object.GetRepoId(), repoId.Bytes()) {
		return nil, fmt.Errorf("%w: another repo's id", ErrEvsRepoInvalid)
	}
	if !EvsRepoKindKnown(object.GetKind()) {
		return nil, fmt.Errorf("%w: kind %d", ErrEvsRepoInvalid, object.GetKind())
	}
	if object.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS && len(object.GetOwnerMemberId()) != 0 {
		return nil, fmt.Errorf("%w: a listeners repo with an owner", ErrEvsRepoInvalid)
	}
	if object.GetState() < protocol.EvsRepoState_EVS_REPO_KEYING || protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED < object.GetState() {
		return nil, fmt.Errorf("%w: state %d", ErrEvsRepoInvalid, object.GetState())
	}
	if object.GetFormat() != EvsRepoFormat1 && object.GetFormat() != EvsRepoFormat2 {
		return nil, fmt.Errorf("%w: format %d", ErrEvsRepoInvalid, object.GetFormat())
	}
	if EvsRepoLostRefMaxCount < len(object.GetLostRefIds()) ||
		slices.ContainsFunc(object.GetLostRefIds(), func(refId []byte) bool { return len(refId) != len(Id{}) }) {
		return nil, fmt.Errorf("%w: the refs that came back without content", ErrEvsRepoInvalid)
	}
	for _, field := range []struct {
		name  string
		value []byte
	}{
		{name: "network id", value: object.GetNetworkId()},
		{name: "owner", value: object.GetOwnerMemberId()},
		{name: "deletion id", value: object.GetDeletionId()},
		{name: "deletion's signer", value: object.GetStateSigner()},
		{name: "migration id", value: object.GetMigrationId()},
	} {
		if length := len(field.value); length != 0 && length != 16 {
			return nil, fmt.Errorf("%w: a %s of %d bytes", ErrEvsRepoInvalid, field.name, length)
		}
	}
	if object.GetMovedTo() < protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED || protocol.EvsStoreMode_EVS_STORE_ISLAND < object.GetMovedTo() {
		return nil, fmt.Errorf("%w: a destination mode %d", ErrEvsRepoInvalid, object.GetMovedTo())
	}
	state := object.GetState()
	if cut := object.GetMigrationSourceCut(); len(cut) != 0 &&
		(len(cut) != len(Id{}) || Id(cut) == (Id{}) ||
			(state != protocol.EvsRepoState_EVS_REPO_MOVING && state != protocol.EvsRepoState_EVS_REPO_MOVED)) {
		return nil, fmt.Errorf("%w: a protected source cut outside moving or moved", ErrEvsRepoInvalid)
	}
	if frees := object.GetMovedFrees(); frees != protocol.EvsMovedFrees_EVS_MOVED_FREES_UNSPECIFIED &&
		(state != protocol.EvsRepoState_EVS_REPO_MOVED || frees < 0 || protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE < frees) {
		return nil, fmt.Errorf("%w: frees %d in state %s", ErrEvsRepoInvalid, frees, state)
	}
	if receipt := object.GetMigrationActivationReceipt(); len(receipt) != 0 {
		opened := state == protocol.EvsRepoState_EVS_REPO_ACTIVE && len(receipt) == EvsMergeActivationReceiptByteCount
		// what it will be opened by, held from before the merge entry
		expected := EvsRepoMergeArrival(state) && len(receipt) == EvsMergeExpectationByteCount && bytes.HasPrefix(receipt, object.GetMigrationId())
		if !opened && !expected || Id(receipt[:len(Id{})]) == (Id{}) {
			return nil, fmt.Errorf("%w: an activation receipt outside an active repo or an arrival", ErrEvsRepoInvalid)
		}
	}
	updateSize := len(object.GetMigrationWitnessUpdate())
	if EvsRepoWholeArrival(state) {
		migrationId, err := IdFromBytes(object.GetMigrationId())
		awaitingSource := state == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING &&
			len(object.GetMigrationGroupForms()) == 0 &&
			object.GetMigrationWitnessRevision() == 0 && updateSize == 0
		if err != nil || migrationId == (Id{}) || len(object.GetMigrationSourceGenesis()) != 0 ||
			object.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED || len(object.GetDeletionId()) != 0 ||
			len(object.GetStateSigner()) != 0 || (!awaitingSource && !EvsRepoWholeSourceBound(object)) ||
			(updateSize != 0 && (state != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING ||
				updateSize != EvsWholeWitnessUpdateByteCount || object.GetMigrationWitnessRevision() == 0)) {
			return nil, fmt.Errorf("%w: an invalid whole arrival", ErrEvsRepoInvalid)
		}
	} else if object.GetMigrationWitnessRevision() != 0 || len(object.GetMigrationGroupForms()) != 0 {
		return nil, fmt.Errorf("%w: a witness registration revision outside a whole arrival", ErrEvsRepoInvalid)
	} else if EvsRepoMergeArrival(state) {
		migrationId, err := IdFromBytes(object.GetMigrationId())
		if len(object.GetMigrationSourceGenesis()) != sha256.Size || err != nil || migrationId == (Id{}) ||
			object.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED ||
			len(object.GetDeletionId()) != 0 || len(object.GetStateSigner()) != 0 {
			return nil, fmt.Errorf("%w: an invalid cross-log arrival", ErrEvsRepoInvalid)
		}
		const updatePrefixByteCount = len(Id{}) + sha256.Size
		if updateSize != 0 && (updateSize <= updatePrefixByteCount || updateSize > updatePrefixByteCount+EvsMergeWitnessEtagMaxByteCount) {
			return nil, fmt.Errorf("%w: an invalid cross-log witness update", ErrEvsRepoInvalid)
		}
	} else if len(object.GetMigrationSourceGenesis()) != 0 || updateSize != 0 {
		return nil, fmt.Errorf("%w: witness metadata outside a hidden arrival", ErrEvsRepoInvalid)
	}
	return object, nil
}

// Whether a repo is a hidden cross-log arrival, before or after closing it to replay.
func EvsRepoMergeArrival(state protocol.EvsRepoState) bool {
	return state == protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING || state == protocol.EvsRepoState_EVS_REPO_MERGE_SEALED
}

// Whether a whole move can hold unjudged history from one of the continuing log's earlier merges.
func EvsRepoWholeArrival(state protocol.EvsRepoState) bool {
	return state == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING || state == protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED
}

// Whether a whole arrival has bound the frozen source's form inventory and generation floor.
func EvsRepoWholeSourceBound(object *protocol.EvsRepoObject) bool {
	return EvsRepoWholeArrival(object.GetState()) && len(object.GetMigrationGroupForms()) == GkmWholeFormsInventoryByteCount
}

// Whether the store with this repo/ is the one the repo is in: it was activated there and hasn't moved away. A deleted
// repo is in it to its end.
func EvsRepoServed(object *protocol.EvsRepoObject) bool {
	switch object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsRepoState_EVS_REPO_DELETED,
		protocol.EvsRepoState_EVS_REPO_SHREDDING, protocol.EvsRepoState_EVS_REPO_SHREDDED:
		return true
	}
	return false
}

// Whether migration replay may still write history in this repo.
func EvsRepoOpenArrival(object *protocol.EvsRepoObject) bool {
	state := object.GetState()
	return state == protocol.EvsRepoState_EVS_REPO_ARRIVING || state == protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING ||
		state == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING && EvsRepoWholeSourceBound(object)
}

// repo/'s bytes for object, deterministic, held to ParseEvsRepoObject's shape.
func MarshalEvsRepoObject(object *protocol.EvsRepoObject) ([]byte, error) {
	objectBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(object)
	if err != nil {
		return nil, err
	}
	repoId, err := IdFromBytes(object.GetRepoId())
	if err != nil {
		return nil, fmt.Errorf("%w: a repo id of %d bytes", ErrEvsRepoInvalid, len(object.GetRepoId()))
	}
	if _, err := ParseEvsRepoObject(repoId, objectBytes); err != nil {
		return nil, err
	}
	return objectBytes, nil
}

// Whether next is a write the state machine takes over prior (see the file header): the same repo id, kind, owner
// and network; a format that does not fall; and a state change on its edges, each state past active naming its
// deletion id, a deleted one its signer too, keying and active naming none. Equal states are a write that changes
// no state (a format rising), which keeps the deletion fields, but for a deleted repo a later deletion took again.
func CheckEvsRepoTransition(prior *protocol.EvsRepoObject, next *protocol.EvsRepoObject) error {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrEvsRepoTransition, fmt.Sprintf(format, args...))
	}
	if !bytes.Equal(prior.GetRepoId(), next.GetRepoId()) || prior.GetKind() != next.GetKind() ||
		!bytes.Equal(prior.GetOwnerMemberId(), next.GetOwnerMemberId()) || !bytes.Equal(prior.GetNetworkId(), next.GetNetworkId()) {
		return refuse("the repo id, kind, owner and network never change")
	}
	if next.GetFormat() < prior.GetFormat() {
		return refuse("format %d after %d", next.GetFormat(), prior.GetFormat())
	}
	from, to := prior.GetState(), next.GetState()
	mergeActivation := from == protocol.EvsRepoState_EVS_REPO_MERGE_SEALED && to == protocol.EvsRepoState_EVS_REPO_ACTIVE
	bindWholeSource := from == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING && from == to &&
		!EvsRepoWholeSourceBound(prior) && EvsRepoWholeSourceBound(next)
	// a protected arrival that is given up leaves nothing of what it had bound, a pending registration neither
	protectedTakenBack := (EvsRepoWholeArrival(from) || EvsRepoMergeArrival(from)) && to == protocol.EvsRepoState_EVS_REPO_MOVED
	if protectedTakenBack {
		if next.GetMovedGkmFloor() != 0 {
			return refuse("a protected arrival given up with a generation floor")
		}
	} else if prior.GetMovedGkmFloor() != next.GetMovedGkmFloor() &&
		((!mergeActivation && !bindWholeSource) || next.GetMovedGkmFloor() < prior.GetMovedGkmFloor()) {
		return refuse("a change of the moved generation floor")
	}
	deletionFields := func() error {
		switch to {
		case protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_ACTIVE:
			if len(next.GetDeletionId()) != 0 || len(next.GetStateSigner()) != 0 {
				return refuse("%s naming a deletion", to)
			}
			if len(next.GetMigrationId()) != 0 || next.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED {
				return refuse("%s naming a migration", to)
			}
		case protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsRepoState_EVS_REPO_MOVED,
			protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED,
			protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED:
			if len(next.GetDeletionId()) != 0 || len(next.GetStateSigner()) != 0 {
				return refuse("%s naming a deletion", to)
			}
			if len(next.GetMigrationId()) != 16 {
				return refuse("%s naming no migration", to)
			}
			if (to == protocol.EvsRepoState_EVS_REPO_MOVED) != (next.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED) {
				return refuse("%s with destination mode %s", to, next.GetMovedTo())
			}
		case protocol.EvsRepoState_EVS_REPO_DELETED:
			if len(next.GetDeletionId()) != 16 || len(next.GetStateSigner()) != 16 {
				return refuse("deleted naming no deletion or signer")
			}
		default:
			if len(next.GetDeletionId()) != 16 {
				return refuse("%s naming no deletion", to)
			}
		}
		return nil
	}
	// a deleted repo under a later deletion: its StateMs is each RepoDelete's own entry time, so one only ever follows
	isDeletedAgain := from == protocol.EvsRepoState_EVS_REPO_DELETED && from == to &&
		!bytes.Equal(prior.GetDeletionId(), next.GetDeletionId()) && prior.GetStateMs() < next.GetStateMs()
	if isDeletedAgain {
		if err := deletionFields(); err != nil {
			return err
		}
	}
	if from == to {
		if !isDeletedAgain && (!bytes.Equal(prior.GetDeletionId(), next.GetDeletionId()) || prior.GetStateMs() != next.GetStateMs()) ||
			!bytes.Equal(prior.GetMigrationId(), next.GetMigrationId()) || prior.GetMovedTo() != next.GetMovedTo() ||
			!bytes.Equal(prior.GetMigrationSourceGenesis(), next.GetMigrationSourceGenesis()) ||
			!bytes.Equal(prior.GetMigrationActivationReceipt(), next.GetMigrationActivationReceipt()) &&
				(from != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING || len(next.GetMigrationActivationReceipt()) == 0) ||
			!bytes.Equal(prior.GetMigrationSourceCut(), next.GetMigrationSourceCut()) {
			return refuse("a write in %s changing its deletion or migration", to)
		}
		if prior.GetMovedFrees() != next.GetMovedFrees() && next.GetMovedFrees() == protocol.EvsMovedFrees_EVS_MOVED_FREES_UNSPECIFIED {
			return refuse("a moved repo whose frees began and then did not")
		}
		heldUpdate, nextUpdate := prior.GetMigrationWitnessUpdate(), next.GetMigrationWitnessUpdate()
		if len(heldUpdate) != 0 && len(nextUpdate) != 0 && !bytes.Equal(heldUpdate, nextUpdate) {
			return refuse("an unsettled witness update")
		}
		if EvsRepoWholeArrival(from) {
			if bindWholeSource {
				if next.GetMigrationWitnessRevision() != 0 || len(nextUpdate) != 0 {
					return refuse("a witness update during initial whole source binding")
				}
			} else if !bytes.Equal(prior.GetMigrationGroupForms(), next.GetMigrationGroupForms()) {
				return refuse("a changed whole source form inventory")
			}
			revision := prior.GetMigrationWitnessRevision()
			if len(heldUpdate) == 0 && len(nextUpdate) != 0 {
				revision++
				if revision == 0 {
					return refuse("a wrapped witness registration revision")
				}
			}
			if next.GetMigrationWitnessRevision() != revision {
				return refuse("another witness registration revision")
			}
		}
		return nil
	}
	if !protectedTakenBack && len(prior.GetMigrationWitnessUpdate()) != 0 || len(next.GetMigrationWitnessUpdate()) != 0 {
		return refuse("a state change during a witness update")
	}
	receipt := next.GetMigrationActivationReceipt()
	mergeSeal := from == protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING && to == protocol.EvsRepoState_EVS_REPO_MERGE_SEALED
	switch {
	case mergeActivation:
		if len(receipt) != EvsMergeActivationReceiptByteCount || !bytes.HasPrefix(receipt, prior.GetMigrationId()) ||
			!bytes.HasPrefix(receipt, prior.GetMigrationActivationReceipt()) {
			return refuse("an invalid activation receipt")
		}
	case mergeSeal && !bytes.Equal(receipt, prior.GetMigrationActivationReceipt()), !mergeSeal && len(receipt) != 0:
		return refuse("an invalid activation receipt")
	}
	if err := deletionFields(); err != nil {
		return err
	}
	switch {
	case from == protocol.EvsRepoState_EVS_REPO_KEYING && to == protocol.EvsRepoState_EVS_REPO_ACTIVE:
	case from == protocol.EvsRepoState_EVS_REPO_ACTIVE && to == protocol.EvsRepoState_EVS_REPO_DELETED:
	case from == protocol.EvsRepoState_EVS_REPO_ACTIVE && to == protocol.EvsRepoState_EVS_REPO_SHREDDING:
	case from == protocol.EvsRepoState_EVS_REPO_DELETED && to == protocol.EvsRepoState_EVS_REPO_ACTIVE:
	case from == protocol.EvsRepoState_EVS_REPO_DELETED && to == protocol.EvsRepoState_EVS_REPO_SHREDDING:
	case from == protocol.EvsRepoState_EVS_REPO_SHREDDING && to == protocol.EvsRepoState_EVS_REPO_SHREDDED:
		if !bytes.Equal(prior.GetDeletionId(), next.GetDeletionId()) {
			return refuse("a shred finishing another deletion")
		}
	case from == protocol.EvsRepoState_EVS_REPO_ARRIVING && to == protocol.EvsRepoState_EVS_REPO_ACTIVE:
	case from == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING && to == protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED:
		if !EvsRepoWholeSourceBound(prior) || !bytes.Equal(prior.GetMigrationId(), next.GetMigrationId()) ||
			!bytes.Equal(prior.GetMigrationGroupForms(), next.GetMigrationGroupForms()) ||
			prior.GetMigrationWitnessRevision() != next.GetMigrationWitnessRevision() {
			return refuse("a seal naming another whole arrival or registration")
		}
	case from == protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED && to == protocol.EvsRepoState_EVS_REPO_ACTIVE:
		if !EvsRepoWholeSourceBound(prior) || next.GetMigrationWitnessRevision() != 0 || len(next.GetMigrationGroupForms()) != 0 {
			return refuse("an active repo carrying a whole-arrival revision")
		}
	case from == protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING && to == protocol.EvsRepoState_EVS_REPO_MERGE_SEALED:
		if !bytes.Equal(prior.GetMigrationId(), next.GetMigrationId()) ||
			!bytes.Equal(prior.GetMigrationSourceGenesis(), next.GetMigrationSourceGenesis()) {
			return refuse("a seal naming another cross-log arrival")
		}
	case from == protocol.EvsRepoState_EVS_REPO_MERGE_SEALED && to == protocol.EvsRepoState_EVS_REPO_ACTIVE:
		if next.GetMovedGkmFloor() == 0 {
			return refuse("a merged repo with no carried generation")
		}
	case from == protocol.EvsRepoState_EVS_REPO_ACTIVE && to == protocol.EvsRepoState_EVS_REPO_MOVING:
	case from == protocol.EvsRepoState_EVS_REPO_MOVING && to == protocol.EvsRepoState_EVS_REPO_ACTIVE:
	case from == protocol.EvsRepoState_EVS_REPO_MOVING && to == protocol.EvsRepoState_EVS_REPO_MOVED:
		if !bytes.Equal(prior.GetMigrationId(), next.GetMigrationId()) {
			return refuse("a cut completing another migration")
		}
		if !bytes.Equal(prior.GetMigrationSourceCut(), next.GetMigrationSourceCut()) {
			return refuse("a completion of another source cut")
		}
	case (from == protocol.EvsRepoState_EVS_REPO_ARRIVING || EvsRepoWholeArrival(from) || EvsRepoMergeArrival(from)) && to == protocol.EvsRepoState_EVS_REPO_MOVED:
		// a hidden copy that never opened is given up: it isn't whole, so nothing arrives in what is left of it
		if !bytes.Equal(prior.GetMigrationId(), next.GetMigrationId()) {
			return refuse("an arrival given up by another migration")
		}
		if next.GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN || len(next.GetMigrationSourceCut()) != 0 {
			return refuse("an arrival given up without its frees")
		}
		if len(next.GetMigrationSourceGenesis()) != 0 {
			return refuse("an arrival given up naming its source")
		}
	case from == protocol.EvsRepoState_EVS_REPO_MOVED &&
		(to == protocol.EvsRepoState_EVS_REPO_ARRIVING || to == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING || to == protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING):
		if bytes.Equal(prior.GetMigrationId(), next.GetMigrationId()) {
			return refuse("a move back up under the migration that moved it")
		}
		if prior.GetMovedFrees() == protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN {
			return refuse("a move back up while the frees delete the repo's history")
		}
		if to == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING && prior.GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE {
			return refuse("a whole arrival where the repo's history still stands")
		}
		if to == protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
			givenUpId, err := IdFromBytes(prior.GetMigrationId())
			if err != nil || prior.GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE ||
				!bytes.Equal(next.GetMigrationId(), NextHostedMergeArrivalId(givenUpId).Bytes()) {
				return refuse("a cross-log arrival that doesn't follow a copy of the same move, given up and gone")
			}
		}
	default:
		return refuse("%s to %s", from, to)
	}
	return nil
}

// repo/ as one cluster read finds it, with the ETag a transition's If-Match names. ErrEvsRepoNotFound for a 404,
// ErrEvsRepoInvalid for bytes that break its shape.
func ReadEvsRepoObject(ctx context.Context, cluster BlobCluster, repoId Id) (*protocol.EvsRepoObject, string, error) {
	object, err := cluster.Get(ctx, EvsRepoObjectKey(repoId))
	if errors.Is(err, ErrBlobNotFound) {
		return nil, "", ErrEvsRepoNotFound
	}
	if err != nil {
		return nil, "", err
	}
	defer object.Body.Close()
	objectBytes, err := io.ReadAll(io.LimitReader(object.Body, EvsRepoObjectMaxByteCount+1))
	if err != nil {
		return nil, "", err
	}
	parsed, err := ParseEvsRepoObject(repoId, objectBytes)
	if err != nil {
		return nil, "", err
	}
	return parsed, object.Etag, nil
}
