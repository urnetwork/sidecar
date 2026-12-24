//go:build !sidecar_http && !ios_extension

// The one step of a repo's lifecycle that is not the state machine's (evs_repo_state.go; §11.12, §11.13.1's delete
// row): the end of a repo whose network is gone. A person who deletes their account deletes all of it, with no restore
// window, and a repo that a create, a move or a merge left open has nobody left who could finish or abort it. The
// machine gives such a repo no way to shredding, so what had arrived would stay for ever.
//
// It is a function of its own, not an edge of CheckEvsRepoTransition, because that is what evs holds every write to:
// for a network that exists evs refuses this step as it always did, whoever asks. The step
//
//   - names no signer, since nobody of the network signs any more, and one deletion id, derived from the network's id
//     (EvsGoneNetworkDeletionId), which no RepoDelete carries, so a repo/ shows that it ended this way
//   - takes only a repo/ that names the network
//   - ends every migration field with the state they belong to
//
// Nothing here can tell whether the network is gone. The caller holds the rows that say so, reads them before each repo
// and issues the write If-Match on the repo/ it decided on: server's sidecarrestore, from a recorded deletion
// (deleted_network_storage.go), is the only one. evs.shred then runs as for any deletion, a preservation hold included.

package sidecar

import (
	"crypto/sha256"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The prefix of the deletion id's hash.
const evsGoneNetworkDeletionLabel = "UR deleted network"

// The deletion every repo of a gone network is shredded under: the first 16 bytes of SHA-256("UR deleted network" ||
// network_id). A network id is never used again, so it names one deletion, the same on every run.
func EvsGoneNetworkDeletionId(networkId Id) Id {
	sum := sha256.Sum256(append([]byte(evsGoneNetworkDeletionLabel), networkId[:]...))
	return Id(sum[:len(Id{})])
}

// The repo/ that prior, a repo of networkId, becomes once that network is gone: shredding at at under
// EvsGoneNetworkDeletionId. From keying, arriving, active, moving, deleted and a merge's and a whole move's arrivals,
// before and after their seal. ErrEvsRepoTransition for a repo that is shredding, shredded or moved away, and for one
// that names another network or none.
func EvsRepoShreddingOfGoneNetwork(prior *protocol.EvsRepoObject, networkId Id, at time.Time) (*protocol.EvsRepoObject, error) {
	if networkId == (Id{}) || len(prior.GetNetworkId()) != len(Id{}) || Id(prior.GetNetworkId()) != networkId {
		return nil, fmt.Errorf("%w: not a repo of the gone network", ErrEvsRepoTransition)
	}
	switch prior.GetState() {
	case protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsRepoState_EVS_REPO_DELETED,
		protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_MOVING,
		protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED,
		protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED:
	default:
		return nil, fmt.Errorf("%w: %s of a gone network to shredding", ErrEvsRepoTransition, prior.GetState())
	}
	next := proto.Clone(prior).(*protocol.EvsRepoObject)
	next.State = protocol.EvsRepoState_EVS_REPO_SHREDDING
	next.StateMs = at.UnixMilli()
	next.DeletionId = EvsGoneNetworkDeletionId(networkId).Bytes()
	next.StateSigner = nil
	next.MigrationId = nil
	next.MovedTo = protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED
	next.MigrationSourceGenesis = nil
	next.MigrationSourceCut = nil
	next.MigrationWitnessUpdate = nil
	next.MigrationWitnessRevision = 0
	next.MigrationGroupForms = nil
	next.MigrationActivationReceipt = nil
	return next, nil
}
