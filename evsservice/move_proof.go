// POST /evs/v1/repos/<id>/move/proof (owner decision 1593; the storage's way home): what the mover of a repo to a store
// of the network's own has read back from that store's disk, run by run of the repo's keys (sidecar's EvsMoveProofFold).
// This store folds the same run of its own, and only a run that is the same moves repo/'s move_proof on. A completion to
// a store of the network's own (move.go) is refused until move_proof is whole, so that no fault of a device's frees the
// only other copy: nothing of the repo is deleted here before.
//
//	differs   the mover's rows are others: nothing changes, and the mover compares the repo again, copies what is
//	          missing and proves from the run it stopped at
//	again     a run that is proven already is answered with how far the repo is
//	reset     a repo that is active again has proven nothing: its next move starts anew
//
// Admin, on a repo that is moving under the migration, to which nobody pushes. What the collection and the purge take
// meanwhile no version names, or none any more: the mover names such keys beside the run (unnamed), and a run is the same
// whether this store still has them or not. No object is read: a run is LISTs and its refs' heads.

package evsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

const evsMoveProofRouteTemplate = "POST /evs/v1/repos/{repo_id}/move/proof"

// Two keys, a digest and the unnamed keys, each at most some 200 bytes.
const evsMoveProofRequestMaxByteCount = 1 << 20

// The families whose stored objects are rows, in their keys' order after head/.
func evsMoveProofFamilies() []evsListFamily {
	families := []evsListFamily{}
	for _, family := range evsListFamilies {
		if !family.statements {
			families = append(families, family)
		}
	}
	return families
}

// See the file header.
func (self *EvsEngine) serveMoveProof(request *EvsRequest) {
	body := &protocol.EvsMoveProofRequest{}
	if !request.ReadMessage(body, evsMoveProofRequestMaxByteCount) {
		return
	}
	migrationId, err := sidecar.IdFromBytes(body.GetMigrationId())
	if err != nil || migrationId == (sidecar.Id{}) || len(body.GetSha256()) != sha256.Size ||
		sidecar.EvsMoveProofUnnamedMaxCount < len(body.GetUnnamed()) ||
		body.GetThrough() != "" && body.GetThrough() <= body.GetAfter() ||
		!evsMoveProofKey(body.GetAfter()) || !evsMoveProofKey(body.GetThrough()) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	unnamed := map[string]bool{}
	for _, key := range body.GetUnnamed() {
		if !sidecar.EvsMoveProofMayLack(key) {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		unnamed[key] = true
	}
	read, err := self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	if !self.answerTransition(request, err) {
		return
	}
	proof, err := evsMoveProofOf(read.Object, migrationId)
	if !self.answerTransition(request, err) {
		return
	}
	if proof.GetWhole() || proof.GetThrough() != body.GetAfter() {
		request.Reply(&protocol.EvsMoveProofReply{Through: proof.GetThrough(), Whole: proof.GetWhole()})
		return
	}
	fold := sidecar.NewEvsMoveProofFold(request.RepoId, migrationId, body.GetAfter())
	more, err := self.foldMoveProof(request.Ctx, request.Cluster, request.RepoId, body.GetAfter(), body.GetThrough(), unnamed, fold)
	if err != nil {
		request.Unavailable(nil)
		return
	}
	digest := fold.Digest()
	if more || fold.Count() != body.GetObjectCount() || !bytes.Equal(digest[:], body.GetSha256()) {
		self.log.Warningf("[evs] repo %s: what its mover read back differs from what this store holds: %d rows to %d", sidecar.EvsKeyId(request.RepoId), body.GetObjectCount(), fold.Count())
		request.Reply(&protocol.EvsMoveProofReply{Through: proof.GetThrough(), Differs: true})
		return
	}
	next := &protocol.EvsMoveProof{MigrationId: migrationId.Bytes(), Through: body.GetThrough(), Whole: body.GetThrough() == ""}
	read, err = transitionRepo(request.Ctx, request.Cluster, self.repos, request.RepoId, self.settings.RepoTransitionRetryCount,
		self.p0Class(request.Cluster, sidecar.WriteP0KindLifecycle), decideMoveProof(migrationId, read.Object.GetStateMs(), body.GetAfter(), next))
	if !self.answerTransition(request, err) {
		return
	}
	held := read.Object.GetMoveProof()
	request.Reply(&protocol.EvsMoveProofReply{Through: held.GetThrough(), Whole: held.GetWhole()})
}

// Whether key is empty or one of the fold's rows'.
func evsMoveProofKey(key string) bool {
	if key == "" {
		return true
	}
	if ref, ok := strings.CutPrefix(key, sidecar.EvsMoveProofHeadPrefix); ok {
		_, err := parseEvsHexId(ref)
		return err == nil
	}
	_, _, ok := parseObjectsAfter(key)
	return ok && sidecar.EvsMoveProofHasRow(key)
}

// What repo/ says is proven under migrationId, never nil; the refusal of a repo that isn't moving under it, and of a
// merge's source, whose release its own cut protects.
func evsMoveProofOf(object *protocol.EvsRepoObject, migrationId sidecar.Id) (*protocol.EvsMoveProof, error) {
	switch {
	case object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING:
		if refusal := repoStateRefusal(object); refusal != nil {
			return nil, refusal
		}
		return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "a proof with no cut-over")
	case !bytes.Equal(object.GetMigrationId(), migrationId.Bytes()) || len(object.GetMigrationSourceCut()) != 0:
		return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "repo/ moving under another migration")
	}
	if proof := object.GetMoveProof(); proof != nil && bytes.Equal(proof.GetMigrationId(), migrationId.Bytes()) {
		return proof, nil
	}
	return &protocol.EvsMoveProof{MigrationId: migrationId.Bytes()}, nil
}

// Moves the proof on from after to next; nothing where another try did already. The rows were read in the cut of stateMs:
// where the repo was opened and cut again since, under the same migration too, they prove nothing of what it holds now.
func decideMoveProof(migrationId sidecar.Id, stateMs int64, after string, next *protocol.EvsMoveProof) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		proof, err := evsMoveProofOf(read.Object, migrationId)
		if err != nil {
			return nil, err
		}
		if read.Object.GetStateMs() != stateMs {
			return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "a proof of an earlier cut")
		}
		if proof.GetWhole() || proof.GetThrough() != after {
			return nil, nil
		}
		object := cloneEvsRepoObject(read.Object)
		object.MoveProof = next
		return object, nil
	}
}

// Refuses the completion of a move to a store of the network's own that its mover hasn't proven whole.
func evsMoveProven(object *protocol.EvsRepoObject, migrationId sidecar.Id, movedTo protocol.EvsStoreMode) error {
	if movedTo == protocol.EvsStoreMode_EVS_STORE_HOSTED || len(object.GetMigrationSourceCut()) != 0 {
		return nil
	}
	if proof := object.GetMoveProof(); proof.GetWhole() && bytes.Equal(proof.GetMigrationId(), migrationId.Bytes()) {
		return nil
	}
	return newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "a completion that nothing proves")
}

// Folds repoId's rows after after through through, "" for its end, without those in unnamed. more says that there are
// more than a run has.
func (self *EvsEngine) foldMoveProof(
	ctx context.Context,
	cluster sidecar.BlobCluster,
	repoId sidecar.Id,
	after string,
	through string,
	unnamed map[string]bool,
	fold *sidecar.EvsMoveProofFold,
) (more bool, err error) {
	left := uint64(sidecar.EvsMoveProofRunCount)
	list := func(ctx context.Context, cluster sidecar.BlobCluster, prefix string, startAfter string, take func(info *sidecar.BlobInfo) (ends bool, err error)) (bool, error) {
		for {
			infos, more, err := cluster.List(ctx, prefix, startAfter, self.settings.ObjectListMaxCount)
			if err != nil {
				return false, err
			}
			for _, info := range infos {
				if ends, err := take(info); ends || err != nil {
					return ends, err
				}
			}
			if !more || len(infos) == 0 {
				return false, nil
			}
			startAfter = infos[len(infos)-1].Key
		}
	}
	past := func(key string) bool { return through != "" && through < key }
	full := false
	if after == "" || strings.HasPrefix(after, sidecar.EvsMoveProofHeadPrefix) {
		prefix, startAfter := HeadRepoPrefix(repoId), ""
		if ref, ok := strings.CutPrefix(after, sidecar.EvsMoveProofHeadPrefix); ok {
			startAfter = prefix + ref
		}
		ends, err := list(ctx, cluster, prefix, startAfter, func(info *sidecar.BlobInfo) (bool, error) {
			refId, err := parseEvsHexId(strings.TrimPrefix(info.Key, prefix))
			if err != nil {
				// a key of the prefix that names no ref's head
				return false, nil
			}
			if past(sidecar.EvsMoveProofRefKey(refId)) {
				return true, nil
			}
			stored, err := self.heads.ReadCluster(ctx, cluster, repoId, refId)
			if err != nil {
				return false, err
			}
			if stored.Absent() || !evsHeadExists(stored.Head) {
				return false, nil
			}
			if left <= fold.Count() {
				full = true
				return true, nil
			}
			chain, err := sidecar.EvsChainFromBytes(stored.Head.GetChain())
			if err != nil {
				return false, err
			}
			fold.AddRef(refId, stored.Version(), chain)
			return false, nil
		})
		if ends || err != nil {
			return full, err
		}
	}
	for _, family := range evsMoveProofFamilies() {
		if after != "" && family.name+"0" <= after {
			// "0" is the byte after "/": the whole family is before after
			continue
		}
		familyCluster := cluster
		if family.segments {
			if familyCluster, err = self.blobs.SegmentCluster(); err != nil {
				return false, err
			}
		}
		startAfter := ""
		if rest, ok := strings.CutPrefix(after, family.name+"/"); ok {
			startAfter = family.stored(repoId, rest)
		}
		ends, err := list(ctx, familyCluster, family.storedPrefix(repoId), startAfter, func(info *sidecar.BlobInfo) (bool, error) {
			key, ok := family.logical(repoId, info.Key)
			if !ok || unnamed[key] {
				return ok && past(key), nil
			}
			if past(key) {
				return true, nil
			}
			if left <= fold.Count() {
				full = true
				return true, nil
			}
			fold.AddObject(key, uint64(info.ByteCount))
			return false, nil
		})
		if ends || err != nil {
			return full, err
		}
	}
	return false, nil
}
