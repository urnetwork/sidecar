package evsservice

import (
	"bytes"
	"crypto/sha256"
	"hash"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Commits to the exact canonical boundary bytes authorized before opening the repo.
func newMergeWitnessFold(repoId sidecar.Id) hash.Hash {
	fold := sha256.New()
	fold.Write([]byte("urnetwork/evs-merge-activation-witnesses/v1\x00"))
	fold.Write(repoId.Bytes())
	return fold
}

// Includes one signed canonical marker at its ref's position in the ordered fold.
func addMergeWitness(fold hash.Hash, refId sidecar.Id, raw []byte) {
	addMergeWitnessDigest(fold, refId, sha256.Sum256(raw))
}

// addMergeWitness of the marker with that digest.
func addMergeWitnessDigest(fold hash.Hash, refId sidecar.Id, digest [sha256.Size]byte) {
	fold.Write(refId.Bytes())
	fold.Write(digest[:])
}

// A receipt is usable while its original signed GroupForm, carried ladder and each witnessed ref are present.
func (self *EvsEngine) replyActiveMerge(request *EvsRequest, repo *protocol.EvsRepoObject, migration sidecar.Id, expected []byte) {
	if !sameMergeActivation(repo, migration.Bytes(), expected) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
		return
	}
	retained, err := self.checkRetainedMergeReceipt(request, repo, migration, expected)
	if !self.answerTransition(request, err) {
		return
	}
	if !retained {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
		return
	}
	current, err := self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	if !self.answerTransition(request, err) {
		return
	}
	if !bytes.Equal(repo.GetMigrationActivationReceipt(), current.Object.GetMigrationActivationReceipt()) ||
		current.Object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
		return
	}
	if request.Http.URL.Query().Get("expect") == sidecar.EvsMergeActivationHeld {
		// the device that asked knows neither the arrival nor its digest
		request.Reply(&protocol.EvsRepoObject{
			RepoId: request.RepoId.Bytes(), State: protocol.EvsRepoState_EVS_REPO_ACTIVE,
			MigrationActivationReceipt: append(migration.Bytes(), expected...),
		})
		return
	}
	request.Reply(nil)
}

// Reconstructs the activation proof. Later ref or group writes may extend that proof.
func (self *EvsEngine) checkRetainedMergeReceipt(request *EvsRequest, repo *protocol.EvsRepoObject, migration sidecar.Id, expected []byte) (bool, error) {
	const genesisOffset = len(sidecar.Id{}) + sha256.Size
	const groupOffset = genesisOffset + sha256.Size
	const witnessesOffset = groupOffset + sha256.Size
	receipt := repo.GetMigrationActivationReceipt()
	genesis := [sha256.Size]byte(receipt[genesisOffset:groupOffset])
	groupHash := [sha256.Size]byte(receipt[groupOffset:witnessesOffset])
	form, err := self.activatedGroupForm(request, groupHash)
	if err != nil || form == nil {
		return false, err
	}
	if floor, err := self.checkMovedGenerationLadder(request, form); err != nil || floor == 0 || floor != repo.GetMovedGkmFloor() {
		return false, err
	}
	refs := sidecar.NewEvsMigrationRefsFold(request.RepoId)
	witnesses := newMergeWitnessFold(request.RepoId)
	if ok, err := self.foldRetainedMergeWitnesses(request, migration, genesis, refs, witnesses); err != nil || !ok {
		return false, err
	}
	digest := sidecar.EvsMergeActivationDigest(request.RepoId, migration, genesis, refs.Digest(), groupHash)
	return bytes.Equal(digest[:], expected) && bytes.Equal(witnesses.Sum(nil), receipt[witnessesOffset:]), nil
}

// The form the activation was proved over, nil where the repo holds it no more. A merge forms its group once, and again
// for each key turn it follows, so it is among the repo's first; a holder's later re-forms come after it.
func (self *EvsEngine) activatedGroupForm(request *EvsRequest, groupHash [sha256.Size]byte) (*protocol.GroupForm, error) {
	for seq := uint64(1); seq != 0; seq++ {
		key := evsGkmFormPrefix(request.RepoId) + keyNumber(seq)
		form, signed, err := evsReadGroupForm(request.Ctx, request.Cluster, request.RepoId, key, self.settings.GenerationRecordMaxByteCount)
		if err != nil || form == nil {
			return nil, err
		}
		if sha256.Sum256(signed) == groupHash {
			return form, nil
		}
	}
	return nil, nil
}

// Visits only canonical boundary records, holding one LIST page and one witness at a time.
func (self *EvsEngine) foldRetainedMergeWitnesses(request *EvsRequest, migration sidecar.Id, genesis [sha256.Size]byte, refs *sidecar.EvsMigrationRefsFold, witnesses hash.Hash) (bool, error) {
	prefix := reseedKeyPrefix + sidecar.EvsKeyId(request.RepoId) + "/"
	for after := ""; ; {
		infos, more, err := request.Cluster.List(request.Ctx, prefix, after, self.settings.ObjectListPageCount)
		if err != nil {
			return false, err
		}
		for _, info := range infos {
			suffix, within := strings.CutPrefix(info.Key, prefix)
			refId, err := parseEvsHexId(suffix)
			if err != nil || !within || info.Key <= after {
				return false, ErrEvsStatementMismatch
			}
			after = info.Key
			digest, moved, err := self.retainedMergeWitness(request, info.Key)
			if err != nil {
				return false, err
			}
			if moved == nil || !bytes.Equal(moved.GetMigrationId(), migration.Bytes()) {
				continue
			}
			if !bytes.Equal(moved.GetRefId(), refId.Bytes()) || !bytes.Equal(moved.GetRepoId(), request.RepoId.Bytes()) ||
				!bytes.Equal(moved.GetSourceGenesisSha256(), genesis[:]) || moved.GetVersion() == 0 {
				return false, nil
			}
			boundary, err := sidecar.EvsChainFromBytes(moved.GetChain())
			if err != nil {
				return false, err
			}
			head, err := self.heads.ReadCluster(request.Ctx, request.Cluster, request.RepoId, refId)
			if err != nil || head.Absent() {
				return false, err
			}
			chain, err := self.migrationWitnessChain(request, head, refId, moved.GetVersion())
			if err != nil || chain == nil || *chain != boundary {
				return false, err
			}
			refs.Add(refId, moved.GetVersion(), boundary)
			addMergeWitnessDigest(witnesses, refId, digest)
		}
		if !more {
			return true, nil
		}
		if len(infos) == 0 {
			return false, ErrEvsStatementMismatch
		}
	}
}

// Decodes a canonical marker for inclusion in the activated receipt, with the digest the activation took of it: its own,
// or the first marker's where another repo admin signed the same boundary again since (migrate_moved_again.go). Only the
// final digest trusts its bytes.
func (self *EvsEngine) retainedMergeWitness(request *EvsRequest, key string) ([sha256.Size]byte, *protocol.EvsMoved, error) {
	object, err := request.Cluster.Get(request.Ctx, key)
	if err != nil {
		return [sha256.Size]byte{}, nil, err
	}
	defer object.Body.Close()
	raw, err := readAllLimited(object, int64(self.settings.ReseedStatementMaxByteCount))
	if err != nil {
		return [sha256.Size]byte{}, nil, err
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(raw, signed); err != nil {
		return [sha256.Size]byte{}, nil, err
	}
	if signed.GetType() != uint32(bridge.SignedType_SIGNED_EVS_MOVED) {
		return [sha256.Size]byte{}, nil, nil
	}
	moved := &protocol.EvsMoved{}
	if err := proto.Unmarshal(signed.GetBody(), moved); err != nil {
		return [sha256.Size]byte{}, nil, err
	}
	digest, err := firstMovedDigest(object.Metadata, raw)
	return digest, moved, err
}
