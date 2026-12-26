// What a move brought into a repo, held against the merge entry of the log (§7.9's HostedMergeRepo; decision 1439).
//
// A device that gives its store over signs each ref's boundary (evs_moved_statement.go) and the form that carries the keys
// (gkm_reform.go). A log keeps the pins of both for two bases, and the device may be removed, sold or lost later. What it
// brought in stays the person's. So the entry, which the log keeps for the network's life, says per repo what that was, and
// it was signed when the hidden copy was compared and filed, before any of it could be opened:
//
//	refs   refs_sha256, the RFC 9162 root (evs_merkle.go) over the refs that have a history, in ref_id order. A leaf is the
//	       repo, the ref and its moved head {version, chain}. Each EvsMoved carries its own ref's proof, so a reader holds one
//	       ref against the entry with what came with its head and asks for nothing more
//	keys   group_form_sha256, over the Signed GroupForm as it stands
//	judge  a boundary or form counts by the entry of the store that it names, where its signer is the device that gave that
//	       store over, for that very move, and where the entry names this repo with this content. Whether the device is still
//	       there doesn't matter then. A repo that the entry doesn't name, another device, another move, one ref more or a
//	       higher version is refused, whatever date it bears
//	lost   a device removed as compromised from the entry's position on, or from before it, vouches for nothing: what it did
//	       from that day on doesn't count, and this move is part of it. From a later day on, what it brought before stays
//
// Every leg.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A merge entry that doesn't vouch for a boundary or a form.
var errMergeEntryVouchesNot = fmt.Errorf("the network's log doesn't say that a move brought it")

// The merge entries of an authorization state, which not every stand-in keeps.
type hostedMergeEntryView interface {
	HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (ConfigHostedMerge, bool)
}

// The entry of the store whose Genesis has this hash, false where state holds none.
func hostedMergeEntryIn(state GkmAuthView, sourceGenesisSha256 [sha256.Size]byte) (ConfigHostedMerge, bool) {
	entries, ok := state.(hostedMergeEntryView)
	if !ok {
		return ConfigHostedMerge{}, false
	}
	return entries.HostedStoreMergeOf(sourceGenesisSha256)
}

// What entry says that the move brought into repoId, as signerId signed it under arrivalId (the file header's judge and
// lost rows).
func hostedMergeBrought(state GkmAuthView, entry ConfigHostedMerge, repoId Id, signerId Id, arrivalId Id) (ConfigHostedMergeRepo, error) {
	brought, named := entry.Repo(repoId)
	switch {
	case !entry.GivesOver(signerId):
		return ConfigHostedMergeRepo{}, fmt.Errorf("%w: another device gave that store over", errMergeEntryVouchesNot)
	case !entry.Brings(arrivalId):
		return ConfigHostedMergeRepo{}, fmt.Errorf("%w: another move", errMergeEntryVouchesNot)
	case !named:
		return ConfigHostedMergeRepo{}, fmt.Errorf("%w: a repo that the move didn't bring", errMergeEntryVouchesNot)
	}
	if since, compromised := sidecarRowCompromisedSince(state.SidecarRow(signerId)); compromised && since <= entry.At {
		return ConfigHostedMergeRepo{}, fmt.Errorf("%w: its device was no longer trusted by then", errMergeEntryVouchesNot)
	}
	return brought, nil
}

// The first position a compromise revocation of the row's device reaches back to, false for a device without one.
func sidecarRowCompromisedSince(row *bridge.SidecarRow) (uint64, bool) {
	revokedAt := row.GetRevokedAt()
	var since uint64
	if revokedAt != 0 {
		for _, span := range row.GetCascades() {
			if revokedAt <= span.GetUntil() && (since == 0 || span.GetFrom() < since) {
				since = span.GetFrom()
			}
		}
	}
	return since, since != 0
}

// The leaf of a ref's moved head.
func evsMovedRefLeaf(repoId Id, refId Id, version uint64, chain [sha256.Size]byte) []byte {
	leaf := append([]byte("urnetwork/evs-moved-ref/v1\x00"), repoId.Bytes()...)
	leaf = append(leaf, refId.Bytes()...)
	leaf = binary.BigEndian.AppendUint64(leaf, version)
	return append(leaf, chain[:]...)
}

// The root that a boundary's proof reaches from its own ref and head.
func (self *EvsMovedBoundary) RefsRoot() ([sha256.Size]byte, error) {
	if self.RefsProof == nil || len(self.RefsProof.GetLeaf()) != 0 {
		return [sha256.Size]byte{}, fmt.Errorf("%w: an EvsMoved without its ref's proof", ErrEvsMerkleInvalid)
	}
	leafHash := EvsMerkleLeafHash(evsMovedRefLeaf(self.RepoId, self.RefId, self.Version, self.Chain))
	return EvsMerklePathRoot(leafHash, self.RefsProof.GetIndex(), self.RefsProof.GetSize(), self.RefsProof.GetPath())
}

// Whether the boundary's ref and head are among the refs that refsSha256 stands for.
func (self *EvsMovedBoundary) amongRefs(refsSha256 [sha256.Size]byte) bool {
	root, err := self.RefsRoot()
	return err == nil && root == refsSha256
}

// The refs of a repo at a verified migration boundary, for their root and each one's proof. Refs are added in ref_id order.
// Two hashes and an id a ref are held, since a repo may have many thousands.
type EvsMovedRefs struct {
	repoId     Id
	refIds     []Id
	leafHashes [][sha256.Size]byte
	// over the leaves, made at the first question
	tree *EvsMerkleTree
}

// Starts a repo's refs.
func NewEvsMovedRefs(repoId Id) *EvsMovedRefs {
	return &EvsMovedRefs{repoId: repoId}
}

// Adds a ref. Version zero has no committed history and is no leaf.
func (self *EvsMovedRefs) Add(refId Id, version uint64, chain [sha256.Size]byte) {
	if version != 0 {
		self.refIds = append(self.refIds, refId)
		self.leafHashes = append(self.leafHashes, EvsMerkleLeafHash(evsMovedRefLeaf(self.repoId, refId, version, chain)))
		self.tree = nil
	}
}

// The tree over the refs added so far.
func (self *EvsMovedRefs) merkleTree() *EvsMerkleTree {
	if self.tree == nil {
		self.tree = &EvsMerkleTree{leafHashes: self.leafHashes, nodeHashes: map[[2]int][sha256.Size]byte{}}
	}
	return self.tree
}

// The root, as EvsMigrationRefsFold.Digest gives it.
func (self *EvsMovedRefs) Digest() [sha256.Size]byte {
	return self.merkleTree().Root()
}

// The proof that a ref's boundary carries, false for a ref that wasn't added.
func (self *EvsMovedRefs) Proof(refId Id) (*protocol.EvsMerkleProof, bool) {
	index, ok := slices.BinarySearchFunc(self.refIds, refId, Id.Cmp)
	if !ok {
		return nil, false
	}
	proof, err := self.merkleTree().proof(nil, index)
	return proof, err == nil
}
