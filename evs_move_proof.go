//go:build !sidecar_http && !ios_extension

package sidecar

// What a mover proves before a store gives up its copy of a repo to one of the network's own devices (the storage's way
// home, storage_home.go): that the destination holds each of the repo's objects, read back from its own disk. The store
// folds the same rows of its own (evsservice/move_proof.go) and goes on only where both folds are one. The rows, by
// key, ascending:
//
//	head/<ref>                        the ref's version and the chain over its statements
//	pmap/ reseed/ seg/ slot/          a stored object of the list route's names (evs_mirror_layout.go) and its size
//
// The mover has compared each object's SHA-256 with the store's list before (storage_migrate_verify.go), so the fold
// says which rows it did that for, and the store hashes no object again.
//
// The mover names the keys beside a run that no version of the source names, or none names any more, and the store leaves
// each of those out of its fold whether it lists the key or not (storage_home_proof.go).

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"strings"
)

const evsMoveProofLabel = "urnetwork/evs-move-proof/v1\x00"

// The first family of the fold's rows, which the list route has no name for.
const EvsMoveProofHeadPrefix = "head/"

// The most keys that one EvsMoveProofRequest covers, and names as unnamed.
const (
	EvsMoveProofRunCount        = 4000
	EvsMoveProofUnnamedMaxCount = 4000
)

// One run's fold.
type EvsMoveProofFold struct {
	digest hash.Hash
	count  uint64
}

// Starts the fold of a run of repoId's rows after after, in a move under migrationId.
func NewEvsMoveProofFold(repoId Id, migrationId Id, after string) *EvsMoveProofFold {
	digest := sha256.New()
	digest.Write([]byte(evsMoveProofLabel))
	digest.Write(repoId.Bytes())
	digest.Write(migrationId.Bytes())
	fold := &EvsMoveProofFold{digest: digest}
	fold.write(after)
	return fold
}

// Adds a key to the fold, with its length first so that two keys can't run together.
func (self *EvsMoveProofFold) write(key string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(key)))
	self.digest.Write(length[:])
	self.digest.Write([]byte(key))
}

// Adds a number to the fold as eight bytes.
func (self *EvsMoveProofFold) writeNumber(number uint64) {
	var bytes [8]byte
	binary.BigEndian.PutUint64(bytes[:], number)
	self.digest.Write(bytes[:])
}

// Adds a stored object by its key and size.
func (self *EvsMoveProofFold) AddObject(key string, byteCount uint64) {
	self.write(key)
	self.writeNumber(byteCount)
	self.count += 1
}

// Adds a ref at its version. One with no version has nothing to move and is no row.
func (self *EvsMoveProofFold) AddRef(refId Id, version uint64, chain [sha256.Size]byte) {
	if version == 0 {
		return
	}
	self.write(EvsMoveProofRefKey(refId))
	self.writeNumber(version)
	self.digest.Write(chain[:])
	self.count += 1
}

// How many rows the run has.
func (self *EvsMoveProofFold) Count() uint64 {
	return self.count
}

// The hash of everything added so far, which the mover's and the store's folds must agree on.
func (self *EvsMoveProofFold) Digest() [sha256.Size]byte {
	return [sha256.Size]byte(self.digest.Sum(nil))
}

// A ref's row's key.
func EvsMoveProofRefKey(refId Id) string {
	return EvsMoveProofHeadPrefix + EvsKeyId(refId)
}

// Whether a mover may leave key out as one that no version of the source names: a push's parts that came before a push
// which was then refused, or whose device never sent it, and what a versionless file had before it was replaced. No ref,
// map or marker is one.
func EvsMoveProofMayLack(key string) bool {
	object, err := ParseEvsMirrorName(key)
	if err != nil {
		return false
	}
	switch object.Family {
	case EvsMirrorSegments, EvsMirrorMapParts, EvsMirrorSlots:
		return true
	}
	return false
}

// Whether key is one of the fold's rows' and not a statement's, whose ref's row stands for it.
func EvsMoveProofHasRow(key string) bool {
	return !strings.HasPrefix(key, string(EvsMirrorStatements)+"/")
}
