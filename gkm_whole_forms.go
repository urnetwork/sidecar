//go:build !ios_extension

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
)

// The whole arrival's inventory contains a big-endian form count and the SHA-256 of its ordered form digests.
const GkmWholeFormsInventoryByteCount = 8 + sha256.Size

// Accumulates the exact signed GroupForms of one repo as they are listed in a frozen snapshot or arrival.
type GkmWholeFormsInventory struct {
	prefix string
	count  uint64
	digest hash.Hash
}

// Begins the form inventory bound to one repo.
func NewGkmWholeFormsInventory(repoId Id) *GkmWholeFormsInventory {
	digest := sha256.New()
	digest.Write([]byte("urnetwork/gkm-whole-forms/v1\x00"))
	digest.Write(repoId.Bytes())
	return &GkmWholeFormsInventory{prefix: "gkm/repo/" + gkmPathId(repoId) + "/", digest: digest}
}

// Adds the next form's exact signed bytes' digest. Form sequences start at one and have no gaps.
func (self *GkmWholeFormsInventory) Add(key string, digest [sha256.Size]byte) error {
	next := self.count + 1
	if next == 0 || key != self.prefix+gkmPathGeneration(next) {
		return fmt.Errorf("%w: another GroupForm sequence", ErrGkmAuthentication)
	}
	self.digest.Write(digest[:])
	self.count = next
	return nil
}

// The source inventory that activation holds the arrival to.
func (self *GkmWholeFormsInventory) Bytes() []byte {
	return self.digest.Sum(binary.BigEndian.AppendUint64(nil, self.count))
}

// The last form sequence authorized by the immutable whole-arrival inventory.
func GkmWholeFormsCount(inventory []byte) uint64 {
	if len(inventory) != GkmWholeFormsInventoryByteCount {
		return 0
	}
	return binary.BigEndian.Uint64(inventory)
}
