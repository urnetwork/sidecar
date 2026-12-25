// The statement signatures a client has found good, so that each is computed once. The same statement is verified again
// by every read under way when it lands, and by each walk that begins at an older pin than the ref's: a read of a path
// with a read record walks from that record's pin (evs_read.go), so an agent that wrote its status a second time, after
// hundreds of others wrote theirs, verified hundreds of statements that this device had verified, each a double
// signature.
//
// Whether a signature is good is a fact of the statement's bytes and the key alone, and that is all that is kept here.
// Whose key it must be, what that signer may do at the statement's pin, and the chain are judged at each walk as before
// (EvsVerifier.VerifyStatement). One that is not good is not kept. Safe for concurrent use.

package sidecar

import (
	"crypto/sha256"
	"sync"
)

// One good signature: the hash of its statement's received bytes, the signature among them, and that of the key.
type evsVerifiedSignature struct {
	statement [sha256.Size]byte
	key       [sha256.Size]byte
}

// At most maxCount of them, the oldest out first.
type evsVerifiedSignatures struct {
	maxCount int

	stateLock sync.Mutex
	good      map[evsVerifiedSignature]bool
	// a ring of what good holds, next the oldest once it is full
	order []evsVerifiedSignature
	next  int
}

// None yet. A non-positive maxCount keeps none.
func newEvsVerifiedSignatures(maxCount int) *evsVerifiedSignatures {
	return &evsVerifiedSignatures{maxCount: maxCount, good: map[evsVerifiedSignature]bool{}}
}

// EvsStatement.Verify of a statement just parsed, whose Sha256 is that of the bytes its Signed was read from.
func (self *evsVerifiedSignatures) verify(statement *EvsStatement, identityKey []byte) error {
	if self == nil || self.maxCount <= 0 {
		return statement.Verify(identityKey)
	}
	signature := evsVerifiedSignature{statement: statement.Sha256, key: sha256.Sum256(identityKey)}
	if self.holds(signature) {
		return nil
	}
	if err := statement.Verify(identityKey); err != nil {
		return err
	}
	self.keep(signature)
	return nil
}

// Whether the signature was found good and is still kept.
func (self *evsVerifiedSignatures) holds(signature evsVerifiedSignature) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.good[signature]
}

// Keeps a signature found good, in the oldest one's place once maxCount are kept.
func (self *evsVerifiedSignatures) keep(signature evsVerifiedSignature) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.good[signature] {
		return
	}
	if len(self.order) < self.maxCount {
		self.order = append(self.order, signature)
	} else {
		delete(self.good, self.order[self.next])
		self.order[self.next] = signature
		self.next = (self.next + 1) % self.maxCount
	}
	self.good[signature] = true
}
