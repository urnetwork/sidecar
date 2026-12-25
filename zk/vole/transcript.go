package vole

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

// The labels of every hash a proof takes (plan/PROOF-V2.md section 4). Each names format 1, so no hash of this format
// shares an input with another's or with any other use of SHA-256 in the system.
const (
	labelCommitments = "urnetwork vole 1 commitments"
	labelChall1      = "urnetwork vole 1 chall1"
	labelChall2      = "urnetwork vole 1 chall2"
	labelChall3      = "urnetwork vole 1 chall3"
	labelCorrections = "urnetwork vole 1 corrections"
	labelWitness     = "urnetwork vole 1 masked witness"
	labelOps         = "urnetwork vole 1 ops"
	labelVoleKeys    = "urnetwork vole 1 vole check keys"
	labelBatchKeys   = "urnetwork vole 1 batching keys"
	labelCombineKeys = "urnetwork vole 1 combining keys"
	// Node and leaf hashes take fixed-length fields after their label, both labels 21 octets.
	labelNode = "urnetwork vole 1 node"
	labelLeaf = "urnetwork vole 1 leaf"
)

// SHA-256 over a label and fields: the label and then each field, every one of them the label included as an 8-octet
// little-endian length and its octets, so no two sequences of fields hash the same input. A field may be written in
// pieces after its length is.
type transcript struct {
	h hash.Hash
}

func newTranscript(label string) *transcript {
	self := &transcript{h: sha256.New()}
	self.length(len(label))
	self.h.Write([]byte(label))
	return self
}

func (self *transcript) length(n int) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(n))
	self.h.Write(b[:])
}

func (self *transcript) field(b []byte) *transcript {
	self.length(len(b))
	self.h.Write(b)
	return self
}

func (self *transcript) uint32Field(v uint32) *transcript {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return self.field(b[:])
}

// Starts a field of n octets that write then fills.
func (self *transcript) fieldStart(n int) *transcript {
	self.length(n)
	return self
}

func (self *transcript) write(b []byte) {
	self.h.Write(b)
}

func (self *transcript) sum() (out [32]byte) {
	self.h.Sum(out[:0])
	return
}

// Two field elements from a challenge, under a label of their own.
func challengeKeys(label string, challenge *[32]byte) [2]gf {
	sum := newTranscript(label).field(challenge[:]).sum()
	return [2]gf{gfOf(sum[:16]), gfOf(sum[16:])}
}

func gfsBytes(values ...gf) []byte {
	b := make([]byte, 16*len(values))
	for i, v := range values {
		v.putBytes(b[16*i:])
	}
	return b
}

// The structure of a circuit's run, as one nibble a Builder call, hashed as it goes: the kind of call, and a Constant's
// bit. Prover and verifier put it into the first challenge, so a run whose calls depend on a witness value makes a proof
// that is refused, and it binds every value a circuit took from its statement a second time.
type opDigest struct {
	h       hash.Hash
	buffer  [4096]byte
	nibbles int
	opCount uint64
}

const (
	opInput byte = iota + 1
	opConstant0
	opConstant1
	opProduct
	opZero
	opGf8Product
)

func newOpDigest() *opDigest {
	self := &opDigest{h: sha256.New()}
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(len(labelOps)))
	self.h.Write(b[:])
	self.h.Write([]byte(labelOps))
	return self
}

func (self *opDigest) add(op byte) {
	at := self.nibbles >> 1
	if self.nibbles&1 == 0 {
		self.buffer[at] = op
	} else {
		self.buffer[at] |= op << 4
	}
	self.nibbles++
	self.opCount++
	if self.nibbles == 2*len(self.buffer) {
		self.h.Write(self.buffer[:])
		self.nibbles = 0
	}
}

func (self *opDigest) sum() (out [32]byte) {
	self.h.Write(self.buffer[:(self.nibbles+1)>>1])
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], self.opCount)
	self.h.Write(b[:])
	self.h.Sum(out[:0])
	return
}
