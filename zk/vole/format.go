package vole

import (
	"context"
	"encoding/binary"
	"errors"

	"github.com/urnetwork/sidecar/zk/f2"
)

// Format 1's layout (plan/PROOF-V2.md section 3). Little endian. ℓ witness bits, t constraints, L the VOLE's length:
// ℓ + 384 rounded up to a multiple of 1,024. Positions below ℓ are the witness, then padding, then the QuickSilver mask's
// 128, then the two hash masks' 256.
const (
	headOctets     = 32
	headerOctets   = 6832
	openingOctets  = treeDepth*16 + 32
	offsetDelta    = 32
	offsetHashCorr = 48
	offsetHashD    = 80
	offsetUHash    = 112
	offsetVHash    = 144
	offsetA        = 4240
	offsetOpenings = 4272
)

// What a proof is about.
type Claim struct {
	// The circuit's name and version, as "smtpproof/key13-aes/1": domain separation. At most 255 octets.
	Circuit string
	// Canonical bytes of the public statement, send_id and part index included. Every public value the circuit takes
	// comes from them.
	Statement []byte
	// The circuit. The prover's closure holds the witness, the verifier's none; the calls it makes depend on the
	// statement alone.
	Define func(builder f2.Builder)
}

// A claim's size and structure, from a run of Define with no field work.
type Shape struct {
	WitnessBitCount int
	ConstraintCount int
	opDigest        [32]byte
}

var errClaim = errors.New("vole: a claim needs a circuit name of 1 to 255 octets and a Define")

func checkClaim(claim *Claim) error {
	if claim == nil || claim.Define == nil || len(claim.Circuit) == 0 || 255 < len(claim.Circuit) {
		return errClaim
	}
	return nil
}

// Runs Define once with no field work: about the cost of the circuit's own Go code. ErrTooLarge past WitnessBitLimit or
// ConstraintLimit, found while counting.
func Measure(ctx context.Context, claim *Claim) (shape *Shape, err error) {
	if err := checkClaim(claim); err != nil {
		return nil, err
	}
	defer recoverAbort(&err)
	builder := newWitnessBuilder(ctx, false, false)
	claim.Define(builder)
	return &Shape{
		WitnessBitCount: builder.witnessBitCount,
		ConstraintCount: builder.constraintCount,
		opDigest:        builder.ops.sum(),
	}, nil
}

// The digest of the claim's run: the kind of each Builder call and each Constant's bit, in order. For a circuit set's
// digest (PROOF-V2.md section 6).
func (self *Shape) OpDigest() [32]byte {
	return self.opDigest
}

// Exact, and the same for every parameter set of format 1.
func (self *Shape) ProofByteCount() int64 {
	return proofByteCount(self.WitnessBitCount)
}

// The exact length of a proof of witnessBitCount bits, for a caller that verifies with the shape from the proof's head;
// -1 below 0 or past WitnessBitLimit.
func ProofByteCountFor(witnessBitCount int) int64 {
	if witnessBitCount < 0 || WitnessBitLimit < witnessBitCount {
		return -1
	}
	return proofByteCount(witnessBitCount)
}

func voleLength(witnessBitCount int) int {
	return (witnessBitCount + tailBits + lengthQuantum - 1) / lengthQuantum * lengthQuantum
}

func maskedWitnessOctets(witnessBitCount int) int {
	return (witnessBitCount + 7) / 8
}

func proofByteCount(witnessBitCount int) int64 {
	return int64(headerOctets) + int64(maskedWitnessOctets(witnessBitCount)) + int64(treeCount-1)*int64(voleLength(witnessBitCount)/8)
}

// The fixed part of a proof, ahead of the chunks.
type header struct {
	params          *Params
	witnessBitCount int
	constraintCount int
	iv              [16]byte
	delta           [16]byte
	correctionsHash [32]byte
	witnessHash     [32]byte
	uHash           [2]gf
	vHash           [128][2]gf
	a               [2]gf
	paths           [treeCount][treeDepth][16]byte
	leafCommitments [treeCount][32]byte
}

func (self *header) encode() []byte {
	b := make([]byte, headerOctets)
	b[0] = format
	b[1] = self.params.id
	binary.LittleEndian.PutUint32(b[4:], uint32(self.witnessBitCount))
	binary.LittleEndian.PutUint32(b[8:], uint32(self.constraintCount))
	copy(b[16:], self.iv[:])
	copy(b[offsetDelta:], self.delta[:])
	copy(b[offsetHashCorr:], self.correctionsHash[:])
	copy(b[offsetHashD:], self.witnessHash[:])
	self.uHash[0].putBytes(b[offsetUHash:])
	self.uHash[1].putBytes(b[offsetUHash+16:])
	for c := range self.vHash {
		self.vHash[c][0].putBytes(b[offsetVHash+32*c:])
		self.vHash[c][1].putBytes(b[offsetVHash+32*c+16:])
	}
	self.a[0].putBytes(b[offsetA:])
	self.a[1].putBytes(b[offsetA+16:])
	for i := range treeCount {
		at := offsetOpenings + i*openingOctets
		for d := range treeDepth {
			copy(b[at+16*d:], self.paths[i][d][:])
		}
		copy(b[at+16*treeDepth:], self.leafCommitments[i][:])
	}
	return b
}

// The head, the first 32 octets, checked before anything else is read: format, a parameter set the verifier takes,
// reserved octets 0. Returns the counts it names, which the caller checks against its shape or its limits.
func decodeHead(b []byte, paramsIds []byte) (params *Params, witnessBitCount int, constraintCount int, err error) {
	if b[0] != format || b[2] != 0 || b[3] != 0 || binary.LittleEndian.Uint32(b[12:]) != 0 {
		return nil, 0, 0, ErrMalformed
	}
	params, err = ParamsFor(b[1])
	if err != nil {
		return nil, 0, 0, ErrMalformed
	}
	accepted := false
	for _, id := range paramsIds {
		accepted = accepted || id == params.id
	}
	if !accepted {
		return nil, 0, 0, ErrMalformed
	}
	return params, int(binary.LittleEndian.Uint32(b[4:])), int(binary.LittleEndian.Uint32(b[8:])), nil
}

func decodeHeader(b []byte, params *Params, witnessBitCount int, constraintCount int) *header {
	self := &header{params: params, witnessBitCount: witnessBitCount, constraintCount: constraintCount}
	copy(self.iv[:], b[16:32])
	copy(self.delta[:], b[offsetDelta:])
	copy(self.correctionsHash[:], b[offsetHashCorr:])
	copy(self.witnessHash[:], b[offsetHashD:])
	self.uHash = [2]gf{gfOf(b[offsetUHash:]), gfOf(b[offsetUHash+16:])}
	for c := range self.vHash {
		self.vHash[c] = [2]gf{gfOf(b[offsetVHash+32*c:]), gfOf(b[offsetVHash+32*c+16:])}
	}
	self.a = [2]gf{gfOf(b[offsetA:]), gfOf(b[offsetA+16:])}
	for i := range treeCount {
		at := offsetOpenings + i*openingOctets
		for d := range treeDepth {
			copy(self.paths[i][d][:], b[at+16*d:])
		}
		copy(self.leafCommitments[i][:], b[at+16*treeDepth:])
	}
	return self
}

// Δ from the last challenge, with all of its 128 bits but in the test build's weak set.
func deltaOf(params *Params, chall3 *[32]byte) (delta [16]byte) {
	copy(delta[:], chall3[:16])
	for bit := params.deltaBits; bit < 128; bit++ {
		delta[bit/8] &^= 1 << (bit % 8)
	}
	return
}

// The first challenge: everything the prover is bound to before the VOLE check's keys. The circuit's constraints are
// fixed by its name and statement; the digest of its calls joins the last challenge, after the verifier's one run.
func firstChallenge(params *Params, claim *Claim, witnessBitCount int, constraintCount int, iv *[16]byte, commitmentsHash *[32]byte, correctionsHash *[32]byte) [32]byte {
	return newTranscript(labelChall1).
		field([]byte{format}).
		field([]byte{params.id}).
		field([]byte(claim.Circuit)).
		field(claim.Statement).
		uint32Field(uint32(witnessBitCount)).
		uint32Field(uint32(constraintCount)).
		field(iv[:]).
		field(commitmentsHash[:]).
		field(correctionsHash[:]).
		sum()
}

func secondChallenge(chall1 *[32]byte, uHash *[2]gf, vHash *[128][2]gf, witnessHash *[32]byte) [32]byte {
	v := make([]byte, 0, 128*32)
	for c := range vHash {
		v = append(v, gfsBytes(vHash[c][0], vHash[c][1])...)
	}
	return newTranscript(labelChall2).field(chall1[:]).field(gfsBytes(uHash[0], uHash[1])).field(v).field(witnessHash[:]).sum()
}

// Δ's challenge, with the digest of the run's calls: the verifier's own, from the run it checks the proof with.
func thirdChallenge(chall2 *[32]byte, a *[2]gf, opDigest *[32]byte) [32]byte {
	return newTranscript(labelChall3).field(chall2[:]).field(gfsBytes(a[0], a[1])).field(opDigest[:]).sum()
}
