//go:build sidecar_testhooks

package vole

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
)

// Hooks for mail-proof's list of attacks (plan/MAIL-PROOF-TESTS.md) and for this package's own canary. Only the
// sidecar_testhooks build has them: no release can name the weak parameter set, prove without the witness check, or
// forge.

// Δ keeps 4 bits from the transcript and the rest are 0, so a prover that guesses Δ wins one try in 16. A canary: the
// forger below must succeed against it, which shows that the tests would see a forgery, and every release verifier
// refuses its id as malformed.
var ParamsWeak4 = &Params{id: 0xf4, prg: prgAes, name: "weak-4, test build only", deltaBits: 4}

func init() {
	paramsSets = append(paramsSets, ParamsWeak4)
}

// Prove without the witness check, so a lying prover can try a false statement. Its proof must be refused.
func ProveUnchecked(ctx context.Context, settings *ProveSettings, claim *Claim, out io.Writer) error {
	return prove(ctx, settings, claim, out, false, nil)
}

// The most guesses ProveForged makes before it gives up and writes its last, refused, try.
const forgeryTryLimit = 1 << 12

// A proof of a claim whose witness may fail its constraints, made by guessing Δ: with a guess g it sends any a1 and the
// a0 that makes QuickSilver's equation hold at g, and wins when chall_3 gives Δ = g. Against ParamsWeak4 that takes about
// 16 tries; against a release set the chance is 2^-128 a try, and what it writes is refused. Returns the tries made and
// whether a guess came true.
func ProveForged(ctx context.Context, settings *ProveSettings, claim *Claim, out io.Writer) (tries int, guessed bool, err error) {
	forge := &proveHooks{
		choose: func(a0 gf, a1 gf, e gf, chall2 *[32]byte, opDigest *[32]byte, params *Params) (a [2]gf, delta [16]byte) {
			var random [32]byte
			for tries = 1; ; tries++ {
				if _, err := io.ReadFull(randomSource, random[:]); err != nil {
					panic(abort{err})
				}
				guess := deltaOf(params, &random)
				g := gfOf(guess[:])
				// value(Δ) = a0 + a1·Δ + e·Δ²: any a1', and a0' = value(g) - a1'·g
				a1Forged := gfOf(random[16:])
				a0Forged := a0.xor(mul(a1, g)).xor(mul(e, mul(g, g))).xor(mul(a1Forged, g))
				a = [2]gf{a0Forged, a1Forged}
				chall3 := thirdChallenge(chall2, &a, opDigest)
				delta = deltaOf(params, &chall3)
				if delta == guess {
					guessed = true
					return
				}
				if forgeryTryLimit <= tries {
					return
				}
			}
		},
	}
	err = prove(ctx, settings, claim, out, false, forge)
	return
}

// A proof whose VOLE the prover makes inconsistent: tamper changes the corrections of trees 1 to 15 as they are made,
// before they are hashed, so the challenges are the tampered proof's own (MAIL-PROOF-TESTS.md B7). at is the octet
// offset of correction in the vectors; the masked witness stays tree 0's. Returns the proof's Δ: where Δ's octet for
// the changed tree is 0 the verifier never applies that tree's correction, so the change has no effect and the proof
// is accepted, 1 time in 256.
func ProveTampered(ctx context.Context, settings *ProveSettings, claim *Claim, out io.Writer, tamper func(tree int, at int, correction []byte)) (delta [16]byte, err error) {
	var buffer bytes.Buffer
	if err = prove(ctx, settings, claim, &buffer, true, &proveHooks{correction: tamper}); err != nil {
		return
	}
	copy(delta[:], buffer.Bytes()[offsetDelta:])
	_, err = out.Write(buffer.Bytes())
	return
}

// A proof's fields, decoded from its bytes and encoded back to the same bytes (format 1, plan/PROOF-V2.md section 3).
// The corrections are whole vectors, taken out of their chunks.
type ProofFields struct {
	Format          byte
	ParamsId        byte
	Reserved        [6]byte // octets 2, 3 and 12 to 15
	WitnessBitCount uint32
	ConstraintCount uint32
	Iv              [16]byte
	Delta           [16]byte
	CorrectionsHash [32]byte
	WitnessHash     [32]byte
	UHash           [2][16]byte
	VHash           [128][2][16]byte
	A0              [16]byte
	A1              [16]byte
	Paths           [16][8][16]byte
	LeafCommitments [16][32]byte
	MaskedWitness   []byte
	Corrections     [15][]byte
}

var errProofLength = errors.New("vole: the proof's length is not its head's")

func DecodeProof(b []byte) (*ProofFields, error) {
	if len(b) < headerOctets {
		return nil, errProofLength
	}
	fields := &ProofFields{Format: b[0], ParamsId: b[1]}
	copy(fields.Reserved[:2], b[2:4])
	copy(fields.Reserved[2:], b[12:16])
	fields.WitnessBitCount = binary.LittleEndian.Uint32(b[4:])
	fields.ConstraintCount = binary.LittleEndian.Uint32(b[8:])
	if WitnessBitLimit < fields.WitnessBitCount || int64(len(b)) != proofByteCount(int(fields.WitnessBitCount)) {
		return nil, errProofLength
	}
	copy(fields.Iv[:], b[16:])
	copy(fields.Delta[:], b[offsetDelta:])
	copy(fields.CorrectionsHash[:], b[offsetHashCorr:])
	copy(fields.WitnessHash[:], b[offsetHashD:])
	copy(fields.UHash[0][:], b[offsetUHash:])
	copy(fields.UHash[1][:], b[offsetUHash+16:])
	for c := range fields.VHash {
		copy(fields.VHash[c][0][:], b[offsetVHash+32*c:])
		copy(fields.VHash[c][1][:], b[offsetVHash+32*c+16:])
	}
	copy(fields.A0[:], b[offsetA:])
	copy(fields.A1[:], b[offsetA+16:])
	for i := range treeCount {
		at := offsetOpenings + i*openingOctets
		for d := range treeDepth {
			copy(fields.Paths[i][d][:], b[at+16*d:])
		}
		copy(fields.LeafCommitments[i][:], b[at+16*treeDepth:])
	}
	length := voleLength(int(fields.WitnessBitCount)) / 8
	witnessOctets := maskedWitnessOctets(int(fields.WitnessBitCount))
	for i := range fields.Corrections {
		fields.Corrections[i] = make([]byte, length)
	}
	at := headerOctets
	for start := 0; start < length; start += chunkOctets {
		size := min(chunkOctets, length-start)
		if start < witnessOctets {
			n := min(start+size, witnessOctets) - start
			fields.MaskedWitness = append(fields.MaskedWitness, b[at:at+n]...)
			at += n
		}
		for i := range fields.Corrections {
			copy(fields.Corrections[i][start:], b[at:at+size])
			at += size
		}
	}
	return fields, nil
}

// The bytes again; lengths come from WitnessBitCount, and the vectors must have them.
func (self *ProofFields) Encode() []byte {
	b := make([]byte, headerOctets, proofByteCount(int(self.WitnessBitCount)))
	b[0], b[1] = self.Format, self.ParamsId
	copy(b[2:4], self.Reserved[:2])
	copy(b[12:16], self.Reserved[2:])
	binary.LittleEndian.PutUint32(b[4:], self.WitnessBitCount)
	binary.LittleEndian.PutUint32(b[8:], self.ConstraintCount)
	copy(b[16:], self.Iv[:])
	copy(b[offsetDelta:], self.Delta[:])
	copy(b[offsetHashCorr:], self.CorrectionsHash[:])
	copy(b[offsetHashD:], self.WitnessHash[:])
	copy(b[offsetUHash:], self.UHash[0][:])
	copy(b[offsetUHash+16:], self.UHash[1][:])
	for c := range self.VHash {
		copy(b[offsetVHash+32*c:], self.VHash[c][0][:])
		copy(b[offsetVHash+32*c+16:], self.VHash[c][1][:])
	}
	copy(b[offsetA:], self.A0[:])
	copy(b[offsetA+16:], self.A1[:])
	for i := range treeCount {
		at := offsetOpenings + i*openingOctets
		for d := range treeDepth {
			copy(b[at+16*d:], self.Paths[i][d][:])
		}
		copy(b[at+16*treeDepth:], self.LeafCommitments[i][:])
	}
	length := voleLength(int(self.WitnessBitCount)) / 8
	witnessOctets := maskedWitnessOctets(int(self.WitnessBitCount))
	for start := 0; start < length; start += chunkOctets {
		size := min(chunkOctets, length-start)
		if start < witnessOctets {
			b = append(b, self.MaskedWitness[start:min(start+size, witnessOctets)]...)
		}
		for i := range self.Corrections {
			b = append(b, self.Corrections[i][start:start+size]...)
		}
	}
	return b
}

// The fields the first transcript hash takes, in order, for a proof's fields under a claim and its shape: format,
// parameter set, circuit name, statement bytes, the two counts, iv, the leaf commitments' hash (rebuilt from the
// openings as the verifier does), the corrections' hash. (The op digest is in the last challenge.) Each is hashed as its 8-octet length and its octets,
// after the label "urnetwork vole 1 chall1".
func Chall1Input(claim *Claim, shape *Shape, fields *ProofFields) [][]byte {
	var commitments [treeCount][leafCount][32]byte
	var seeds [leafCount][16]byte
	for i := range treeCount {
		rebuildTree(&fields.Iv, i, int(fields.Delta[i]), &fields.Paths[i], &fields.LeafCommitments[i], &seeds, &commitments[i])
	}
	commitmentsHash := hashCommitments(&commitments)
	return [][]byte{
		{format},
		{fields.ParamsId},
		[]byte(claim.Circuit),
		claim.Statement,
		binary.LittleEndian.AppendUint32(nil, uint32(shape.WitnessBitCount)),
		binary.LittleEndian.AppendUint32(nil, uint32(shape.ConstraintCount)),
		fields.Iv[:],
		commitmentsHash[:],
		fields.CorrectionsHash[:],
	}
}
