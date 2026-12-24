package vole

import (
	"context"
	"crypto/subtle"
	"io"
)

// The verifier, in one pass over the proof's stream with memory that does not grow with the proof (plan/PROOF-V2.md
// section 5). It reads the head and checks it against its own shape before anything else, then the rest of the header,
// rebuilds the trees from the openings and recomputes chall_1 and chall_2 from what the header committed to. Then the
// circuit runs and pulls its keys in order: each chunk is read, its leaves expanded, the corrections applied to the
// columns, the columns hashed for the VOLE check and transposed to rows, just before the circuit needs them. After the
// circuit the rest of the chunks are read the same way. Accepted only if every check holds: the stream's two hashes, the
// counts and op digest against the shape, the VOLE check on every column, QuickSilver's equation, and chall_3 = Δ.
//
// With a shape, the head must name its counts. With none, the counts come from the head, refused past the settings'
// limits before anything more is read, and the circuit's one run must use exactly them: that saves Measure's run of
// Define, and is as sound, since chall_1 binds the counts and the statement, and chall_3 the digest of the verifier's
// own run. Nothing is allocated by a number past those limits. Verify reads exactly ProofByteCountFor(the witness count)
// octets and never past them; refusing a longer stream is the caller's, who frames it. A stream that ends early is
// ErrMalformed.

type VerifySettings struct {
	// The parameter sets accepted: by default both of format 1.
	ParamsIds []byte
	// At most WitnessBitLimit and ConstraintLimit.
	WitnessBitMaxCount int
	ConstraintMaxCount int
	// Optional: called at least every 40 ms of work.
	Yield func()
	// Goroutines for the expansion and the hashes: 0 for GOMAXPROCS. Memory is about 1 MiB a worker more.
	Workers int
}

func DefaultVerifySettings() *VerifySettings {
	return &VerifySettings{
		ParamsIds:          []byte{ParamsAes.id, ParamsChacha12.id},
		WitnessBitMaxCount: WitnessBitLimit,
		ConstraintMaxCount: ConstraintLimit,
		Yield:              defaultYield(),
	}
}

// Nil only for a proof of the claim. shape is Measure's for this claim, a cached one (a shape that isn't this claim's is
// refused at the end), or nil to take the counts from the proof's head.
func Verify(ctx context.Context, settings *VerifySettings, claim *Claim, shape *Shape, proof io.Reader) (err error) {
	if err := checkClaim(claim); err != nil {
		return err
	}
	witnessBitMaxCount := min(settings.WitnessBitMaxCount, WitnessBitLimit)
	constraintMaxCount := min(settings.ConstraintMaxCount, ConstraintLimit)
	if shape != nil && (shape.WitnessBitCount < 0 || shape.ConstraintCount < 0) {
		return ErrMalformed
	}
	if shape != nil && (witnessBitMaxCount < shape.WitnessBitCount || constraintMaxCount < shape.ConstraintCount) {
		return ErrTooLarge
	}
	defer recoverAbort(&err)
	pace := newPacer(ctx, settings.Yield)

	headerBytes := make([]byte, headerOctets)
	if _, err := io.ReadFull(proof, headerBytes[:headOctets]); err != nil {
		return ErrMalformed
	}
	params, witnessBitCount, constraintCount, err := decodeHead(headerBytes, settings.ParamsIds)
	if err != nil {
		return err
	}
	if shape != nil && (witnessBitCount != shape.WitnessBitCount || constraintCount != shape.ConstraintCount) {
		return ErrMalformed
	}
	if witnessBitMaxCount < witnessBitCount || constraintMaxCount < constraintCount {
		return ErrTooLarge
	}
	if _, err := io.ReadFull(proof, headerBytes[headOctets:]); err != nil {
		return ErrMalformed
	}
	h := decodeHeader(headerBytes, params, witnessBitCount, constraintCount)
	for bit := params.deltaBits; bit < 128; bit++ {
		if h.delta[bit/8]>>(bit%8)&1 != 0 {
			// a set with fewer bits of Δ than 128 (only the test build has one) fixes the rest to 0
			return ErrMalformed
		}
	}
	delta := gfOf(h.delta[:])

	length := voleLength(witnessBitCount) / 8
	maskedWitnessLength := maskedWitnessOctets(witnessBitCount)

	// The trees, as far as the openings rebuild them.
	gen := newGenerator(params.prg, &h.iv, length, settings.Workers)
	var commitments [treeCount][leafCount][32]byte
	seeds := new([treeCount][leafCount][16]byte)
	each(treeCount, settings.Workers, func(worker int, i int) {
		hidden := int(h.delta[i])
		rebuildTree(&h.iv, i, hidden, &h.paths[i], &h.leafCommitments[i], &seeds[i], &commitments[i])
		for j := range leafCount {
			if j != hidden {
				gen.seeds[i][j^hidden] = &seeds[i][j]
			}
		}
	})
	gen.reset()
	commitmentsHash := hashCommitments(&commitments)
	chall1 := firstChallenge(params, claim, witnessBitCount, constraintCount, &h.iv, &commitmentsHash, &h.correctionsHash)
	chall2 := secondChallenge(&chall1, &h.uHash, &h.vHash, &h.witnessHash)
	// With a shape the op digest is known now, and so is chall_3: a header that doesn't give its own Δ is refused before
	// any leaf is expanded. The end makes the same check in every case.
	if shape != nil {
		chall3 := thirdChallenge(&chall2, &h.a, &shape.opDigest)
		if deltaOf(params, &chall3) != h.delta {
			return ErrRefused
		}
	}
	voleKeys := challengeKeys(labelVoleKeys, &chall1)
	batchKeys := challengeKeys(labelBatchKeys, &chall2)
	combineKeys := challengeKeys(labelCombineKeys, &chall2)

	hasher := newColumnHasher(voleKeys, length, false, settings.Workers)
	correctionsHash := newTranscript(labelCorrections).fieldStart((treeCount - 1) * length)
	witnessHash := newTranscript(labelWitness).fieldStart(maskedWitnessLength)
	chunkIn := make([]byte, treeCount*chunkOctets)
	rows := make([]gf, chunkBits)
	var maskedWitnessLast byte
	// Reads, expands, corrects and hashes the next chunk; rows only where it holds witness positions.
	nextChunk := func() ([]gf, int, []byte) {
		pace.check()
		if gen.done() {
			// the circuit asked for more inputs than the shape has; Input refuses that before it gets here
			panic(abort{ErrRefused})
		}
		at := gen.at
		size := min(chunkOctets, length-at)
		witnessOctets := max(0, min(at+size, maskedWitnessLength)-at)
		b := chunkIn[:witnessOctets+(treeCount-1)*size]
		if _, err := io.ReadFull(proof, b); err != nil {
			panic(abort{ErrMalformed})
		}
		maskedWitness := b[:witnessOctets]
		witnessHash.write(maskedWitness)
		if 0 < witnessOctets && at+witnessOctets == maskedWitnessLength {
			maskedWitnessLast = maskedWitness[witnessOctets-1]
		}
		corrections := b[witnessOctets:]
		correctionsHash.write(corrections)
		gen.next(true)
		for i := 1; i < treeCount; i++ {
			correction := corrections[(i-1)*size : i*size]
			for bit := range treeDepth {
				if h.delta[i]>>bit&1 == 1 {
					column := gen.columns[i*treeDepth+bit][:size]
					subtle.XORBytes(column, column, correction)
				}
			}
		}
		hasher.chunk(&gen.columns, at, size)
		if 0 < witnessOctets {
			transposeColumns(&gen.columns, size, rows[:8*size], settings.Workers)
		}
		return rows[:8*size], 8 * at, maskedWitness
	}

	verifyRun := &verifyBuilder{
		ops:             newOpDigest(),
		pace:            pace,
		witnessBitCount: witnessBitCount,
		constraintLimit: constraintCount,
		delta:           delta,
		source:          nextChunk,
		chi:             [2]fixed{newFixed(batchKeys[0]), newFixed(batchKeys[1])},
	}
	claim.Define(verifyRun)
	for !gen.done() {
		nextChunk()
	}

	refused := false
	refused = refused || verifyRun.next != witnessBitCount || verifyRun.constraintCount != constraintCount
	opDigest := verifyRun.ops.sum()
	refused = refused || shape != nil && opDigest != shape.opDigest
	refused = refused || correctionsHash.sum() != h.correctionsHash || witnessHash.sum() != h.witnessHash
	if witnessBitCount%8 != 0 && maskedWitnessLast>>(witnessBitCount%8) != 0 {
		return ErrMalformed
	}
	// The VOLE check: each column's hash of q is the prover's of v plus its bit of Δ times u's.
	qHash := hasher.result()
	for c := range qHash {
		bit := uint64(h.delta[c/8]>>(c%8)) & 1
		refused = refused || qHash[c][0] != h.vHash[c][0].xor(h.uHash[0].and(bit))
		refused = refused || qHash[c][1] != h.vHash[c][1].xor(h.uHash[1].and(bit))
	}
	// QuickSilver: the batched keys equal a0 + a1·Δ.
	value := mul(combineKeys[0], verifyRun.acc[0].xor(mul(verifyRun.linear[0], delta)))
	value = value.xor(mul(combineKeys[1], verifyRun.acc[1].xor(mul(verifyRun.linear[1], delta))))
	value = value.xor(hasher.maskVole())
	refused = refused || value != h.a[0].xor(mul(h.a[1], delta))
	chall3 := thirdChallenge(&chall2, &h.a, &opDigest)
	refused = refused || deltaOf(params, &chall3) != h.delta
	if refused {
		return ErrRefused
	}
	return nil
}
