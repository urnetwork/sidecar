package vole

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
)

// The prover (plan/PROOF-V2.md sections 2 to 5). In order:
//
//  0. Define runs to find the witness, its counts and its op digest; a witness that fails a constraint stops here, before
//     any randomness is drawn or any octet written.
//  1. Fresh trees; every leaf expanded over the VOLE's length gives u (tree 0's sum), the 15 corrections u_i + u, and the
//     columns, kept if the memory setting allows. chall_1 binds the claim, the counts, the iv, the leaf commitments and
//     the corrections' hash.
//  2. The VOLE check: u's hash and each column's, under chall_1's keys, and the QuickSilver mask's VOLE. chall_2 binds
//     them with the masked witness's hash.
//  3. Define runs again with tags; each constraint goes into the two batches under chall_2's keys. Δ = chall_3, which
//     also binds the op digest, opens all but one leaf a tree.
//  4. The header, then each chunk's masked witness and corrections.
//
// Columns not kept are expanded again for steps 2, 3 and 4. Randomness is crypto/rand's, unless a test replaced it.

type ProveSettings struct {
	// Nil: DefaultParams.
	Params *Params
	// Kept columns and corrections may take this much: 16 + 15/8 octets a position. Past it they are expanded again
	// for each later step.
	RowMemoryMaxByteCount int64
	// Optional, from the proving goroutine: positions done over all steps, of total, fixed at the start.
	Progress func(done uint64, total uint64)
	// Optional: called at least every 40 ms of work, between chunks and every 2^15 Builder calls. js/wasm's default lets
	// the event loop run.
	Yield func()
	// Goroutines for the expansion and the hashes: 0 for GOMAXPROCS.
	Workers int
}

func DefaultProveSettings() *ProveSettings {
	return &ProveSettings{
		RowMemoryMaxByteCount: 192 << 20,
		Yield:                 defaultYield(),
	}
}

// Where the prover's randomness comes from. Only export_test.go replaces it.
var randomSource io.Reader = rand.Reader

var errDiverged = errors.New("vole: the circuit's calls differ between its runs, so they depend on a witness value")

// Writes a proof of the claim to out. On an error, what out holds is no proof and is discarded.
func Prove(ctx context.Context, settings *ProveSettings, claim *Claim, out io.Writer) error {
	return prove(ctx, settings, claim, out, true, nil)
}

// The test build's ways into the prover (testhook_enabled.go); nil in every release path.
type proveHooks struct {
	// The forger: from step 3's batched errors, picks a and Δ.
	choose func(a0 gf, a1 gf, e gf, chall2 *[32]byte, opDigest *[32]byte, params *Params) (a [2]gf, delta [16]byte)
	// Changes a correction of tree 1 to 15 at octet at of the vectors, wherever it is made, before it is hashed or sent.
	correction func(tree int, at int, correction []byte)
}

func prove(ctx context.Context, settings *ProveSettings, claim *Claim, out io.Writer, check bool, hooks *proveHooks) (err error) {
	if err := checkClaim(claim); err != nil {
		return err
	}
	defer recoverAbort(&err)
	params := settings.Params
	if params == nil {
		params = DefaultParams()
	}
	pace := newPacer(ctx, settings.Yield)

	// 0. The witness.
	witnessRun := newWitnessBuilder(ctx, true, check)
	claim.Define(witnessRun)
	if check && 0 <= witnessRun.failedAt {
		return ErrUnsatisfied
	}
	witness := witnessRun.witness
	defer clear(witness)
	witnessBitCount, constraintCount := witnessRun.witnessBitCount, witnessRun.constraintCount
	opDigest := witnessRun.ops.sum()
	length := voleLength(witnessBitCount) / 8
	chunkCount := (length + chunkOctets - 1) / chunkOctets
	keep := int64(length)*(128+treeCount-1) <= settings.RowMemoryMaxByteCount
	progress := newProgress(settings.Progress, uint64(chunkCount)*4)

	// 1. Trees and the first expansion.
	h := &header{params: params, witnessBitCount: witnessBitCount, constraintCount: constraintCount}
	if _, err := io.ReadFull(randomSource, h.iv[:]); err != nil {
		return err
	}
	trees, err := newProverTrees(&h.iv, randomSource)
	if err != nil {
		return err
	}
	defer trees.clear()
	gen := newGenerator(params.prg, &h.iv, length, settings.Workers)
	defer gen.clear()
	for i := range treeCount {
		for j := range leafCount {
			gen.seeds[i][j] = trees.leafSeed(i, j)
		}
	}
	gen.reset()
	u := make([]byte, length)
	defer clear(u)
	var keptColumns, keptCorrections []byte
	if keep {
		keptColumns = make([]byte, 128*length)
		keptCorrections = make([]byte, (treeCount-1)*length)
		defer clear(keptColumns)
	}
	correctionsHash := newTranscript(labelCorrections).fieldStart((treeCount - 1) * length)
	correction := make([]byte, chunkOctets)
	for !gen.done() {
		pace.check()
		at := gen.next(keep)
		size := gen.size
		copy(u[at:], gen.sums[0][:size])
		for i := 1; i < treeCount; i++ {
			subtle.XORBytes(correction[:size], gen.sums[i][:size], gen.sums[0][:size])
			if hooks != nil && hooks.correction != nil {
				hooks.correction(i, at, correction[:size])
			}
			correctionsHash.write(correction[:size])
			if keep {
				copy(keptCorrections[(treeCount-1)*at+(i-1)*size:], correction[:size])
			}
		}
		if keep {
			for c := range 128 {
				copy(keptColumns[128*at+c*size:], gen.columns[c][:size])
			}
		}
		progress.add(1)
	}
	h.correctionsHash = correctionsHash.sum()
	maskedWitness := make([]byte, maskedWitnessOctets(witnessBitCount))
	subtle.XORBytes(maskedWitness, witness, u[:len(maskedWitness)])
	if witnessBitCount%8 != 0 {
		maskedWitness[len(maskedWitness)-1] &= 1<<(witnessBitCount%8) - 1
	}
	h.witnessHash = newTranscript(labelWitness).field(maskedWitness).sum()
	commitmentsHash := trees.commitmentsHash()
	chall1 := firstChallenge(params, claim, witnessBitCount, constraintCount, &h.iv, &commitmentsHash, &h.correctionsHash)

	// Each later step's columns: kept, or expanded again.
	var keptColumnsView [128][]byte
	columnsAt := func(chunk int) (*[128][]byte, int, int) {
		at := chunk * chunkOctets
		if keep {
			size := min(chunkOctets, length-at)
			for c := range keptColumnsView {
				keptColumnsView[c] = keptColumns[128*at+c*size : 128*at+(c+1)*size]
			}
			return &keptColumnsView, at, size
		}
		if chunk == 0 {
			gen.reset()
		}
		gen.next(true)
		return &gen.columns, at, gen.size
	}

	// 2. The VOLE check.
	voleKeys := challengeKeys(labelVoleKeys, &chall1)
	var uMask gf
	h.uHash, uMask = hashVector(voleKeys, u)
	hasher := newColumnHasher(voleKeys, length, true, settings.Workers)
	defer hasher.clear()
	for chunk := range chunkCount {
		pace.check()
		columns, at, size := columnsAt(chunk)
		hasher.chunk(columns, at, size)
		progress.add(1)
	}
	h.vHash = hasher.result()
	vMask := hasher.maskVole()
	chall2 := secondChallenge(&chall1, &h.uHash, &h.vHash, &h.witnessHash)

	// 3. The constraints.
	batchKeys := challengeKeys(labelBatchKeys, &chall2)
	combineKeys := challengeKeys(labelCombineKeys, &chall2)
	rows := make([]gf, chunkBits)
	defer clear(rows)
	chunk := 0
	proveRun := &proveBuilder{
		ops:             newOpDigest(),
		pace:            pace,
		witness:         witness,
		witnessBitCount: witnessBitCount,
		chi:             batchKeys,
		keepErrors:      hooks != nil && hooks.choose != nil,
		source: func() ([]gf, int, []byte) {
			pace.check()
			columns, at, size := columnsAt(chunk)
			chunk++
			transposeColumns(columns, size, rows[:8*size], settings.Workers)
			progress.add(1)
			return rows[:8*size], 8 * at, nil
		},
	}
	claim.Define(proveRun)
	if proveRun.next != witnessBitCount || proveRun.constraintCount != constraintCount || proveRun.ops.sum() != opDigest {
		return errDiverged
	}
	a0 := mul(combineKeys[0], proveRun.acc[0][0]).xor(mul(combineKeys[1], proveRun.acc[1][0])).xor(vMask)
	a1 := mul(combineKeys[0], proveRun.acc[0][1]).xor(mul(combineKeys[1], proveRun.acc[1][1])).xor(uMask)
	if hooks != nil && hooks.choose != nil {
		e := mul(combineKeys[0], proveRun.errorAcc[0]).xor(mul(combineKeys[1], proveRun.errorAcc[1]))
		h.a, h.delta = hooks.choose(a0, a1, e, &chall2, &opDigest, params)
	} else {
		h.a = [2]gf{a0, a1}
		chall3 := thirdChallenge(&chall2, &h.a, &opDigest)
		h.delta = deltaOf(params, &chall3)
	}
	for i := range treeCount {
		h.paths[i], h.leafCommitments[i] = trees.open(i, int(h.delta[i]))
	}

	// 4. The proof.
	if _, err := out.Write(h.encode()); err != nil {
		return err
	}
	if !keep {
		gen.reset()
	}
	chunkOut := make([]byte, treeCount*chunkOctets)
	for chunk := range chunkCount {
		pace.check()
		at := chunk * chunkOctets
		size := min(chunkOctets, length-at)
		b := chunkOut[:0]
		if at < len(maskedWitness) {
			b = append(b, maskedWitness[at:min(at+size, len(maskedWitness))]...)
		}
		if keep {
			b = append(b, keptCorrections[(treeCount-1)*at:(treeCount-1)*(at+size)]...)
		} else {
			gen.next(false)
			for i := 1; i < treeCount; i++ {
				n := len(b)
				b = b[:n+size]
				subtle.XORBytes(b[n:], gen.sums[i][:size], gen.sums[0][:size])
				if hooks != nil && hooks.correction != nil {
					hooks.correction(i, at, b[n:])
				}
			}
		}
		if _, err := out.Write(b); err != nil {
			return err
		}
		progress.add(1)
	}
	return nil
}

type progress struct {
	report func(done uint64, total uint64)
	done   uint64
	total  uint64
}

func newProgress(report func(done uint64, total uint64), total uint64) *progress {
	return &progress{report: report, total: total}
}

func (self *progress) add(n uint64) {
	self.done = min(self.done+n, self.total)
	if self.report != nil {
		self.report(self.done, self.total)
	}
}
