package vole

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/zk/f2"
)

func proveForTest(t testing.TB, settings *ProveSettings, claim *Claim) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Prove(context.Background(), settings, claim, &out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func measureForTest(t testing.TB, claim *Claim) *Shape {
	t.Helper()
	shape, err := Measure(context.Background(), claim)
	if err != nil {
		t.Fatal(err)
	}
	return shape
}

func verifyForTest(claim *Claim, shape *Shape, proof []byte) error {
	return Verify(context.Background(), DefaultVerifySettings(), claim, shape, bytes.NewReader(proof))
}

func settingsFor(params *Params, keep bool) *ProveSettings {
	settings := DefaultProveSettings()
	settings.Params = params
	if !keep {
		settings.RowMemoryMaxByteCount = 0
	}
	return settings
}

func TestFieldProductsAgree(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 5000 {
		a, b, c := gf{r.Uint64(), r.Uint64()}, gf{r.Uint64(), r.Uint64()}, gf{r.Uint64(), r.Uint64()}
		if mul(a, b) != mulSoft(a, b) {
			t.Fatalf("the carryless instruction (%v) and mulSoft differ on %x %x", hardwareMul, a, b)
		}
		if mulSoft(a, b.xor(c)) != mulSoft(a, b).xor(mulSoft(a, c)) || mulSoft(mulSoft(a, b), c) != mulSoft(a, mulSoft(b, c)) || mulSoft(a, b) != mulSoft(b, a) {
			t.Fatal("the product doesn't distribute, associate or commute")
		}
		table := fixed{c: c, table: newFixedTable(c)}
		if table.mul(a) != mulSoft(a, c) {
			t.Fatal("the product by table differs")
		}
		if a.mulX() != mulSoft(a, gf{2, 0}) {
			t.Fatal("the product by x differs")
		}
	}
	// x · x^127 = x^128 = x^7 + x^2 + x + 1
	if mulSoft(gf{2, 0}, gf{0, 1 << 63}) != (gf{0x87, 0}) || mul(gf{2, 0}, gf{0, 1 << 63}) != (gf{0x87, 0}) {
		t.Fatal("the reduction is not by x^128 + x^7 + x^2 + x + 1")
	}
}

func TestAesFieldIsEmbedded(t *testing.T) {
	lift := func(v byte) (e gf) {
		for i := range 8 {
			e = e.xor(aesBasis[i].and(uint64(v>>i) & 1))
		}
		return
	}
	for a := range 256 {
		for b := range 256 {
			if mulSoft(lift(byte(a)), lift(byte(b))) != lift(gf8Mul(byte(a), byte(b))) {
				t.Fatalf("the embedding is not multiplicative at %d %d", a, b)
			}
		}
	}
	if gf8Mul(0x57, 0x83) != 0xc1 {
		t.Fatal("GF(2^8)'s product disagrees with FIPS 197's example")
	}
}

func TestTheTestCircuitsMatchTheLibraries(t *testing.T) {
	// SHA-256 of "abc" in one padded block, by the circuit and by the library
	var block [64]byte
	copy(block[:], "abc")
	block[3] = 0x80
	block[63] = 24
	want := sha256.Sum256([]byte("abc"))
	state := sha256Block(sha256Iv, &block)
	var got [32]byte
	for i := range state {
		binary.BigEndian.PutUint32(got[4*i:], state[i])
	}
	if got != want {
		t.Fatal("sha256Block disagrees with crypto/sha256")
	}
	for _, load := range []*testLoad{newTestLoad(2, 3, 2, 1), newTestLoad(1, 0, 0, 2)} {
		evaluator := f2.NewEvaluator()
		load.define(evaluator, &load.secret, &load.aesKey, &load.chaKey)
		if err := evaluator.Err(); err != nil {
			t.Fatalf("the test load fails its own circuit: %v", err)
		}
	}
	// ChaCha20 against RFC 8439's 2.3.2 vector is checked through the reference: key 00..1f, counter 1, its nonce
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	rfcBlock := chachaReferenceNonce(&key, 1, [3]uint32{0x09000000, 0x4a000000, 0})
	if hex.EncodeToString(rfcBlock[:16]) != "10f1e7e4d13b5915500fdd1fa32071c4" {
		t.Fatal("the ChaCha20 reference disagrees with RFC 8439")
	}
}

// RFC 8439's block with any nonce, for its vector.
func chachaReferenceNonce(key *[32]byte, counter uint32, nonce [3]uint32) [64]byte {
	var s [16]uint32
	copy(s[:4], []uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574})
	for i := range 8 {
		s[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	s[12], s[13], s[14], s[15] = counter, nonce[0], nonce[1], nonce[2]
	x := s
	q := func(a, b, c, d int) {
		x[a] += x[b]
		x[d] = rotl32(x[d]^x[a], 16)
		x[c] += x[d]
		x[b] = rotl32(x[b]^x[c], 12)
		x[a] += x[b]
		x[d] = rotl32(x[d]^x[a], 8)
		x[c] += x[d]
		x[b] = rotl32(x[b]^x[c], 7)
	}
	for range 10 {
		q(0, 4, 8, 12)
		q(1, 5, 9, 13)
		q(2, 6, 10, 14)
		q(3, 7, 11, 15)
		q(0, 5, 10, 15)
		q(1, 6, 11, 12)
		q(2, 7, 8, 13)
		q(3, 4, 9, 14)
	}
	var out [64]byte
	for i := range x {
		binary.LittleEndian.PutUint32(out[4*i:], x[i]+s[i])
	}
	return out
}

func TestHonestProofsAreAccepted(t *testing.T) {
	loads := []*testLoad{
		newTestLoad(1, 0, 0, 1), // 22,696 + 512 witness bits: one chunk (every load's count is a multiple of 8)
		newTestLoad(2, 4, 1, 2), // over a chunk boundary, all three gadgets
		newTestLoad(0, 2, 0, 3), // AES alone
	}
	for _, load := range loads {
		for _, params := range []*Params{ParamsAes, ParamsChacha12} {
			for _, keep := range []bool{true, false} {
				name := fmt.Sprintf("%d-%d-%d/%s/keep=%v", load.hashes, load.blocks, load.chachas, params.name, keep)
				t.Run(name, func(t *testing.T) {
					shape := measureForTest(t, load.claim(false))
					proof := proveForTest(t, settingsFor(params, keep), load.claim(true))
					if int64(len(proof)) != shape.ProofByteCount() {
						t.Fatalf("the proof has %d octets and its shape says %d", len(proof), shape.ProofByteCount())
					}
					if err := verifyForTest(load.claim(false), shape, proof); err != nil {
						t.Fatalf("an honest proof was refused: %v (%d witness bits, %d constraints)", err, shape.WitnessBitCount, shape.ConstraintCount)
					}
					// one pass, the counts from the head
					if err := verifyForTest(load.claim(false), nil, proof); err != nil {
						t.Fatalf("an honest proof was refused with the head's counts: %v", err)
					}
					if ProofByteCountFor(shape.WitnessBitCount) != int64(len(proof)) {
						t.Fatal("ProofByteCountFor disagrees with the proof")
					}
				})
			}
		}
	}
}

// Witness counts on each side of the octet and chunk boundaries, with a circuit of plain ANDs and XORs.
func TestEdgesOfTheLayoutAreAccepted(t *testing.T) {
	for _, count := range []int{0, 1, 7, 8, 9, 640, 641, 1023 - tailBits, 1024 - tailBits, 1025 - tailBits, chunkBits - 1, chunkBits, chunkBits + 1, 2*chunkBits - tailBits, 2*chunkBits - tailBits + 1} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			claim := chainClaim(count, 5, true)
			shape := measureForTest(t, chainClaim(count, 5, false))
			if shape.WitnessBitCount != count {
				t.Fatalf("%d witness bits, wanted %d", shape.WitnessBitCount, count)
			}
			for _, keep := range []bool{true, false} {
				proof := proveForTest(t, settingsFor(nil, keep), claim) // DefaultParams: ChaCha12 in wasm, where software AES is slow
				if err := verifyForTest(chainClaim(count, 5, false), shape, proof); err != nil {
					t.Fatalf("keep=%v: an honest proof was refused: %v", keep, err)
				}
			}
		})
	}
}

// count witness bits: two inputs, then for each later wire the AND of the two before it (a witness bit), the wire being
// the one before plus that AND plus 1. The last wire's value is the statement. Memory doesn't grow with count, so it
// also makes the largest part.
func chainClaim(count int, seed uint64, prover bool) *Claim {
	r := rand.New(rand.NewPCG(seed, 9))
	inputs := [2]uint64{r.Uint64() & 1, r.Uint64() & 1}
	last := inputs[min(1, max(0, count-1))]
	if count == 0 {
		last = 0
	}
	for i, a, b := 2, inputs[1], inputs[0]; i < count; i++ {
		a, b = a^a&b^1, a
		last = a
	}
	return &Claim{
		Circuit:   "zk/vole test chain/1",
		Statement: binary.LittleEndian.AppendUint64(nil, uint64(count)<<1|last),
		Define: func(builder f2.Builder) {
			var a, b f2.Wire
			for i := range count {
				if i < 2 {
					var value uint64
					if prover {
						value = inputs[i]
					}
					a, b = builder.Input(value), a
					continue
				}
				p := f2.And(builder, a, b)
				a, b = f2.XorAll(a, p, builder.Constant(1)), a
			}
			if 0 < count {
				f2.AssertBit(builder, a, last)
			}
		},
	}
}

// The claim with n more witness bits, each 1 and asserted so, after the rest.
func withExtraBits(claim *Claim, n int, prover bool) *Claim {
	inner := claim.Define
	claim.Define = func(builder f2.Builder) {
		inner(builder)
		for range n {
			var bit uint64
			if prover {
				bit = 1
			}
			f2.AssertBit(builder, builder.Input(bit), 1)
		}
	}
	return claim
}

func TestAFalseWitnessIsNotProven(t *testing.T) {
	load := newTestLoad(1, 1, 0, 4)
	claim := load.claim(true)
	inner := claim.Define
	claim.Define = func(builder f2.Builder) {
		inner(builder)
		// one more constraint the witness fails: 1 = 0
		builder.AssertZero(builder.Constant(1))
	}
	var out bytes.Buffer
	if err := Prove(context.Background(), DefaultProveSettings(), claim, &out); !errors.Is(err, ErrUnsatisfied) {
		t.Fatalf("got %v, wanted ErrUnsatisfied", err)
	}
	if out.Len() != 0 {
		t.Fatalf("%d octets were written for an unsatisfied witness", out.Len())
	}
}

func TestAProofOfOneStatementDoesNotProveAnother(t *testing.T) {
	load := newTestLoad(1, 1, 1, 5)
	shape := measureForTest(t, load.claim(false))
	proof := proveForTest(t, DefaultProveSettings(), load.claim(true))

	other := newTestLoad(1, 1, 1, 6) // another secret and other outputs, the same shape
	otherShape := measureForTest(t, other.claim(false))
	if otherShape.WitnessBitCount != shape.WitnessBitCount || otherShape.ConstraintCount != shape.ConstraintCount {
		t.Fatal("the two loads should share a shape")
	}
	if err := verifyForTest(other.claim(false), otherShape, proof); !errors.Is(err, ErrRefused) {
		t.Fatalf("a proof was taken for another statement: %v", err)
	}
	// the same circuit and constants under another statement's bytes, or another circuit name
	claim := load.claim(false)
	claim.Statement = append(bytes.Clone(claim.Statement), 0)
	if err := verifyForTest(claim, shape, proof); !errors.Is(err, ErrRefused) {
		t.Fatalf("a proof was taken for other statement bytes: %v", err)
	}
	claim = load.claim(false)
	claim.Circuit = "zk/vole test load/2"
	if err := verifyForTest(claim, shape, proof); !errors.Is(err, ErrRefused) {
		t.Fatalf("a proof was taken under another circuit's name: %v", err)
	}
	// a shape from another claim with the same counts
	if err := verifyForTest(load.claim(false), otherShape, proof); !errors.Is(err, ErrRefused) {
		t.Fatalf("a proof was taken with another claim's shape: %v", err)
	}
}

// Every field of a proof, changed alone, is refused: each octet of the head and of every fixed field's elements, the
// first and last octet of each vector in each chunk, the masked witness's unused bits, and a few hundred single bits
// anywhere. Each verification runs on its own copy.
func TestEveryChangeOfAProofIsRefused(t *testing.T) {
	setRandomSourceForTest(t, 11)
	// over a chunk boundary, with ℓ not a multiple of 8
	load := newTestLoad(1, 1, 1, 7)
	claim := func(prover bool) *Claim { return withExtraBits(load.claim(prover), 3, prover) }
	shape := measureForTest(t, claim(false))
	proof := proveForTest(t, DefaultProveSettings(), claim(true))
	if err := verifyForTest(claim(false), shape, proof); err != nil {
		t.Fatal(err)
	}
	type change struct {
		name string
		at   int
		mask byte
	}
	var changes []change
	field := func(name string, offset int, octets int, step int) {
		for at := offset; at < offset+octets; at += step {
			changes = append(changes, change{fmt.Sprintf("%s+%d", name, at-offset), at, 1})
		}
	}
	field("head", 0, headOctets, 1)
	field("delta", offsetDelta, 16, 1)
	field("corrections hash", offsetHashCorr, 32, 1)
	field("masked witness hash", offsetHashD, 32, 1)
	field("u hash", offsetUHash, 32, 1)
	field("v hash", offsetVHash, 128*32, 16) // one octet of each element
	field("a", offsetA, 32, 1)
	field("openings", offsetOpenings, treeCount*openingOctets, 16) // one octet of each seed, two of each commitment
	length := voleLength(shape.WitnessBitCount) / 8
	witnessOctets := maskedWitnessOctets(shape.WitnessBitCount)
	at := headerOctets
	for chunk := 0; chunk*chunkOctets < length; chunk++ {
		start := chunk * chunkOctets
		size := min(chunkOctets, length-start)
		if start < witnessOctets {
			n := min(start+size, witnessOctets) - start
			changes = append(changes, change{fmt.Sprintf("chunk %d masked witness first", chunk), at, 1}, change{fmt.Sprintf("chunk %d masked witness last", chunk), at + n - 1, 1})
			at += n
		}
		for i := 1; i < treeCount; i++ {
			changes = append(changes, change{fmt.Sprintf("chunk %d correction %d first", chunk, i), at, 1}, change{fmt.Sprintf("chunk %d correction %d last", chunk, i), at + size - 1, 0x80})
			at += size
		}
	}
	if at != len(proof) {
		t.Fatalf("the layout walked %d octets of %d", at, len(proof))
	}
	// the masked witness's unused high bits
	if shape.WitnessBitCount%8 == 0 {
		t.Fatal("the load should leave unused bits in the masked witness's last octet")
	}
	lastWitnessOctet := headerOctets + witnessOctets - 1
	if witnessOctets > chunkOctets {
		lastWitnessOctet += (treeCount - 1) * chunkOctets
	}
	changes = append(changes, change{"masked witness unused bit", lastWitnessOctet, 0x80})
	r := rand.New(rand.NewPCG(3, 3))
	for range 200 {
		changes = append(changes, change{"random bit", r.IntN(len(proof)), 1 << r.IntN(8)})
	}

	var failuresLock sync.Mutex
	var failures []string
	// one goroutine a verification, as many verifications at once as there are cores
	settings := DefaultVerifySettings()
	settings.Workers = 1
	started := time.Now()
	each(len(changes), 0, func(worker int, i int) {
		c := changes[i]
		changed := bytes.Clone(proof)
		changed[c.at] ^= c.mask
		err := Verify(context.Background(), settings, claim(false), shape, bytes.NewReader(changed))
		if !errors.Is(err, ErrRefused) && !errors.Is(err, ErrMalformed) {
			failuresLock.Lock()
			failures = append(failures, fmt.Sprintf("%s (octet %d): %v", c.name, c.at, err))
			failuresLock.Unlock()
		}
		// every eighth again in one pass, the counts from the head, as the edge verifies: no early refusal there
		if i%8 == 0 {
			err := Verify(context.Background(), settings, claim(false), nil, bytes.NewReader(changed))
			if !errors.Is(err, ErrRefused) && !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrTooLarge) {
				failuresLock.Lock()
				failures = append(failures, fmt.Sprintf("%s (octet %d), one pass: %v", c.name, c.at, err))
				failuresLock.Unlock()
			}
		}
	})
	if 0 < len(failures) {
		t.Fatalf("%d of %d changed proofs were not refused: %v", len(failures), len(changes), failures)
	}
	t.Logf("%d changed proofs of %d octets, each refused, in %v on %d cores", len(changes), len(proof), time.Since(started).Round(time.Millisecond), runtime.GOMAXPROCS(0))

	// short, empty, and one octet less
	for _, n := range []int{0, headOctets - 1, headOctets, headerOctets - 1, headerOctets, len(proof) - 1} {
		if err := verifyForTest(claim(false), shape, proof[:n]); !errors.Is(err, ErrMalformed) {
			t.Fatalf("a proof cut to %d octets: %v", n, err)
		}
	}
}

func TestTheHeadIsCheckedFirst(t *testing.T) {
	load := newTestLoad(0, 1, 0, 8)
	shape := measureForTest(t, load.claim(false))
	proof := proveForTest(t, DefaultProveSettings(), load.claim(true))
	for name, change := range map[string]func(b []byte){
		"format":           func(b []byte) { b[0] = 2 },
		"unknown params":   func(b []byte) { b[1] = 9 },
		"reserved":         func(b []byte) { b[3] = 1 },
		"witness count":    func(b []byte) { binary.LittleEndian.PutUint32(b[4:], uint32(shape.WitnessBitCount+1)) },
		"constraint count": func(b []byte) { binary.LittleEndian.PutUint32(b[8:], uint32(shape.ConstraintCount-1)) },
		"reserved word":    func(b []byte) { b[13] = 1 },
	} {
		changed := bytes.Clone(proof)
		change(changed)
		// the whole proof is there to read: Verify must stop after the head
		reader := &countingReader{reader: bytes.NewReader(changed)}
		err := Verify(context.Background(), DefaultVerifySettings(), load.claim(false), shape, reader)
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
		if reader.count != headOctets {
			t.Fatalf("%s: %d octets were read before the refusal", name, reader.count)
		}
	}
	// with no shape, the head's counts: past the limits, refused after the head alone; one off, refused
	for name, change := range map[string]func(b []byte){
		"witness count past the limit":    func(b []byte) { binary.LittleEndian.PutUint32(b[4:], WitnessBitLimit+1) },
		"constraint count past the limit": func(b []byte) { binary.LittleEndian.PutUint32(b[8:], ConstraintLimit+1) },
	} {
		changed := bytes.Clone(proof)
		change(changed)
		reader := &countingReader{reader: bytes.NewReader(changed)}
		if err := Verify(context.Background(), DefaultVerifySettings(), load.claim(false), nil, reader); !errors.Is(err, ErrTooLarge) || reader.count != headOctets {
			t.Fatalf("%s: %v after %d octets", name, err, reader.count)
		}
	}
	for name, change := range map[string]func(b []byte){
		"one witness bit more":    func(b []byte) { binary.LittleEndian.PutUint32(b[4:], uint32(shape.WitnessBitCount+1)) },
		"one witness bit less":    func(b []byte) { binary.LittleEndian.PutUint32(b[4:], uint32(shape.WitnessBitCount-1)) },
		"one constraint more":     func(b []byte) { binary.LittleEndian.PutUint32(b[8:], uint32(shape.ConstraintCount+1)) },
		"one constraint less":     func(b []byte) { binary.LittleEndian.PutUint32(b[8:], uint32(shape.ConstraintCount-1)) },
		"8,192 witness bits more": func(b []byte) { binary.LittleEndian.PutUint32(b[4:], uint32(shape.WitnessBitCount+8192)) },
	} {
		changed := bytes.Clone(proof)
		change(changed)
		err := Verify(context.Background(), DefaultVerifySettings(), load.claim(false), nil, bytes.NewReader(changed))
		if !errors.Is(err, ErrRefused) && !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s, with the head's counts: %v", name, err)
		}
	}
	// a parameter set the settings don't take
	settings := DefaultVerifySettings()
	settings.ParamsIds = []byte{ParamsAes.id + ParamsChacha12.id - proof[1]}
	if err := Verify(context.Background(), settings, load.claim(false), shape, bytes.NewReader(proof)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a refused parameter set: %v", err)
	}
	// limits
	settings = DefaultVerifySettings()
	settings.WitnessBitMaxCount = shape.WitnessBitCount - 1
	reader := &countingReader{reader: bytes.NewReader(proof)}
	if err := Verify(context.Background(), settings, load.claim(false), shape, reader); !errors.Is(err, ErrTooLarge) || reader.count != 0 {
		t.Fatalf("over the witness limit: %v after %d octets", err, reader.count)
	}
}

type countingReader struct {
	reader io.Reader
	count  int
}

func (self *countingReader) Read(b []byte) (int, error) {
	n, err := self.reader.Read(b)
	self.count += n
	return n, err
}

// A circuit whose calls depend on its witness: the prover's runs disagree with the verifier's, and nothing is accepted.
func TestACircuitThatBranchesOnItsWitnessIsRefused(t *testing.T) {
	define := func(secret uint64) func(f2.Builder) {
		return func(builder f2.Builder) {
			a := builder.Input(secret)
			if a.Bit == 1 {
				builder.Input(0)
			}
			f2.AssertBit(builder, a, secret)
		}
	}
	claim := &Claim{Circuit: "zk/vole test branch/1", Statement: []byte{1}, Define: define(1)}
	verifierClaim := &Claim{Circuit: "zk/vole test branch/1", Statement: []byte{1}, Define: define(0)}
	shape := measureForTest(t, verifierClaim)
	proof := proveForTest(t, DefaultProveSettings(), claim)
	if err := verifyForTest(verifierClaim, shape, proof); err == nil {
		t.Fatal("a proof from a run with other calls was accepted")
	}
}

// The soundness bounds of SECURITY.md section 4 at the largest part any build accepts.
func TestTheSoundnessBoundsHoldForTheLargestPart(t *testing.T) {
	length := voleLength(WitnessBitLimit)
	// the VOLE check: two independent almost-uniform hashes of n blocks each, masked: (n/2^128)^2
	n := (length - hashMaskBits) / 128
	voleBound := 2*log2(float64(n)) - 2*128
	if -144 < voleBound {
		t.Fatalf("the VOLE check's bound is 2^%.1f, above FAEST's 2^-(λ+16) = 2^-144", voleBound)
	}
	// QuickSilver: both batches vanish (t/2^128)^2, the combination 2^-128, the final equation of degree 2 in Δ 2·2^-128
	batchBound := 2*log2(float64(ConstraintLimit)) - 256
	quicksilver := log2(pow2(batchBound) + pow2(-128) + 2*pow2(-128))
	if -125 < quicksilver {
		t.Fatalf("QuickSilver's bound is 2^%.2f", quicksilver)
	}
	// Δ: all 128 bits from the transcript in every release set
	for _, params := range []*Params{ParamsAes, ParamsChacha12} {
		if params.deltaBits != 128 || treeDepth*treeCount != 128 {
			t.Fatalf("%s: Δ has %d bits", params.name, params.deltaBits)
		}
	}
	// sizes at the limit fit the head's 32-bit counts and a proof's length an int64
	if uint64(WitnessBitLimit) > 1<<32-1 || uint64(ConstraintLimit) > 1<<32-1 || proofByteCount(WitnessBitLimit) <= 0 {
		t.Fatal("a limit doesn't fit the format")
	}
	t.Logf("at %d witness bits: VOLE check 2^%.1f, QuickSilver 2^%.2f per hash query; proof %d octets", WitnessBitLimit, voleBound, quicksilver, proofByteCount(WitnessBitLimit))
}

func log2(x float64) float64 {
	return math.Log2(x)
}

func pow2(e float64) float64 {
	return math.Pow(2, e)
}

func TestProvingStopsWhenItsContextEnds(t *testing.T) {
	load := newTestLoad(16, 64, 0, 9)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	settings := DefaultProveSettings()
	settings.RowMemoryMaxByteCount = 0
	var once sync.Once
	var cancelled time.Time
	settings.Progress = func(done uint64, total uint64) {
		if 2 <= done {
			once.Do(func() {
				cancelled = time.Now()
				cancel()
			})
		}
	}
	var out bytes.Buffer
	err := Prove(ctx, settings, load.claim(true), &out)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, wanted context.Canceled", err)
	}
	if took := time.Since(cancelled); 500*time.Millisecond < took {
		t.Fatalf("proving went on for %v after its context ended", took)
	}
}

// A proof's bytes from fixed randomness: every build (amd64 with and without PCLMULQDQ, purego, arm64 under qemu, js/wasm)
// must give these, so each verifies what any other proves. A change here is a change of format 1.
func TestProofVectorsAreTheSameOnEveryBuild(t *testing.T) {
	want := map[string]string{
		// linux/amd64 with PCLMULQDQ and linux/arm64 purego under qemu gave these first, on 2026-12-24
		"aes-128-ctr": "9195e4d688736b10911fc31e7327fb74b37c1e85cb7a6a0c727a4b0500465c26",
		"chacha12":    "c898fbb3269663a32dbaf64d73a23f98237471f4a5cd446d2f6292dbec16704d",
	}
	for _, params := range []*Params{ParamsAes, ParamsChacha12} {
		setRandomSourceForTest(t, 42)
		load := newTestLoad(1, 1, 1, 10)
		proof := proveForTest(t, settingsFor(params, true), load.claim(true))
		digest := sha256.Sum256(proof)
		got := hex.EncodeToString(digest[:])
		t.Logf("%s on %s/%s (carryless instruction %v): %s", params.name, runtime.GOOS, runtime.GOARCH, hardwareMul, got)
		if want[params.name] != "" && got != want[params.name] {
			t.Fatalf("%s: proof digest %s, wanted %s", params.name, got, want[params.name])
		}
		// the same randomness in the streaming mode gives the same proof
		setRandomSourceForTest(t, 42)
		streamed := proveForTest(t, settingsFor(params, false), load.claim(true))
		if !bytes.Equal(streamed, proof) {
			t.Fatalf("%s: the streaming prover's proof differs from the one that keeps its columns", params.name)
		}
	}
}

func TestTransposeMovesEachBit(t *testing.T) {
	r := rand.New(rand.NewPCG(4, 4))
	var columns [128][]byte
	size := 256
	for c := range columns {
		columns[c] = make([]byte, size)
		for i := range columns[c] {
			columns[c][i] = byte(r.Uint32())
		}
	}
	rows := make([]gf, 8*size)
	transposeColumns(&columns, size, rows, 3)
	for row := range rows {
		for c := range 128 {
			if rows[row][c/64]>>(c%64)&1 != uint64(columns[c][row/8]>>(row%8))&1 {
				t.Fatalf("row %d's bit %d is not column %d's bit %d", row, c, c, row)
			}
		}
	}
}

func TestChachaMatchesRfc8439(t *testing.T) {
	// RFC 8439 2.3.2's block: the round function with 20 rounds and a 32-octet key
	s := &chachaStream{rounds: 20}
	s.in = [16]uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}
	for i := range 8 {
		s.in[4+i] = uint32(4*i) | uint32(4*i+1)<<8 | uint32(4*i+2)<<16 | uint32(4*i+3)<<24
	}
	s.in[12], s.in[13], s.in[14], s.in[15] = 1, 0x09000000, 0x4a000000, 0
	out := make([]byte, 128)
	s.read(out)
	want := "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
	if hex.EncodeToString(out[:64]) != want {
		t.Fatalf("got %x", out[:64])
	}
	if s.in[12] != 3 {
		t.Fatal("the counter didn't advance a block at a time")
	}
	// the 16-octet key's constants
	seed, iv := [16]byte{1}, [16]byte{2}
	c := newChachaStream(&seed, &iv, 12)
	if c.in[1] != 0x3120646e || c.in[2] != 0x79622d36 || c.in[8] != 1 || c.in[12] != 0 || c.in[13] != 2 {
		t.Fatal("the 16-octet key's state is not as documented")
	}
}

// Tree openings: every leaf but the hidden one rebuilds to the prover's seed and commitment.
func TestTreesOpenAllButOneLeaf(t *testing.T) {
	setRandomSourceForTest(t, 5)
	var iv [16]byte
	trees, err := newProverTrees(&iv, randomSource)
	if err != nil {
		t.Fatal(err)
	}
	for _, hidden := range []int{0, 1, 128, 255, 77} {
		path, commitment := trees.open(3, hidden)
		var seeds [leafCount][16]byte
		var commitments [leafCount][32]byte
		rebuildTree(&iv, 3, hidden, &path, &commitment, &seeds, &commitments)
		for j := range leafCount {
			if commitments[j] != trees.commitments[3][j] {
				t.Fatalf("hidden %d: leaf %d's commitment differs", hidden, j)
			}
			if j != hidden && seeds[j] != *trees.leafSeed(3, j) {
				t.Fatalf("hidden %d: leaf %d's seed differs", hidden, j)
			}
		}
		if seeds[hidden] != ([16]byte{}) {
			t.Fatal("the hidden leaf's seed is known")
		}
	}
}
