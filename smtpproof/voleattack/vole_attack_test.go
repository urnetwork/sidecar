// The proof system's own attacks (plan/MAIL-PROOF-TESTS.md, section B), written from plan/PROOF-V2.md's
// format 1 and not from zk/vole's code: each proof is changed at the offsets of PROOF-V2.md section 3, so a
// field the package's own decoder leaves out of a check is still changed here. The claims are small circuits
// of zk/f2's own, two chunks long; the part circuits' claims run the same attacks in smtpproof's forged_proof_test.go.

package voleattack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/zk/f2"
	"github.com/urnetwork/sidecar/zk/vole"
)

// Format 1's head and fixed fields, by offset (PROOF-V2.md section 3).
const (
	testVoleFormat        = 0
	testVoleParams        = 1
	testVoleReserved      = 2
	testVoleWitnessCount  = 4
	testVoleConstraints   = 8
	testVoleReserved2     = 12
	testVoleIv            = 16
	testVoleDelta         = 32
	testVoleCorrections   = 48
	testVoleWitnessHash   = 80
	testVoleUHash         = 112
	testVoleVHash         = 144
	testVoleQuickSilver   = 4240
	testVoleTrees         = 4272
	testVoleTreeBytes     = 8*16 + 32
	testVoleChunks        = 6832
	testVoleChunkBits     = 32768
	testVoleTreeCount     = 16
	testVoleCorrectionsOf = 15
)

// A named range of a proof's octets.
type testVoleField struct {
	name  string
	start int
	end   int
}

// Every field of a proof of shape, each chunk's masked witness and corrections at both ends.
func testVoleFields(shape *vole.Shape) []*testVoleField {
	fields := []*testVoleField{
		{"format", testVoleFormat, testVoleFormat + 1},
		{"parameter set", testVoleParams, testVoleParams + 1},
		{"reserved", testVoleReserved, testVoleReserved + 2},
		{"witness bit count", testVoleWitnessCount, testVoleWitnessCount + 4},
		{"constraint count", testVoleConstraints, testVoleConstraints + 4},
		{"second reserved", testVoleReserved2, testVoleReserved2 + 4},
		{"iv", testVoleIv, testVoleIv + 16},
		{"delta", testVoleDelta, testVoleDelta + 16},
		{"corrections' hash", testVoleCorrections, testVoleCorrections + 32},
		{"masked witness's hash", testVoleWitnessHash, testVoleWitnessHash + 32},
		{"the VOLE check's hashes of u", testVoleUHash, testVoleUHash + 32},
		{"the VOLE check's first column", testVoleVHash, testVoleVHash + 32},
		{"the VOLE check's last column", testVoleQuickSilver - 32, testVoleQuickSilver},
		{"a0", testVoleQuickSilver, testVoleQuickSilver + 16},
		{"a1", testVoleQuickSilver + 16, testVoleQuickSilver + 32},
	}
	for tree := range testVoleTreeCount {
		at := testVoleTrees + tree*testVoleTreeBytes
		fields = append(fields,
			&testVoleField{fmt.Sprintf("tree %d's first path seed", tree), at, at + 16},
			&testVoleField{fmt.Sprintf("tree %d's last path seed", tree), at + 7*16, at + 8*16},
			&testVoleField{fmt.Sprintf("tree %d's hidden leaf commitment", tree), at + 8*16, at + testVoleTreeBytes},
		)
	}
	at := testVoleChunks
	length := testVoleLength(shape.WitnessBitCount)
	for chunk, first := 0, 0; first < length; chunk, first = chunk+1, first+testVoleChunkBits {
		positions := min(testVoleChunkBits, length-first)
		masked := (max(0, min(positions, shape.WitnessBitCount-first)) + 7) / 8
		if 0 < masked {
			fields = append(fields,
				&testVoleField{fmt.Sprintf("chunk %d's first masked witness octet", chunk), at, at + 1},
				&testVoleField{fmt.Sprintf("chunk %d's last masked witness octet", chunk), at + masked - 1, at + masked},
			)
		}
		at += masked
		for i := range testVoleCorrectionsOf {
			fields = append(fields,
				&testVoleField{fmt.Sprintf("chunk %d's correction %d, first octet", chunk, i), at, at + 1},
				&testVoleField{fmt.Sprintf("chunk %d's correction %d, last octet", chunk, i), at + positions/8 - 1, at + positions/8},
			)
			at += positions / 8
		}
	}
	return fields
}

// L: the witness bits and 384 more, rounded up to a multiple of 1,024.
func testVoleLength(witnessBits int) int {
	return (witnessBits + 384 + 1023) / 1024 * 1024
}

// Where a lying prover's witness breaks testVoleCircuit, each lie breaking the constraints its name says and no
// other. The honest prover is the lie with nothing set.
type testVoleLie struct {
	name string
	// The statement's first octet, which the S-box's inverse is of.
	first byte
	// Flips both x and y of these statement bits, or y alone.
	both []int
	one  []int
	// The chain's AND at this statement bit gives the other bit; -1 for none.
	and int
	// The inverse given instead of the true one.
	inverse func(x byte) byte
}

func testVoleLies() []*testVoleLie {
	// testVoleStatement: octet 0 is first, octet 1 is 48 (bit 9 is 0), octet 2 is 85 (bit 16 is 1, bit 17 is
	// 0), and the last octet's bit 7 is 0, so the chain's end doesn't hang on the bits a lie changes
	return []*testVoleLie{
		{name: "only the first constraint, a product", first: 11, both: []int{0}, and: -1},
		{name: "only an assertion that a value is zero", first: 11, one: []int{17}, and: -1},
		{name: "two products wrong alike", first: 11, both: []int{1, 9}, and: -1},
		{name: "only an AND gate's output", first: 11, and: 5},
		{name: "the inverse wrong, both of the S-box's equations", first: 11, and: -1, inverse: func(x byte) byte { return x }},
		// for 0 the first equation holds whatever the inverse, so only the S-box's last constraint breaks
		{name: "only one of the S-box's equations", first: 0, and: -1, inverse: func(x byte) byte { return 1 }},
	}
}

// A circuit over the statement's bits: each bit is the product of two witness bits that are held equal, a chain
// of ANDs and ORs runs over them and ends at a public bit, an octet's inverse is proven as the S-box proves it,
// and one bit more leaves the witness's last octet part full. So the proof spans two chunks and has every kind
// of constraint. The prover's witness follows lie; the verifier's claim has none.
func testVoleCircuit(statement []byte, prover bool, lie *testVoleLie) *vole.Claim {
	if lie == nil {
		lie = &testVoleLie{and: -1}
	}
	flip := map[int]uint64{}
	for _, i := range lie.both {
		flip[i] = 3
	}
	for _, i := range lie.one {
		flip[i] = 2
	}
	return &vole.Claim{
		Circuit:   "smtpproof/test-attacks/1",
		Statement: bytes.Clone(statement),
		Define: func(builder f2.Builder) {
			chain := builder.Constant(1)
			for i := range len(statement) * 8 {
				bit := uint64(statement[i/8]>>(i%8)) & 1
				x := builder.Input(bit ^ flip[i]&1)
				y := builder.Input(bit ^ flip[i]>>1&1)
				builder.AssertProduct(x, y, builder.Constant(bit))
				f2.AssertEqual(builder, x, y)
				// f2.And, with a lie
				product := chain.Bit & x.Bit
				if i == lie.and {
					product ^= 1
				}
				and := builder.Input(product)
				builder.AssertProduct(chain, x, and)
				chain = f2.Or(builder, and, y)
			}
			builder.AssertZero(f2.Xor(chain, builder.Constant(testVoleChainOf(statement))))
			var octet, inverse [8]f2.Wire
			for i := range octet {
				octet[i] = builder.Constant(uint64(statement[0]>>i) & 1)
			}
			value := testGf8Inverse(statement[0])
			if lie.inverse != nil {
				value = lie.inverse(statement[0])
			}
			if !prover {
				value = 0
			}
			for i := range inverse {
				inverse[i] = builder.Input(uint64(value>>i) & 1)
			}
			square, inverseSquare := testGf8Square(builder, &octet), testGf8Square(builder, &inverse)
			builder.AssertGf8Product(&square, &inverse, &octet)
			builder.AssertGf8Product(&octet, &inverseSquare, &inverse)
			f2.AssertEqual(builder, f2.And(builder, chain, builder.Constant(1)), chain)
		},
	}
}

// The chain's end: chain = chain x + y, with x = y the statement's bit.
func testVoleChainOf(statement []byte) uint64 {
	chain := uint64(1)
	for i := range len(statement) * 8 {
		bit := uint64(statement[i/8]>>(i%8)) & 1
		chain = (chain & bit) | bit
	}
	return chain
}

// x^254 in AES's field: x's inverse, 0 for 0.
func testGf8Inverse(x byte) byte {
	product := func(a byte, b byte) (p byte) {
		for range 8 {
			p ^= a & -(b & 1)
			a = a<<1 ^ 0x1b&-(a>>7)
			b >>= 1
		}
		return
	}
	y := byte(1)
	for i := 7; 0 <= i; i-- {
		y = product(y, y)
		if 254>>i&1 == 1 {
			y = product(y, x)
		}
	}
	return y
}

// A square in AES's field, which is linear in the bits: each output bit the XOR of the input bits whose
// square has that bit.
func testGf8Square(builder f2.Builder, x *[8]f2.Wire) [8]f2.Wire {
	var out [8]f2.Wire
	for i := range out {
		out[i] = builder.Constant(0)
	}
	for j := range 8 {
		square := uint16(1) << (2 * j)
		for k := 14; 8 <= k; k-- {
			if square>>k&1 == 1 {
				square ^= 0x11b << (k - 8)
			}
		}
		for i := range 8 {
			if square>>i&1 == 1 {
				out[i] = f2.Xor(out[i], x[j])
			}
		}
	}
	return out
}

// testVoleCircuit's statement of octets: octet i is 37 i + 11, octet 0 is first.
func testVoleStatement(octets int, first byte) []byte {
	statement := make([]byte, octets)
	for i := range statement {
		statement[i] = byte(i*37 + 11)
	}
	statement[0] = first
	return statement
}

// A statement, its claims for the prover and the verifier, and its shape.
type testVoleCase struct {
	statement []byte
	prover    *vole.Claim
	verifier  *vole.Claim
	shape     *vole.Shape
}

func newTestVoleCase(t *testing.T, octets int, lie *testVoleLie) *testVoleCase {
	t.Helper()
	first := byte(11)
	if lie != nil {
		first = lie.first
	}
	statement := testVoleStatement(octets, first)
	c := &testVoleCase{statement: statement, prover: testVoleCircuit(statement, true, lie), verifier: testVoleCircuit(statement, false, nil)}
	shape, err := vole.Measure(context.Background(), c.verifier)
	if err != nil {
		t.Fatal(err)
	}
	c.shape = shape
	return c
}

// The default settings in params, or in the default set for nil.
func testVoleSettings(params *vole.Params) *vole.ProveSettings {
	settings := vole.DefaultProveSettings()
	if params != nil {
		settings.Params = params
	}
	return settings
}

func (self *testVoleCase) prove(t *testing.T, settings *vole.ProveSettings) []byte {
	t.Helper()
	var proof bytes.Buffer
	if err := vole.Prove(context.Background(), settings, self.prover, &proof); err != nil {
		t.Fatal(err)
	}
	if int64(proof.Len()) != self.shape.ProofByteCount() {
		t.Fatalf("a proof of %d octets, its shape says %d", proof.Len(), self.shape.ProofByteCount())
	}
	return proof.Bytes()
}

// Verifies proof twice, with the measured shape and with none, as the edge's one pass does, where the counts come
// from the proof's own head. Nil only if both accept; a proof one way takes and the other refuses is an error of
// its own, since both must agree.
func (self *testVoleCase) verify(proof []byte) error {
	return testVoleVerifyBoth(vole.DefaultVerifySettings(), self.verifier, self.shape, proof)
}

func testVoleVerifyBoth(settings *vole.VerifySettings, claim *vole.Claim, shape *vole.Shape, proof []byte) error {
	measured := vole.Verify(context.Background(), settings, claim, shape, bytes.NewReader(proof))
	headed := vole.Verify(context.Background(), settings, claim, nil, bytes.NewReader(proof))
	switch {
	case measured == nil && headed == nil:
		return nil
	// one way accepted: an error of no kind the package has, so that no test reads it as a refusal
	case measured == nil:
		return fmt.Errorf("with the measured shape: ACCEPTED; with no shape: %v", headed)
	case headed == nil:
		return fmt.Errorf("with no shape: ACCEPTED; with the measured shape: %v", measured)
	}
	return measured
}

// 1,280 octets: 40,969 witness bits, two chunks, the second short, the last masked octet one bit full.
const testVoleOctets = 1280

func TestVoleCaseHasTheShapeTheAttacksNeed(t *testing.T) {
	c := newTestVoleCase(t, testVoleOctets, nil)
	if got, want := c.shape.WitnessBitCount, testVoleOctets*8*4+8+1; got != want {
		t.Errorf("%d witness bits, want %d", got, want)
	}
	if c.shape.WitnessBitCount%8 == 0 {
		t.Error("the last masked octet is full: no unused bit to change")
	}
	if length := testVoleLength(c.shape.WitnessBitCount); length <= testVoleChunkBits || length%testVoleChunkBits == 0 {
		t.Errorf("L is %d: not two chunks with a short last one", length)
	}
	proof := c.prove(t, testVoleSettings(nil))
	if err := c.verify(proof); err != nil {
		t.Fatalf("an honest proof: %v", err)
	}
	if got := int(binary.LittleEndian.Uint32(proof[testVoleWitnessCount:])); got != c.shape.WitnessBitCount {
		t.Errorf("the head says %d witness bits, the shape %d", got, c.shape.WitnessBitCount)
	}
	if got := int(binary.LittleEndian.Uint32(proof[testVoleConstraints:])); got != c.shape.ConstraintCount {
		t.Errorf("the head says %d constraints, the shape %d", got, c.shape.ConstraintCount)
	}
	fields := testVoleFields(c.shape)
	if last := fields[len(fields)-1]; last.end != len(proof) {
		t.Errorf("the format's fields end at %d, the proof at %d", last.end, len(proof))
	}
}

// One change of a proof: octet at, XORed with mask.
type testVoleChange struct {
	name string
	at   int
	mask byte
}

// The changes of B1 in five pieces, each a test of its own that fits bin/t's ten minutes and a short lane's three
// on this machine (each logs its count and time). Together they hold every field of testVoleFields at both ends,
// with the lowest and the highest bit, and more within each field as each piece says.
func testVoleChanges(shape *vole.Shape, fields []string) []*testVoleChange {
	var changes []*testVoleChange
	ends := func(field *testVoleField) {
		for _, at := range []int{field.start, field.end - 1} {
			for _, mask := range []byte{0x01, 0x80} {
				changes = append(changes, &testVoleChange{field.name, at, mask})
			}
		}
	}
	for _, field := range testVoleFields(shape) {
		for _, prefix := range fields {
			if strings.HasPrefix(field.name, prefix) {
				ends(field)
				break
			}
		}
	}
	return changes
}

// Every octet of a range, each at bit (octet's index mod 8), every step octets.
func testVoleEveryOctet(name string, start int, end int, step int) []*testVoleChange {
	var changes []*testVoleChange
	for at := start; at < end; at += step {
		changes = append(changes, &testVoleChange{fmt.Sprintf("%s, octet %d", name, at-start), at, 1 << ((at - start) % 8)})
	}
	return changes
}

// Verifies each change of proof on its own copy, with the measured shape and with none, as many at once as there are
// cores, each with one worker; every one must be refused both ways with one of the package's errors.
func testVoleRefusesChanges(t *testing.T, c *testVoleCase, proof []byte, changes []*testVoleChange) {
	t.Helper()
	started := time.Now()
	settings := vole.DefaultVerifySettings()
	settings.Workers = 1
	var lock sync.Mutex
	var failures []string
	next := make(chan *testVoleChange)
	var group sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		group.Add(1)
		go func() {
			defer group.Done()
			for change := range next {
				forged := bytes.Clone(proof)
				forged[change.at] ^= change.mask
				err := testVoleVerifyBoth(settings, c.verifier, c.shape, forged)
				if err == nil || !errors.Is(err, vole.ErrRefused) && !errors.Is(err, vole.ErrMalformed) && !errors.Is(err, vole.ErrTooLarge) {
					lock.Lock()
					failures = append(failures, fmt.Sprintf("%s (octet %d, mask %#x): %v", change.name, change.at, change.mask, err))
					lock.Unlock()
				}
			}
		}()
	}
	for _, change := range changes {
		next <- change
	}
	close(next)
	group.Wait()
	sort.Strings(failures)
	for _, failure := range failures {
		if strings.HasSuffix(failure, "<nil>") {
			t.Errorf("ACCEPTED: %s", failure)
		} else {
			t.Errorf("not one of the package's refusals: %s", failure)
		}
	}
	t.Logf("%d changes of a proof of %d octets, %d not refused, in %v on %d cores", len(changes), len(proof), len(failures), time.Since(started).Round(time.Millisecond), runtime.GOMAXPROCS(0))
}

func newTestVoleChangeCase(t *testing.T) (*testVoleCase, []byte) {
	c := newTestVoleCase(t, testVoleOctets, nil)
	return c, c.prove(t, testVoleSettings(nil))
}

// B1, piece 1: every bit of the head's 16 octets before iv, 128 changes, and the head's fields at both ends.
func TestVoleRefusesEveryChangeOfTheHead(t *testing.T) {
	c, proof := newTestVoleChangeCase(t)
	var changes []*testVoleChange
	for at := range testVoleIv {
		for bit := range 8 {
			changes = append(changes, &testVoleChange{fmt.Sprintf("head, octet %d", at), at, 1 << bit})
		}
	}
	testVoleRefusesChanges(t, c, proof, append(changes, testVoleChanges(c.shape, []string{"format", "parameter set", "reserved", "witness bit count", "constraint count", "second reserved"})...))
}

// B1, piece 2: every octet of iv, Δ, the hashes, a0 and a1, and each 16-octet element of Ṽ.
func TestVoleRefusesEveryChangeOfTheChecks(t *testing.T) {
	c, proof := newTestVoleChangeCase(t)
	changes := testVoleEveryOctet("iv to Ũ", testVoleIv, testVoleVHash, 1)
	changes = append(changes, testVoleEveryOctet("Ṽ", testVoleVHash, testVoleQuickSilver, 16)...)
	changes = append(changes, testVoleEveryOctet("Ṽ, last octet of an element", testVoleVHash+15, testVoleQuickSilver, 16)...)
	changes = append(changes, testVoleEveryOctet("a0 and a1", testVoleQuickSilver, testVoleTrees, 1)...)
	testVoleRefusesChanges(t, c, proof, append(changes, testVoleChanges(c.shape, []string{"iv", "delta", "corrections' hash", "masked witness's hash", "the VOLE check", "a0", "a1"})...))
}

// B1, piece 3: each tree's 8 path seeds at their first and last octet, and its hidden leaf's commitment at every
// fourth octet.
func TestVoleRefusesEveryChangeOfTheOpenings(t *testing.T) {
	c, proof := newTestVoleChangeCase(t)
	var changes []*testVoleChange
	for tree := range testVoleTreeCount {
		at := testVoleTrees + tree*testVoleTreeBytes
		for seed := range 8 {
			changes = append(changes,
				&testVoleChange{fmt.Sprintf("tree %d, seed %d, first octet", tree, seed), at + 16*seed, 0x01},
				&testVoleChange{fmt.Sprintf("tree %d, seed %d, last octet", tree, seed), at + 16*seed + 15, 0x80})
		}
		changes = append(changes, testVoleEveryOctet(fmt.Sprintf("tree %d's leaf commitment", tree), at+8*16, at+testVoleTreeBytes, 4)...)
	}
	testVoleRefusesChanges(t, c, proof, append(changes, testVoleChanges(c.shape, []string{"tree "})...))
}

// B1, piece 4: each chunk's masked witness and 15 corrections at their first, middle and last octet, every unused
// bit of the last masked octet, and the first and last octet on both sides of each boundary between chunks.
func TestVoleRefusesEveryChangeOfTheChunks(t *testing.T) {
	c, proof := newTestVoleChangeCase(t)
	changes := testVoleChanges(c.shape, []string{"chunk "})
	// each vector's middle, between its first octet's field and its last's, which follows it
	fields := testVoleFields(c.shape)
	for i, field := range fields {
		if strings.HasPrefix(field.name, "chunk ") && strings.Contains(field.name, "first") {
			middle := (field.start + fields[i+1].end) / 2
			changes = append(changes, &testVoleChange{field.name + ", the vector's middle", middle, 0x10})
		}
	}
	// the last masked octet's unused bits: ℓ mod 8 bits are used
	length := testVoleLength(c.shape.WitnessBitCount)
	last := testVoleChunks + c.shape.WitnessBitCount/8
	if length > testVoleChunkBits {
		// the masked witness of chunk 0 is whole, then its corrections, then chunk 1's masked witness
		last += testVoleCorrectionsOf * testVoleChunkBits / 8
	}
	for bit := c.shape.WitnessBitCount % 8; bit < 8; bit++ {
		changes = append(changes, &testVoleChange{fmt.Sprintf("the last masked octet's unused bit %d", bit), last, 1 << bit})
	}
	testVoleRefusesChanges(t, c, proof, changes)
}

// B1, piece 5: 512 bits anywhere in the proof, from a seed the run logs, so that runs cover more than one; a failure
// repeats with SMTPPROOF_VOLE_SEED set to the seed.
func TestVoleRefusesRandomChangesOfAProof(t *testing.T) {
	c, proof := newTestVoleChangeCase(t)
	seed := uint64(time.Now().UnixNano())
	if value := os.Getenv("SMTPPROOF_VOLE_SEED"); value != "" {
		var err error
		if seed, err = strconv.ParseUint(value, 10, 64); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("seed %d", seed)
	r := mathrand.New(mathrand.NewPCG(seed, seed))
	var changes []*testVoleChange
	for range 512 {
		at := r.IntN(len(proof))
		changes = append(changes, &testVoleChange{"a random bit", at, 1 << r.IntN(8)})
	}
	testVoleRefusesChanges(t, c, proof, changes)
}

// B2: a proof cut at each field's start and end, and empty, is malformed. Verify reads exactly the proof's
// octets and never past them: a longer stream is the edge's to refuse (D), and Verify leaves its rest unread.
func TestVoleReadsExactlyTheProof(t *testing.T) {
	c := newTestVoleCase(t, testVoleOctets, nil)
	proof := c.prove(t, testVoleSettings(nil))
	cuts := map[int]bool{0: true, len(proof) - 1: true}
	for _, field := range testVoleFields(c.shape) {
		cuts[field.start], cuts[field.end] = true, true
	}
	delete(cuts, len(proof))
	for cut := range cuts {
		if err := c.verify(proof[:cut]); !errors.Is(err, vole.ErrMalformed) {
			t.Errorf("cut at %d: %v, want malformed", cut, err)
		}
	}
	for _, shape := range []*vole.Shape{c.shape, nil} {
		longer := bytes.NewReader(append(bytes.Clone(proof), 0xa5, 0x5a))
		if err := vole.Verify(context.Background(), vole.DefaultVerifySettings(), c.verifier, shape, longer); err != nil {
			t.Fatalf("an honest proof with two octets after it, shape %v: %v", shape != nil, err)
		}
		if longer.Len() != 2 {
			t.Errorf("shape %v: Verify read %d octets past the proof", shape != nil, 2-longer.Len())
		}
	}
	if got := vole.ProofByteCountFor(c.shape.WitnessBitCount); got != int64(len(proof)) {
		t.Errorf("ProofByteCountFor gives %d octets, the proof has %d", got, len(proof))
	}
}

// B2, B3: a head that names another format, parameter set, reserved value or count is malformed. The weak set
// of the test hooks is malformed to every release verifier.
func TestVoleRefusesAHeadItDoesNotTake(t *testing.T) {
	c := newTestVoleCase(t, testVoleOctets, nil)
	proof := c.prove(t, testVoleSettings(nil))
	count := func(at int, value uint32) func(head []byte) {
		return func(head []byte) { binary.LittleEndian.PutUint32(head[at:], value) }
	}
	octet := func(at int, value byte) func(head []byte) {
		return func(head []byte) { head[at] = value }
	}
	ell, constraints := uint32(c.shape.WitnessBitCount), uint32(c.shape.ConstraintCount)
	heads := map[string]func(head []byte){
		"format 0":                   octet(testVoleFormat, 0),
		"format 2":                   octet(testVoleFormat, 2),
		"parameter set 0":            octet(testVoleParams, 0),
		"parameter set 3":            octet(testVoleParams, 3),
		"the weak set 0xf4":          octet(testVoleParams, 0xf4),
		"parameter set 255":          octet(testVoleParams, 255),
		"reserved 1":                 octet(testVoleReserved, 1),
		"reserved's second octet 1":  octet(testVoleReserved+1, 1),
		"second reserved 1":          octet(testVoleReserved2+3, 1),
		"one witness bit more":       count(testVoleWitnessCount, ell+1),
		"one witness bit fewer":      count(testVoleWitnessCount, ell-1),
		"past the witness limit":     count(testVoleWitnessCount, vole.WitnessBitLimit+1),
		"every witness bit there is": count(testVoleWitnessCount, 1<<32-1),
		"no witness bit":             count(testVoleWitnessCount, 0),
		"one constraint more":        count(testVoleConstraints, constraints+1),
		"one constraint fewer":       count(testVoleConstraints, constraints-1),
		"past the constraint limit":  count(testVoleConstraints, vole.ConstraintLimit+1),
	}
	for name, change := range heads {
		forged := bytes.Clone(proof)
		change(forged)
		if err := c.verify(forged); !errors.Is(err, vole.ErrMalformed) && !errors.Is(err, vole.ErrTooLarge) {
			t.Errorf("%s: %v, want malformed", name, err)
		}
	}
}

// B3: the verifier takes the parameter sets it names and no other, and a proof's set is the one it was made in.
func TestVoleTakesOnlyTheParameterSetsItNames(t *testing.T) {
	c := newTestVoleCase(t, testVoleOctets, nil)
	sets := []*vole.Params{vole.ParamsAes, vole.ParamsChacha12}
	for i, params := range sets {
		other := sets[1-i]
		proof := c.prove(t, testVoleSettings(params))
		if proof[testVoleParams] != params.Id() {
			t.Fatalf("a proof in set %d names set %d", params.Id(), proof[testVoleParams])
		}
		verify := func(ids ...byte) error {
			settings := vole.DefaultVerifySettings()
			settings.ParamsIds = ids
			return testVoleVerifyBoth(settings, c.verifier, c.shape, proof)
		}
		if err := verify(params.Id()); err != nil {
			t.Errorf("set %d, taking only it: %v", params.Id(), err)
		}
		if err := verify(other.Id()); !errors.Is(err, vole.ErrMalformed) {
			t.Errorf("set %d, taking only %d: %v, want malformed", params.Id(), other.Id(), err)
		}
		// the same octets read in the other set are another proof
		relabeled := bytes.Clone(proof)
		relabeled[testVoleParams] = other.Id()
		if err := c.verify(relabeled); !errors.Is(err, vole.ErrRefused) {
			t.Errorf("set %d's proof labeled %d: %v, want refused", params.Id(), other.Id(), err)
		}
	}
}

// B4: the proof of one statement held against the same circuit over another statement, changed at each of
// its octets in turn, against a circuit of another name, against a statement one octet longer, and against
// another claim's shape.
func TestVoleBindsTheWholeStatement(t *testing.T) {
	c := newTestVoleCase(t, 64, nil)
	proof := c.prove(t, testVoleSettings(nil))
	verify := func(claim *vole.Claim) error {
		shape, err := vole.Measure(context.Background(), claim)
		if err != nil {
			t.Fatal(err)
		}
		return testVoleVerifyBoth(vole.DefaultVerifySettings(), claim, shape, proof)
	}
	for i := range c.statement {
		statement := bytes.Clone(c.statement)
		statement[i] ^= 0x10
		if err := verify(testVoleCircuit(statement, false, nil)); err == nil {
			t.Errorf("statement octet %d changed: ACCEPTED", i)
		}
	}
	renamed := testVoleCircuit(c.statement, false, nil)
	renamed.Circuit = "smtpproof/test-attacks/2"
	if err := verify(renamed); err == nil {
		t.Error("another circuit's name: ACCEPTED")
	}
	// the statement's octets go in whole, so a statement one octet longer is another claim even where the
	// circuit reads only what it read before
	longer := testVoleCircuit(c.statement, false, nil)
	longer.Statement = append(bytes.Clone(c.statement), 0)
	if err := verify(longer); err == nil {
		t.Error("a statement one octet longer, the circuit the same: ACCEPTED")
	}
	// a shape that is another claim's, as from a stale cache
	other := newTestVoleCase(t, 65, nil)
	if err := vole.Verify(context.Background(), vole.DefaultVerifySettings(), c.verifier, other.shape, bytes.NewReader(proof)); err == nil {
		t.Error("another claim's shape: ACCEPTED")
	}
}

// B5: a proof made of two honest proofs of one claim, each field from the other in turn, and the first octets
// of one with the rest of the other at each fixed field's end.
func TestVoleRefusesAProofMadeOfTwo(t *testing.T) {
	c := newTestVoleCase(t, testVoleOctets, nil)
	first, second := c.prove(t, testVoleSettings(nil)), c.prove(t, testVoleSettings(nil))
	if bytes.Equal(first, second) {
		t.Fatal("two proofs of one claim are the same octets")
	}
	for _, field := range testVoleFields(c.shape) {
		if bytes.Equal(first[field.start:field.end], second[field.start:field.end]) {
			// the head and the counts are the claim's
			continue
		}
		mixed := bytes.Clone(first)
		copy(mixed[field.start:field.end], second[field.start:field.end])
		if err := c.verify(mixed); err == nil {
			t.Errorf("%s from the other proof: ACCEPTED", field.name)
		}
	}
	for _, at := range []int{testVoleDelta, testVoleCorrections, testVoleUHash, testVoleVHash, testVoleQuickSilver, testVoleTrees, testVoleChunks, testVoleChunks + 4096} {
		mixed := append(bytes.Clone(first[:at]), second[at:]...)
		if err := c.verify(mixed); err == nil {
			t.Errorf("the first %d octets of one proof, the rest of the other: ACCEPTED", at)
		}
	}
}

// B9: no iv and no opened paths repeat over 512 proofs of one statement, made as many at once as there are cores.
// Each proof pays its trees' whole cost however small its claim, so more don't fit a short run; any repeat of a
// 16-octet iv or of 16 trees' openings is a fault, not chance.
func TestVoleProofsShareNoRandomness(t *testing.T) {
	c := newTestVoleCase(t, 16, nil)
	const count = 512
	proofs := make([][]byte, count)
	errs := make([]error, count)
	next := make(chan int)
	var group sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		group.Add(1)
		go func() {
			defer group.Done()
			for i := range next {
				var proof bytes.Buffer
				errs[i] = vole.Prove(context.Background(), testVoleSettings(nil), c.prover, &proof)
				proofs[i] = proof.Bytes()
			}
		}()
	}
	for i := range count {
		next <- i
	}
	close(next)
	group.Wait()
	ivs := map[[16]byte]bool{}
	paths := map[[32]byte]bool{}
	for i, proof := range proofs {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		iv := [16]byte(proof[testVoleIv:])
		if ivs[iv] {
			t.Fatalf("proof %d: an iv repeats", i)
		}
		ivs[iv] = true
		trees := sha256.Sum256(proof[testVoleTrees:testVoleChunks])
		if paths[trees] {
			t.Fatalf("proof %d: the opened paths repeat", i)
		}
		paths[trees] = true
	}
}

// B9: the first chunk's masked witness is uniform to a chi-square test for two different witnesses: what the
// edge sees of the witness is the witness under a one-time pad.
func TestVoleMaskedWitnessLooksUniform(t *testing.T) {
	for _, first := range []byte{11, 0xf4} {
		statement := testVoleStatement(testVoleOctets, first)
		for i := 1; i < len(statement); i += 2 {
			statement[i] = ^statement[i]
		}
		verifier := testVoleCircuit(statement, false, nil)
		shape, err := vole.Measure(context.Background(), verifier)
		if err != nil {
			t.Fatal(err)
		}
		c := &testVoleCase{statement: statement, prover: testVoleCircuit(statement, true, nil), verifier: verifier, shape: shape}
		var counts [256]int
		total := 0
		for range 8 {
			proof := c.prove(t, testVoleSettings(nil))
			for _, octet := range proof[testVoleChunks : testVoleChunks+testVoleChunkBits/8] {
				counts[octet] += 1
				total += 1
			}
		}
		expected := float64(total) / 256
		chi := 0.0
		for _, count := range counts {
			chi += (float64(count) - expected) * (float64(count) - expected) / expected
		}
		// 255 degrees of freedom: above 360 happens by chance about once in 10^5
		if 360 < chi {
			t.Errorf("first octet %#x: chi-square %.0f over %d octets", first, chi, total)
		}
	}
}
