// Real proofs under whole connections, for the tests that ask whether a proof of a forged message can pass:
// everywhere else a part's proof is a handle on its witness, held to the relation or to gnark's solver. The proof
// system is testRealProofs': the new method's where real_proof_vole_test.go is built in, else Groth16's, which the
// rest of this comment is about.
//
// The keys come from gnark's single-party setup, run by the test itself, so whoever ran it could forge under
// them. They are a test's alone.
//
// An ordinary run proves on small shapes, the key part's without Z1, which a connection of two recipients
// and a short header block fits. SMTPPROOF_REAL_PROOFS names a directory TestMakeThrowawayKeySet filled
// (throwaway_keys_test.go) instead: then every part is proven on the production shape the edge picks for it.
// The eleven shapes' setup takes half an hour or more, so that run is asked for.

package smtpproof

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"

	"github.com/urnetwork/sidecar"
)

// The keys of every shape a test proved with, by shape, kept for the process. Safe for concurrent use.
type testProofSystem struct {
	// Where the production shapes' throwaway keys are; empty proves on small shapes.
	directory string

	stateLock sync.Mutex
	keys      map[partShape]*testProofKeys
}

// One shape's keys, made by the first test that asks while the others wait.
type testProofKeys struct {
	made sync.Once
	keys *shapeKeys
	err  error
}

var testProofs = sync.OnceValue(func() *testProofSystem {
	return &testProofSystem{directory: os.Getenv("SMTPPROOF_REAL_PROOFS"), keys: map[partShape]*testProofKeys{}}
})

func (self *testProofSystem) production() bool {
	return self.directory != ""
}

// The proof system the real-proof tests run under. The new method's (decision 1214) where its binding is built in
// (real_proof_vole_test.go), else Groth16's while its code is in the tree; SMTPPROOF_PROOF_SYSTEM=groth16 asks
// for Groth16's.
type testRealProofSystem interface {
	// Makes ready what proving and verifying statement needs: Groth16's keys of its shape; nothing for vole.
	prepare(statement *partStatement) error
	provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error)
	verifyPart(ctx context.Context, statement *partStatement, proof []byte) error
	// What the verifier holds a proof to: Groth16's public inputs, vole's canonical statement.
	publicInputs(statement *partStatement) ([]byte, error)
	// What a sender without a proof of statement can try: each honest proof it holds, and pieces of them.
	attempts(t *testing.T, honest []*testProvenPart, statement *partStatement) [][]byte
	// Holds each honest part's proof to every unit of what it is checked against, and returns how many units
	// there are.
	expectPublicInputsCount(t *testing.T, name string, honest []*testProvenPart) int
}

// A proof system whose test build can prove without looking whether the witness holds.
type testLyingProofSystem interface {
	// None, without an error, where this build cannot.
	lyingProof(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error)
}

// The new method's binding, where real_proof_vole_test.go is built in.
var testVoleRealProofs func() testRealProofSystem

// Skips a test of real proofs where they are Groth16's and this leg compiles no circuit (testNeedCircuits). The new
// proof compiles none, so its tests run in every leg.
func ExportNeedRealProofs(t *testing.T) {
	t.Helper()
	if _, groth16 := testRealProofs(t).(*testProofSystem); groth16 {
		testNeedCircuits(t)
	}
}

func testRealProofs(t testing.TB) testRealProofSystem {
	if os.Getenv("SMTPPROOF_PROOF_SYSTEM") != "groth16" && testVoleRealProofs != nil {
		return testVoleRealProofs()
	}
	return testProofs()
}

// prepare of testRealProofSystem.
func (self *testProofSystem) prepare(statement *partStatement) error {
	shape, err := self.shapeFor(statement)
	if err != nil {
		return err
	}
	_, err = self.keysFor(shape)
	return err
}

// The shape a part is proven on: the edge's own pick in production, else a small one of the part's kind and
// family whose msg head holds what a sender puts there.
func (self *testProofSystem) shapeFor(statement *partStatement) (*partShape, error) {
	proof := DefaultProofSettings()
	if self.production() {
		return partShapeFor(proof, statement)
	}
	roles, err := partRoles(statement)
	if err != nil {
		return nil, err
	}
	kind, err := partKindOf(statement, roles)
	if err != nil {
		return nil, err
	}
	family := suiteFamily(statement.session.suite)
	shape := testPartShape(kind, family, statement.session.version)
	chacha := statement.session.suite == tlsSuiteChacha20Poly1305Sha256
	blocks := func(aes int, wide int) int {
		if chacha {
			return wide
		}
		return aes
	}
	switch kind {
	case partKindKey:
		shape.clientBlocks = blocks(4, 1)
	case partKindEnvelope:
		shape.localOctets = true
		shape.clientBlocks = blocks(16, 5)
		shape.serverBlocks = blocks(8, 3)
	case partKindMessage:
		shape.clientBlocks = blocks(4, 2)
		shape.serverBlocks = blocks(12, 5)
		shape.headBlocks = proof.shape(ShapeKindMessage, family, 0).HeadBlocks
	case partKindHeader:
		shape.clientBlocks = blocks(2, 1)
		shape.restBlocks = blocks(24, 6)
	case partKindBody:
		shape.clientBlocks = blocks(2, 1)
		shape.bodyBlocks = blocks(6, 2)
	}
	if _, err := partAssignment(shape, statement); err != nil {
		return nil, err
	}
	return shape, nil
}

// A shape's keys, from the directory or from a setup of its own.
func (self *testProofSystem) keysFor(shape *partShape) (*shapeKeys, error) {
	entry := func() *testProofKeys {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.keys[*shape] == nil {
			self.keys[*shape] = &testProofKeys{}
		}
		return self.keys[*shape]
	}()
	entry.made.Do(func() { entry.keys, entry.err = self.makeKeys(shape) })
	return entry.keys, entry.err
}

func (self *testProofSystem) makeKeys(shape *partShape) (*shapeKeys, error) {
	if self.production() {
		return testThrowawayShapeKeys(self.directory, shape)
	}
	compiled, err := compilePartShape(shape)
	if err != nil {
		return nil, err
	}
	return testShapeKeys(shape, compiled)
}

// A setup of a compiled shape by this process alone.
func testShapeKeys(shape *partShape, compiled constraint.ConstraintSystem) (*shapeKeys, error) {
	provingKey, verifyingKey, err := groth16.Setup(compiled)
	if err != nil {
		return nil, err
	}
	return &shapeKeys{shape: shape, compiled: compiled, provingKey: provingKey, verifyingKey: verifyingKey}, nil
}

// provePart of partProver.
func (self *testProofSystem) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	shape, err := self.shapeFor(statement)
	if err != nil {
		return nil, err
	}
	keys, err := self.keysFor(shape)
	if err != nil {
		return nil, err
	}
	return proveWithKeys(keys, shape, statement, witness)
}

// verifyPart of partVerifier: groth16Backend's own in production, and the same steps on a small shape.
func (self *testProofSystem) verifyPart(ctx context.Context, statement *partStatement, encoded []byte) error {
	if self.production() {
		backend := newGroth16Backend(DefaultProofSettings())
		backend.source = self
		return backend.verifyPart(ctx, statement, encoded)
	}
	shape, err := self.shapeFor(statement)
	if err != nil {
		return err
	}
	keys, err := self.keysFor(shape)
	if err != nil {
		return err
	}
	circuit, err := partAssignment(shape, statement)
	if err != nil {
		return err
	}
	public, err := frontend.NewWitness(circuit, ecc.BN254.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return err
	}
	proof, err := decodeProof(encoded)
	if err != nil {
		return err
	}
	return groth16.Verify(proof, keys.verifyingKey, public)
}

// A statement's public inputs on the shape that holds it.
func (self *testProofSystem) publicInputs(statement *partStatement) ([]byte, error) {
	shape, err := self.shapeFor(statement)
	if err != nil {
		return nil, err
	}
	circuit, err := partAssignment(shape, statement)
	if err != nil {
		return nil, err
	}
	public, err := frontend.NewWitness(circuit, ecc.BN254.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return nil, err
	}
	return public.MarshalBinary()
}

// A connection's events through a fresh gate whose proof system is verifier, which is told the event a part
// came in. Returns the gate's first refusal.
func testReplayThrough(capture *ExportedCapture, verifier partVerifier, at *int) error {
	preamble := newSessionPreamble(capture.Preamble, DefaultProofSettings())
	if err := checkSessionPreamble(preamble); err != nil {
		return err
	}
	gate := newEdgeSession(defaultEdgeSettings(), preamble, capture.Preamble.MxHost, verifier)
	for i, event := range capture.Events {
		*at = i
		var err error
		switch {
		case event.Part != nil:
			_, err = gate.VerifyPart(context.Background(), event.Part)
		case event.Shts != nil:
			_, err = gate.DiscloseShts(event.Shts)
		case event.ClientRecord != nil:
			_, err = gate.ClientRecord(event.ClientRecord)
		default:
			err = gate.ServerRecord(event.ServerRecord)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// One part of an honest connection, really proven.
type testProvenPart struct {
	index     uint32
	public    []byte
	encoded   []byte
	statement *partStatement
}

// An honest connection whose every part has a real proof that the gate took.
type ExportedHonestProofs struct {
	capture *ExportedCapture
	parts   map[int]*testProvenPart
	// Another connection's proofs of the same message, which a sender may hold too, or none.
	Other *ExportedHonestProofs
	// The time the parts took to prove, their keys apart.
	Proving time.Duration
}

// A gate's verifier that is verify, for connections whose commitments are proofs' kind.
type testVerifierOver struct {
	proofs testRealProofSystem
	verify func(ctx context.Context, statement *partStatement, proof []byte) error
}

func (self *testVerifierOver) verifyPart(ctx context.Context, statement *partStatement, proof []byte) error {
	return self.verify(ctx, statement, proof)
}

func (self *testVerifierOver) hashCommitments() bool {
	return backendHashCommitments(self.proofs)
}

// Whether real proofs are the new proof's (decision 1214), not Groth16's.
func ExportNewProof(t testing.TB) bool {
	_, groth16 := testRealProofs(t).(*testProofSystem)
	return !groth16
}

// Whether this run takes the i-th of a list of attacks: every one, or with SMTPPROOF_REAL_PROOFS_PART="2/3" each
// third from the second on, so that a long list goes in runs beside each other.
func ExportProofPartTakes(t testing.TB, i int) bool {
	t.Helper()
	named := os.Getenv("SMTPPROOF_REAL_PROOFS_PART")
	if named == "" {
		return true
	}
	part, parts := 0, 0
	if _, err := fmt.Sscanf(named, "%d/%d", &part, &parts); err != nil || part < 1 || parts < part {
		t.Fatalf("SMTPPROOF_REAL_PROOFS_PART %q", named)
	}
	return i%parts == part-1
}

// Whether a key part's real proof holds the keys to their secret (Z1): always under the new proof, and under Groth16
// on the production shapes alone.
func ExportRealProofsDeriveKeys(t *testing.T) bool {
	t.Helper()
	proofs := testRealProofs(t)
	groth16, ok := proofs.(*testProofSystem)
	return !ok || groth16.production()
}

// Captures an honest send for real proofs, with the commitments the proof system in use opens: kind is "split name"
// for ExportSplitNameCapture's message, "groups" for ExportGroupsCapture's envelope, or empty for ExportCapture's.
func ExportRealProofCapture(t *testing.T, kind string, legIndex int, data bool) *ExportedCapture {
	t.Helper()
	hash := backendHashCommitments(testRealProofs(t))
	switch kind {
	case "":
		return exportLinesCapture(t, legIndex, data, 0, hash)
	case "groups":
		return exportLinesCapture(t, legIndex, data, 1, hash)
	case "split name":
		return exportCutHeaderCapture(t, legIndex, data, testSplitNameTail, testSplitNameOctets, hash)
	}
	t.Fatalf("no capture is %q", kind)
	return nil
}

// Proves every part of an honest capture for real and passes it through the gate on those proofs. Then every
// proof is held against every other part's statement, which none may fit.
func ExportProveHonest(t *testing.T, name string, capture *ExportedCapture) *ExportedHonestProofs {
	t.Helper()
	ExportNeedRealProofs(t)
	proofs := testRealProofs(t)
	honest := &ExportedHonestProofs{capture: capture, parts: map[int]*testProvenPart{}}
	at := 0
	err := testReplayThrough(capture, &testVerifierOver{proofs: proofs, verify: func(ctx context.Context, statement *partStatement, _ []byte) error {
		if err := proofs.prepare(statement); err != nil {
			return fmt.Errorf("part %d: %w", statement.index, err)
		}
		started := time.Now()
		encoded, err := proofs.provePart(ctx, statement, importedWitness(capture.Witnesses[at]))
		if err != nil {
			return fmt.Errorf("part %d: %w", statement.index, err)
		}
		honest.Proving += time.Since(started)
		public, err := proofs.publicInputs(statement)
		if err != nil {
			return err
		}
		honest.parts[at] = &testProvenPart{index: statement.index, public: public, encoded: encoded, statement: testCloneStatement(statement)}
		return proofs.verifyPart(ctx, statement, encoded)
	}}, &at)
	if err != nil {
		t.Fatalf("%s: an honest connection was refused: %v", name, err)
	}
	for _, proven := range honest.parts {
		for _, other := range honest.parts {
			if bytes.Equal(proven.public, other.public) {
				continue
			}
			if err := proofs.verifyPart(context.Background(), other.statement, proven.encoded); err == nil {
				t.Errorf("%s: part %d's proof passes for part %d's statement", name, proven.index, other.index)
			}
		}
	}
	return honest
}

// How a forged connection ended under real proofs.
type ExportedForgery struct {
	// The part whose proof was refused, or 0 where the gate refused before any proof of it was asked for.
	Part uint32
	// The gate's own refusal, where it was the gate's.
	Gate error
	// Whether the part has no assignment: no shape holds a record of that length in its place.
	Unprovable bool
	// Whether only the sender's private values were forged, so that the public statement stayed true. Then the
	// prover's refusal is all there is: an honest proof of that statement is no forgery.
	PrivateAlone bool
	// How many proofs made for something else were tried for the forged statement, each refused.
	Proofs int
	// How many proofs of the forged statement from the forged witness, by a prover that doesn't look, were tried,
	// each refused.
	Lies int
	// Whether the whole connection passed, which is a false message accepted.
	Accepted bool
}

// Whether two witnesses hold the same values.
func testSameWitness(a *ExportedWitness, b *ExportedWitness) bool {
	return reflect.DeepEqual(a, b)
}

// Sends a forged connection as a sender would who has the honest one's proofs. A part whose statement and
// witness are the honest one's goes with its real proof. For any other the sender first asks the prover for a
// proof of the forged statement from the forged witness, then tries every honest proof it holds, and pieces
// of two of them put together.
func (self *ExportedHonestProofs) Forge(t *testing.T, name string, forged *ExportedCapture) *ExportedForgery {
	t.Helper()
	proofs := testRealProofs(t)
	forgery := &ExportedForgery{}
	at := 0
	err := testReplayThrough(forged, &testVerifierOver{proofs: proofs, verify: func(ctx context.Context, statement *partStatement, _ []byte) error {
		public, err := proofs.publicInputs(statement)
		if err != nil {
			forgery.Part, forgery.Unprovable = statement.index, true
			return err
		}
		if honest := self.parts[at]; honest != nil && bytes.Equal(honest.public, public) {
			if testSameWitness(self.capture.Witnesses[at], forged.Witnesses[at]) {
				// the same octets that ExportProveHonest checked this proof against
				return nil
			}
			forgery.PrivateAlone = true
		}
		forgery.Part = statement.index
		encoded, err := proofs.provePart(ctx, statement, importedWitness(forged.Witnesses[at]))
		if err == nil {
			// a proof the prover could make: the part holds, and what is forged is further on
			forgery.Part, forgery.PrivateAlone = 0, false
			return proofs.verifyPart(ctx, statement, encoded)
		}
		if liar, ok := proofs.(testLyingProofSystem); ok {
			lie, err := liar.lyingProof(ctx, statement, importedWitness(forged.Witnesses[at]))
			if err != nil {
				t.Errorf("%s: part %d: no proof by a prover that doesn't look: %v", name, statement.index, err)
			}
			if lie != nil {
				forgery.Lies += 1
				if err := proofs.verifyPart(ctx, statement, lie); err == nil {
					t.Errorf("%s: a proof of part %d from the forged values passes", name, statement.index)
					return nil
				}
			}
		}
		if !forgery.PrivateAlone {
			held := self.ordered()
			if self.Other != nil && self.Other.parts[at] != nil {
				held = append(held, self.Other.parts[at])
			}
			for _, attempt := range proofs.attempts(t, held, statement) {
				forgery.Proofs += 1
				if err := proofs.verifyPart(ctx, statement, attempt); err == nil {
					t.Errorf("%s: a proof made for something else passes for part %d's forged statement", name, statement.index)
					return nil
				}
			}
		}
		return errors.New("no proof of the forged part")
	}}, &at)
	forgery.Accepted = err == nil
	if forgery.Part == 0 {
		forgery.Gate = err
	}
	return forgery
}

// The honest parts in the order of their events.
func (self *ExportedHonestProofs) ordered() []*testProvenPart {
	events := []int{}
	for event := range self.parts {
		events = append(events, event)
	}
	slices.Sort(events)
	parts := []*testProvenPart{}
	for _, event := range events {
		parts = append(parts, self.parts[event])
	}
	return parts
}

// attempts of testRealProofSystem: each honest proof the sender holds, and each with its three points taken from
// two proofs.
func (self *testProofSystem) attempts(t *testing.T, honest []*testProvenPart, _ *partStatement) [][]byte {
	t.Helper()
	attempts := [][]byte{}
	for i, part := range honest {
		encoded := part.encoded
		attempts = append(attempts, encoded)
		other := honest[(i+1)%len(honest)].encoded
		// A and C are compressed points of G1 at the proof's start and after B's 64 octets of G2
		if len(other) != len(encoded) || len(encoded) < testProofPointsBytes {
			t.Fatalf("proofs of %d and %d octets", len(encoded), len(other))
		}
		for _, piece := range [][2]int{{0, 32}, {32, 96}, {96, 128}} {
			mixed := bytes.Clone(encoded)
			copy(mixed[piece[0]:piece[1]], other[piece[0]:piece[1]])
			attempts = append(attempts, mixed)
		}
	}
	// the points at infinity, which every pairing takes to one
	none := bytes.Clone(honest[0].encoded)
	clear(none[:testProofPointsBytes])
	none[0], none[32], none[96] = 0x40, 0x40, 0x40
	return append(attempts, none)
}

// Holds every part's proof to each unit of what it is checked against, under the real-proof system, and returns how
// many units there are.
func (self *ExportedHonestProofs) ExpectPublicInputsCount(t *testing.T, name string) int {
	t.Helper()
	return testRealProofs(t).expectPublicInputsCount(t, name, self.ordered())
}

// expectPublicInputsCount of testRealProofSystem, for Groth16. A proof is checked against the sum of the inputs times
// the key's points K, so an input whose point is not the zero one cannot be changed alone, nor two traded for one
// another unless their points are one; both are looked up for all of them, and at most 32 of each part, spread over
// it, are changed by a bit and refused in earnest. Returns the inputs.
func (proofs *testProofSystem) expectPublicInputsCount(t *testing.T, name string, honest []*testProvenPart) int {
	t.Helper()
	inputs := 0
	for _, proven := range honest {
		shape, err := proofs.shapeFor(proven.statement)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := proofs.keysFor(shape)
		if err != nil {
			t.Fatal(err)
		}
		circuit, err := partAssignment(shape, proven.statement)
		if err != nil {
			t.Fatal(err)
		}
		public, err := frontend.NewWitness(circuit, ecc.BN254.ScalarField(), frontend.PublicOnly())
		if err != nil {
			t.Fatal(err)
		}
		proof, err := decodeProof(proven.encoded)
		if err != nil {
			t.Fatal(err)
		}
		if err := groth16.Verify(proof, keys.verifyingKey, public); err != nil {
			t.Fatalf("%s: part %d: an honest proof did not verify: %v", name, proven.index, err)
		}
		vector := public.Vector().(fr.Vector)
		points := keys.verifyingKey.(*groth16bn254.VerifyingKey).G1.K
		if len(points) != len(vector)+1 {
			t.Fatalf("%s: part %d: %d points for %d public inputs", name, proven.index, len(points), len(vector))
		}
		// two inputs with one point, or with opposite ones, could each take a part of the other's value
		firstAt := map[fp.Element]int{}
		for i := range vector {
			if points[i+1].IsInfinity() {
				t.Errorf("%s: part %d: public input %d counts for nothing", name, proven.index, i)
				continue
			}
			if first, found := firstAt[points[i+1].X]; found {
				t.Errorf("%s: part %d: public inputs %d and %d count alike", name, proven.index, first, i)
			} else {
				firstAt[points[i+1].X] = i
			}
		}
		step := max(1, len(vector)/32)
		for i := proven.firstOf(step); i < len(vector); i += step {
			original := vector[i]
			var value big.Int
			vector[i].BigInt(&value)
			value.SetBit(&value, 0, value.Bit(0)^1)
			vector[i].SetBigInt(&value)
			if err := groth16.Verify(proof, keys.verifyingKey, public); err == nil {
				t.Errorf("%s: part %d: public input %d one bit off: verified", name, proven.index, i)
			}
			vector[i] = original
		}
		inputs += len(vector)
	}
	return inputs
}

// Where the changed inputs begin, another for each part.
func (self *testProvenPart) firstOf(step int) int {
	return int(self.index) % step
}

// A proof's three compressed points: 32 octets, 64 and 32.
const testProofPointsBytes = 128

// A copy a test may change without touching the capture.
func ExportCloneCapture(capture *ExportedCapture) *ExportedCapture {
	preamble := *capture.Preamble
	clone := &ExportedCapture{Preamble: &preamble, Witnesses: map[int]*ExportedWitness{}}
	for _, event := range capture.Events {
		copied := &ExportedEvent{ClientRecord: bytes.Clone(event.ClientRecord), ServerRecord: bytes.Clone(event.ServerRecord), Shts: bytes.Clone(event.Shts)}
		if event.Part != nil {
			part := *event.Part
			part.Records = testCloneByteSlices(event.Part.Records)
			copied.Part = &part
		}
		clone.Events = append(clone.Events, copied)
	}
	for event, witness := range capture.Witnesses {
		copied := *witness
		copied.ClientPlaintexts = testCloneByteSlices(witness.ClientPlaintexts)
		copied.ServerPlaintexts = testCloneByteSlices(witness.ServerPlaintexts)
		clone.Witnesses[event] = &copied
	}
	return clone
}

// Publishes each scan's carry again over what the capture's records now say, as a sender would who forged a
// record and kept the rest consistent: each header and body part opens the state the record before it left. A
// record no scan takes leaves the start state, which is what the sender would claim.
func ExportRecarry(t *testing.T, capture *ExportedCapture) {
	t.Helper()
	preamble := newSessionPreamble(capture.Preamble, DefaultProofSettings())
	version := tlsVersion13
	headerCount := uint32(0)
	for _, event := range capture.Events {
		if event.Part != nil && event.Part.HeaderRecordCount != 0 {
			headerCount = event.Part.HeaderRecordCount
		}
		if event.Part != nil && event.Part.Index == 1 && event.Part.FirstRecord == 1 {
			version = tlsVersion12
		}
	}
	state := scanStart
	seen := uint32(0)
	for i, event := range capture.Events {
		part, witness := event.Part, capture.Witnesses[i]
		// a part that opens a header or body record publishes a carry, and no other does
		if part == nil || len(part.Carry) == 0 || witness == nil {
			continue
		}
		if seen == headerCount {
			// the body's scan starts anew
			state = scanStart
		}
		seen += 1
		plaintext := witness.ClientPlaintexts[0]
		if seen == 1 && part.Mode == partModeBdat {
			// BDAT's own command goes first
			plaintext = witness.ClientPlaintexts[1]
		}
		if 1 < seen {
			// the header block's first record starts from the start state and opens no carry
			witness.CarryInState = uint32(state)
		}
		content := clientContent(version, plaintext)
		var err error
		if seen <= headerCount {
			state, err = scanHeaderRecord(preamble, content, state, seen == 1, seen == headerCount)
		} else {
			state, err = scanBodyRecord(content, state, part.Last)
		}
		if err != nil {
			state = scanStart
		}
		if witness.CarryOutHashBlind != nil {
			domain := byte(commitHashDomainHeader)
			if headerCount < seen {
				domain = commitHashDomainBody
			}
			if part.Carry, err = commitCarryHash(domain, uint32(state), witness.CarryOutHashBlind); err != nil {
				t.Fatal(err)
			}
			continue
		}
		commitment, err := commitCarry(uint32(state), importedBlind(witness.CarryOutBlind))
		if err != nil {
			t.Fatal(err)
		}
		part.Carry = encodeCommitment(commitment)
	}
}

// As ExportMessageCapture for a job of its own, for a forgery that starts from another honest message.
func ExportJobCapture(t *testing.T, legIndex int, data bool, job *sidecar.SmtpProofJob) *ExportedCapture {
	t.Helper()
	leg := testTlsLegs()[legIndex%len(testTlsLegs())]
	settings := DefaultProverSettings()
	settings.ForceData = data
	send := testRunSend(t, leg, testMxDefaults(), settings, job)
	testExpectOneTransaction(t, leg, send, job)
	fixture := &testGateFixture{leg: leg, preamble: newSessionPreamble(job.Preamble, DefaultProofSettings()), trace: send.edge.trace, parts: send.edge.parts}
	return exportCapture(t, fixture, job, send.backend)
}
