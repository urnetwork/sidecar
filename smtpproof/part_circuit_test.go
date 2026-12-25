// The F2 part circuits beside the reference relation: over every honest part of real crypto/tls
// connections in each covered suite, over every mutated witness and statement the relation tests make,
// and over every cut of the scans, the circuit accepts exactly when relation.go does, and its scans leave
// exactly the states the reference's do.
//
// The captures carry Pedersen commitments, which the gnark circuits still prove. Each is mapped here to
// the hash commitment of the same honest opening, so that a test which substitutes a key or a state keeps
// its meaning under either scheme: the relation is then run again over the hash form, and the circuit
// must agree with both.

package smtpproof

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/zk/f2"
)

// The hash commitment of a Pedersen commitment's honest opening, and the opening.
type testHashOpening struct {
	commitment []byte
	blind      []byte
	keys       [4][]byte
	state      scanState
}

var (
	testHashOpeningsLock sync.Mutex
	testHashOpenings     = map[string]*testHashOpening{}
)

// A blind for a test's hash commitment, fixed by what it hides so that every capture maps alike: a test
// value, never a release one.
func testHashBlind(label string, value []byte) []byte {
	sum := sha256.Sum256(append([]byte("test hash blind "+label), value...))
	return sum[:]
}

// Registers the hash form of each Pedersen commitment of an honest connection's parts.
func testRegisterHashOpenings(t *testing.T, statements []*partStatement, witnesses []*partWitness) {
	t.Helper()
	testHashOpeningsLock.Lock()
	defer testHashOpeningsLock.Unlock()
	register := func(pedersen []byte, opening *testHashOpening) {
		if len(pedersen) == commitmentBytes {
			testHashOpenings[string(pedersen)] = opening
		}
	}
	for i, statement := range statements {
		witness := witnesses[i]
		keys := [4][]byte{witness.clientKey, witness.clientIv, witness.serverKey, witness.serverIv}
		blind := testHashBlind("key", statement.keyCommitment)
		commitment, err := commitKeysHash(keys[0], keys[1], keys[2], keys[3], blind)
		if err != nil {
			t.Fatal(err)
		}
		register(statement.keyCommitment, &testHashOpening{commitment: commitment, blind: blind, keys: keys})
		// carries: the state each opens to, by the reference's own scans
		roles, err := partRoles(statement)
		if err != nil {
			continue
		}
		opened := false
		for j, role := range roles {
			content := clientContent(statement.session.version, witness.clientPlaintexts[j])
			switch role {
			case recordRoleHeaderBlock:
				ordinal := headerOrdinal(statement, statement.clientRecords[j].seq)
				in := scanStart
				if 1 < ordinal {
					in = witness.carryInState
					testRegisterCarry(t, register, commitHashDomainHeader, statement.carryIn, in)
				}
				out, err := scanHeaderRecord(statement.session.preamble, content, in, ordinal == 1, ordinal == int(statement.headerRecordCount))
				if err != nil {
					t.Fatal(err)
				}
				testRegisterCarry(t, register, commitHashDomainHeader, statement.carryOut, out)
			case recordRoleBody:
				opened = true
				testRegisterCarry(t, register, commitHashDomainBody, statement.carryIn, witness.carryInState)
				out, err := scanBodyRecord(content, witness.carryInState, statement.last)
				if err != nil {
					t.Fatal(err)
				}
				testRegisterCarry(t, register, commitHashDomainBody, statement.carryOut, out)
			}
		}
		if statement.mode == partModeData && statement.last && !opened {
			testRegisterCarry(t, register, commitHashDomainBody, statement.carryIn, witness.carryInState)
			testRegisterCarry(t, register, commitHashDomainBody, statement.carryOut, witness.carryInState)
		}
	}
}

func testRegisterCarry(t *testing.T, register func([]byte, *testHashOpening), domain byte, pedersen []byte, state scanState) {
	t.Helper()
	blind := testHashBlind(fmt.Sprintf("carry %d", domain), pedersen)
	if bytes.Equal(pedersen, scanStartCarry()) {
		// the start carry is public, under no blind
		blind = make([]byte, hashBlindBytes)
	}
	commitment, err := commitCarryHash(domain, uint32(state), blind)
	if err != nil {
		t.Fatal(err)
	}
	register(pedersen, &testHashOpening{commitment: commitment, blind: blind, state: state})
}

// Registers the hash form of a Pedersen carry a test made itself, of the state it opens to.
func testRegisterPedersenCarry(t *testing.T, domain byte, pedersen []byte, state scanState) {
	t.Helper()
	testHashOpeningsLock.Lock()
	defer testHashOpeningsLock.Unlock()
	testRegisterCarry(t, func(commitment []byte, opening *testHashOpening) {
		if len(commitment) == commitmentBytes {
			testHashOpenings[string(commitment)] = opening
		}
	}, domain, pedersen, state)
}

// The statement and witness with every Pedersen commitment replaced by its honest opening's hash form,
// the witness's blinds those of the hash forms. A commitment with no honest opening, as a test that names
// another one makes, maps to a value nothing opens.
func testHashed(statement *partStatement, witness *partWitness) (*partStatement, *partWitness) {
	testHashOpeningsLock.Lock()
	defer testHashOpeningsLock.Unlock()
	hashed := testCloneStatement(statement)
	witnessCopy := testCloneWitness(witness)
	lookup := func(pedersen []byte) (*testHashOpening, []byte) {
		if len(pedersen) != commitmentBytes {
			return nil, pedersen
		}
		if opening, ok := testHashOpenings[string(pedersen)]; ok {
			return opening, opening.commitment
		}
		unopened := sha256.Sum256(append([]byte("unopened "), pedersen...))
		return nil, unopened[:]
	}
	// a commitment in the hash form already, as the new prover makes them, keeps its witness's blind
	blindOf := func(commitment []byte, opening *testHashOpening, own []byte) []byte {
		switch {
		case opening != nil:
			return opening.blind
		case len(commitment) == hashCommitmentBytes:
			return own
		}
		return make([]byte, hashBlindBytes)
	}
	var opening *testHashOpening
	opening, hashed.keyCommitment = lookup(statement.keyCommitment)
	witnessCopy.keyHashBlind = blindOf(statement.keyCommitment, opening, witness.keyHashBlind)
	opening, hashed.carryIn = lookup(statement.carryIn)
	witnessCopy.carryInHashBlind = blindOf(statement.carryIn, opening, witness.carryInHashBlind)
	opening, hashed.carryOut = lookup(statement.carryOut)
	witnessCopy.carryOutHashBlind = blindOf(statement.carryOut, opening, witness.carryOutHashBlind)
	return hashed, witnessCopy
}

// Runs the part's F2 circuit over the witness and returns whether every constraint held, with the counts.
func testRunPartCircuit(statement *partStatement, witness *partWitness) (bool, *f2.Evaluator, *f2PartCircuit) {
	circuit := newF2PartCircuit(statement)
	evaluator := f2.NewEvaluator()
	circuit.define(evaluator, witness)
	return evaluator.Err() == nil, evaluator, circuit
}

// Requires the circuit to agree with the relation over the hash form of a statement and witness, and the
// relation over the hash form to agree with the relation over the Pedersen form.
func testF2CircuitAgrees(t *testing.T, name string, statement *partStatement, witness *partWitness) {
	t.Helper()
	pedersen := len(relationCheckPart(statement, witness)) == 0
	hashedStatement, hashedWitness := testHashed(statement, witness)
	hashFailures := relationCheckPart(hashedStatement, hashedWitness)
	if (len(hashFailures) == 0) != pedersen {
		t.Errorf("%s: the relation accepts %v with Pedersen commitments and %v with hash ones (%v)", name, pedersen, len(hashFailures) == 0, hashFailures)
	}
	accepted, evaluator, circuit := testRunPartCircuit(hashedStatement, hashedWitness)
	if accepted != pedersen {
		t.Errorf("%s: the F2 circuit %s accepts %v, the relation %v (%v; %v; refusal %v)", name, circuit.name, accepted, pedersen, hashFailures, evaluator.Err(), circuit.refusal)
	}
}

func TestPartCircuitsAcceptEveryHonestPart(t *testing.T) {
	for _, leg := range testTlsLegs() {
		for _, capture := range []*testCapturedParts{testBdatCapture(t, leg), testDataCapture(t, leg), testTwoRecordHeaderCapture(t, leg)} {
			for i, statement := range capture.statements {
				hashedStatement, hashedWitness := testHashed(statement, capture.witnesses[i])
				accepted, evaluator, circuit := testRunPartCircuit(hashedStatement, hashedWitness)
				if !accepted {
					t.Errorf("%s: %s: %s refused: %v (refusal %v)", leg.name, testFormat(statement), circuit.name, evaluator.Err(), circuit.refusal)
					continue
				}
				t.Logf("%s: %s: %s, %d witness bits, %d ANDs, %d constraints", leg.name, testFormat(statement), circuit.name,
					evaluator.InputCount, evaluator.AndCount, evaluator.ConstraintCount())
				// the verifier's run, with no witness, makes the same gates
				verifier := f2.NewEvaluator()
				circuit.define(verifier, nil)
				if verifier.InputCount != evaluator.InputCount || verifier.ConstraintCount() != evaluator.ConstraintCount() {
					t.Errorf("%s: %s: the verifier's run made %d bits and %d constraints, the prover's %d and %d", leg.name, testFormat(statement),
						verifier.InputCount, verifier.ConstraintCount(), evaluator.InputCount, evaluator.ConstraintCount())
				}
			}
		}
	}
}

// A lie about any witness bit of an honest part is refused, the keys', blinds', carried states' and every
// hint's.
func TestPartCircuitsRefuseLies(t *testing.T) {
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		for i, statement := range capture.statements {
			hashedStatement, hashedWitness := testHashed(statement, capture.witnesses[i])
			circuit := newF2PartCircuit(hashedStatement)
			honest := f2.NewEvaluator()
			circuit.define(honest, hashedWitness)
			if honest.Err() != nil {
				t.Fatalf("%s: %s: %v", leg.name, testFormat(statement), honest.Err())
			}
			stride := max(1, honest.InputCount/20)
			for lie := 0; lie < honest.InputCount; lie += stride {
				lying := f2.NewLyingEvaluator(lie)
				circuit.define(lying, hashedWitness)
				if lying.Err() == nil {
					t.Errorf("%s: %s: a lie about witness bit %d of %d was accepted", leg.name, testFormat(statement), lie, honest.InputCount)
				}
			}
		}
	}
}

// The header scan over F2 leaves the reference's state, or refuses where it refuses, at every cut.
func TestHeaderCircuitAgreesWithTheReferenceAtEveryCut(t *testing.T) {
	preamble := newSessionPreamble(testJob("", "bob").Preamble, DefaultProofSettings())
	rules := partHeaderRules(preamble)
	blocks := []string{testOrderedHeaderBlock(4)}
	for _, c := range testSmuggledHeaders(t) {
		blocks = append(blocks, c.block)
	}
	// one subtest a block, so that a run can be cut into pieces by name
	for i, block := range blocks {
		t.Run(fmt.Sprintf("block%02d", i), func(t *testing.T) {
			for cut := 1; cut < len(block); cut += max(1, len(block)/97) {
				for _, cuts := range [][]int{nil, {cut}} {
					testCompareHeaderScan(t, preamble, rules, block, cuts)
				}
			}
		})
	}
	// the boundary cases: CR and LF either side of a cut, literals across it, a single field ending at it
	t.Run("boundary", func(t *testing.T) {
		block := testOrderedHeaderBlock(4)
		for cut := 1; cut < len(block); cut += 1 {
			testCompareHeaderScan(t, preamble, rules, block, []int{cut})
		}
		smuggled := block[:len(block)-2] + "Message-ID: <evil@victim.example>\r\n\r\n"
		for cut := len(block) - 10; cut < len(smuggled); cut += 1 {
			testCompareHeaderScan(t, preamble, rules, smuggled, []int{cut})
		}
	})
}

func testCompareHeaderScan(t *testing.T, preamble *sessionPreamble, rules *f2.HeaderRules, block string, cuts []int) {
	t.Helper()
	state := scanStart
	start := 0
	for i := 0; i <= len(cuts); i += 1 {
		end := len(block)
		if i < len(cuts) {
			end = cuts[i]
		}
		content := []byte(block[start:end])
		first, last := i == 0, i == len(cuts)
		want, wantErr := scanHeaderRecord(preamble, content, state, first, last)
		evaluator := f2.NewEvaluator()
		in := f2.HeaderStart(scanLiteralCount)
		if !first {
			bits := make([]f2.Bit, 3+f2.HeaderRunBits+scanLiteralCount+1)
			for b := range bits {
				bits[b] = f2.InputBit(evaluator, uint32(state)>>b&1 == 1)
			}
			in = f2.HeaderStateFromBits(bits, scanLiteralCount)
		}
		out := f2.ScanHeaderRecord(evaluator, rules, f2.InputOctets(evaluator, content), in, first, last)
		accepted := evaluator.Err() == nil
		if accepted != (wantErr == nil) {
			t.Errorf("%q cut at %v, record %d: the circuit accepts %v, the reference says %v", block, cuts, i, accepted, wantErr)
			return
		}
		if !accepted {
			return
		}
		got := uint32(0)
		for b, bit := range out.Bits() {
			if bit.Value() {
				got |= 1 << b
			}
		}
		if got != uint32(want) {
			t.Errorf("%q cut at %v, record %d: the circuit leaves %#x, the reference %#x", block, cuts, i, got, uint32(want))
			return
		}
		state = want
		start = end
	}
}

// The body scan over F2 against the reference at every cut of every body, from every pos.
func TestBodyCircuitAgreesWithTheReferenceAtEveryCut(t *testing.T) {
	bodies := []string{
		"first\r\n..\r\n.leading dot\r\nlast\r\n",
		"first\r\n.\r\nMAIL FROM:<x@" + testEnvelopeDomain + ">\r\n",
		"first\n.\nlast\r\n",
		"first\r.\r\n",
		"a\r\n.\r\n",
		".\r\nb\r\n",
		"first\r\nunfinished",
		"\r\n",
		".",
		"\r",
	}
	for _, body := range bodies {
		for cut := 0; cut <= len(body); cut += 1 {
			for _, last := range []bool{false, true} {
				for pos := uint32(0); pos < 4; pos += 1 {
					in := newScanState(pos, false, 0, [scanLiteralCount]bool{}, false)
					content := []byte(body[cut:])
					want, wantErr := scanBodyRecord(content, in, last)
					evaluator := f2.NewEvaluator()
					inBits := [2]f2.Bit{f2.InputBit(evaluator, pos&1 == 1), f2.InputBit(evaluator, pos&2 == 2)}
					out := f2.ScanBodyRecord(evaluator, f2.InputOctets(evaluator, content), inBits, last)
					accepted := evaluator.Err() == nil
					if accepted != (wantErr == nil) {
						t.Errorf("%q from pos %d, last %v: the circuit accepts %v, the reference says %v", content, pos, last, accepted, wantErr)
						continue
					}
					if accepted {
						got := uint32(0)
						for b, bit := range out {
							if bit.Value() {
								got |= 1 << b
							}
						}
						if got != want.pos() {
							t.Errorf("%q from pos %d: pos %d, the reference %d", content, pos, got, want.pos())
						}
					}
				}
			}
		}
	}
}

// The reply automaton against parseReplies and Z8's code rules over streams made of reply-like pieces, cut
// into records anywhere: a fixed-seed generator, so a failure reproduces.
func TestReplyCircuitAgreesWithTheReference(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	pieces := []string{"250", "251", "354", "550", "2", "25", "-", " ", "Ok", "CHUNKING", "chunking", "\r\n", "\r", "\n", "x"}
	for range 3000 {
		var stream strings.Builder
		for range 1 + random.IntN(12) {
			stream.WriteString(pieces[random.IntN(len(pieces))])
		}
		content := stream.String()
		var records []string
		for start := 0; start < len(content); {
			end := min(len(content), start+1+random.IntN(12))
			records = append(records, content[start:end])
			start = end
		}
		replies, parseErr := parseReplies([]byte(content))
		for _, rules := range []f2.ReplyRules{
			{ReplyCount: 1}, {ReplyCount: 2}, {ReplyCount: 1, Every250: true}, {ReplyCount: 2, Last354: true}, {ReplyCount: 1, Last354: true},
		} {
			want := parseErr == nil && len(replies) == rules.ReplyCount
			if want {
				for i, reply := range replies {
					if rules.Every250 {
						for _, code := range reply.lineCodes {
							want = want && code == "250"
						}
					}
					if rules.Last354 && i == len(replies)-1 {
						want = want && reply.code == "354"
					} else {
						want = want && reply.code[0] == '2'
					}
				}
			}
			evaluator := f2.NewEvaluator()
			octets := make([][]f2.Octet, len(records))
			for i, record := range records {
				octets[i] = f2.InputOctets(evaluator, []byte(record))
			}
			rules := rules
			f2.CheckReplies(evaluator, &rules, octets)
			if (evaluator.Err() == nil) != want {
				t.Fatalf("%q in records %q under %+v: the circuit accepts %v, the reference %v (%v)", content, records, rules, evaluator.Err() == nil, want, parseErr)
			}
		}
	}
}

// Canonical bytes: every captured statement encodes, decodes to itself and encodes to the same bytes, and
// no octet of them can change without the decode refusing or the statement changing.
func TestPartStatementsRoundTrip(t *testing.T) {
	proof := DefaultProofSettings()
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		for _, statement := range capture.statements {
			hashed, _ := testHashed(statement, capture.witnesses[0])
			hashed.session.sendId = []byte("synthetic-id")
			encoded, err := encodePartStatement(hashed)
			if err != nil {
				t.Fatalf("%s: %s: %v", leg.name, testFormat(statement), err)
			}
			decoded, err := decodePartStatement(proof, encoded)
			if err != nil {
				t.Fatalf("%s: %s: %v", leg.name, testFormat(statement), err)
			}
			again, err := encodePartStatement(decoded)
			if err != nil || !bytes.Equal(again, encoded) {
				t.Fatalf("%s: %s: decoded and encoded again to other bytes (%v)", leg.name, testFormat(statement), err)
			}
			if newF2PartCircuit(decoded).name != newF2PartCircuit(hashed).name {
				t.Fatalf("%s: %s: the decoded statement has another circuit", leg.name, testFormat(statement))
			}
			if _, err := decodePartStatement(proof, append(bytes.Clone(encoded), 0)); err == nil {
				t.Errorf("%s: an octet past the statement was taken", leg.name)
			}
			if _, err := decodePartStatement(proof, encoded[:len(encoded)-1]); err == nil {
				t.Errorf("%s: a statement one octet short was taken", leg.name)
			}
		}
	}
}

// The decoder never panics, and takes only canonical bytes.
func FuzzDecodePartStatement(f *testing.F) {
	proof := DefaultProofSettings()
	f.Add([]byte{partStatementFormat, 0x03, 0x04, 0x13, 0x01})
	f.Fuzz(func(t *testing.T, octets []byte) {
		statement, err := decodePartStatement(proof, octets)
		if err != nil {
			return
		}
		again, err := encodePartStatement(statement)
		if err != nil || !bytes.Equal(again, octets) {
			t.Fatalf("decoded bytes that do not encode back: %v", err)
		}
		newF2PartCircuit(statement)
	})
}

// A gate-sized send's parts as the prover would make them for the real fixture, counted against the
// paper's 1.59 M witness bits.
func TestPartCircuitCostsOfARealSend(t *testing.T) {
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		total := 0
		for i, statement := range capture.statements {
			hashedStatement, hashedWitness := testHashed(statement, capture.witnesses[i])
			accepted, evaluator, circuit := testRunPartCircuit(hashedStatement, hashedWitness)
			if !accepted {
				t.Fatalf("%s: %s: %v", leg.name, testFormat(statement), evaluator.Err())
			}
			total += evaluator.InputCount
			t.Logf("%s: %-24s %s: %8d witness bits", leg.name, circuit.name, testFormat(statement), evaluator.InputCount)
		}
		t.Logf("%s: %d witness bits in all", leg.name, total)
	}
}

// A header or body record scanned from a forged state (SPEC.md section 8, MAIL-PROOF-TESTS.md C1): a
// carry in opened to another state under the honest blind, or to the honest state under another blind, is
// refused by the relation and by the circuit, the public start carry included.
func TestPartCircuitRefusesAForgedCarry(t *testing.T) {
	for _, leg := range testTlsLegs() {
		tried := 0
		for _, capture := range []*testCapturedParts{testTwoRecordHeaderCapture(t, leg), testDataCapture(t, leg)} {
			for i, statement := range capture.statements {
				if len(statement.carryIn) != commitmentBytes {
					continue
				}
				hashedStatement, hashedWitness := testHashed(statement, capture.witnesses[i])
				if accepted, evaluator, _ := testRunPartCircuit(hashedStatement, hashedWitness); !accepted {
					t.Fatalf("%s: %s: the honest part: %v", leg.name, testFormat(statement), evaluator.Err())
				}
				// pos, name, the run's low and high bits, a literal's prefix, single, an unused bit
				for _, flip := range []int{0, 1, 2, 3, 9, 10, 15, 16, 20} {
					forged := testCloneWitness(hashedWitness)
					forged.carryInState ^= scanState(1 << flip)
					name := fmt.Sprintf("%s: %s: carry in with bit %d flipped", leg.name, testFormat(statement), flip)
					if len(relationCheckPart(hashedStatement, forged)) == 0 {
						t.Errorf("%s: the relation accepts", name)
					}
					if accepted, _, _ := testRunPartCircuit(hashedStatement, forged); accepted {
						t.Errorf("%s: the circuit accepts", name)
					}
				}
				honestBlind := hashedWitness.carryInHashBlind
				for _, blind := range [][]byte{
					append(bytes.Clone(honestBlind[:hashBlindBytes-1]), honestBlind[hashBlindBytes-1]^1),
					append([]byte{honestBlind[0] ^ 0x80}, honestBlind[1:]...),
					honestBlind[:hashBlindBytes-1],
					append(bytes.Clone(honestBlind), 0),
				} {
					forged := testCloneWitness(hashedWitness)
					forged.carryInHashBlind = blind
					name := fmt.Sprintf("%s: %s: the honest state under another blind of %d octets", leg.name, testFormat(statement), len(blind))
					if len(relationCheckPart(hashedStatement, forged)) == 0 {
						t.Errorf("%s: the relation accepts", name)
					}
					// The circuit reads exactly 32 octets of blind, padded or cut (part_circuit.go's octets), so
					// that a witness's length cannot change the gates: a blind of another length is, in its
					// witness bits, the 32 octets read. Those are refused unless they are the honest blind's.
					read := make([]byte, hashBlindBytes)
					copy(read, blind)
					accepted, _, _ := testRunPartCircuit(hashedStatement, forged)
					switch {
					case bytes.Equal(read, honestBlind) && !accepted:
						t.Errorf("%s: the circuit refuses the honest blind's 32 octets", name)
					case !bytes.Equal(read, honestBlind) && accepted:
						t.Errorf("%s: the circuit accepts", name)
					}
				}
				tried += 1
			}
		}
		if tried < 2 {
			t.Errorf("%s: %d parts carry a state in, want a header and a body one", leg.name, tried)
		}
	}
}

// Key substitution between parts (SPEC.md section 8, MAIL-PROOF-TESTS.md C3): a later part whose witness
// holds another connection's keys and blind does not open the part's C, and is refused.
func TestPartCircuitRefusesAnotherConnectionsKeys(t *testing.T) {
	for _, leg := range testTlsLegs() {
		first := testBdatCapture(t, leg)
		second := testBdatCapture(t, leg)
		for i := 1; i < len(first.statements) && i < len(second.statements); i += 1 {
			statement, witness := testHashed(first.statements[i], first.witnesses[i])
			otherStatement, other := testHashed(second.statements[i], second.witnesses[i])
			forged := testCloneWitness(witness)
			forged.clientKey, forged.clientIv = other.clientKey, other.clientIv
			forged.serverKey, forged.serverIv = other.serverKey, other.serverIv
			forged.keyHashBlind = other.keyHashBlind
			name := fmt.Sprintf("%s: %s: the other connection's keys", leg.name, testFormat(first.statements[i]))
			if len(relationCheckPart(statement, forged)) == 0 {
				t.Errorf("%s: the relation accepts", name)
			}
			if accepted, _, _ := testRunPartCircuit(statement, forged); accepted {
				t.Errorf("%s: the circuit accepts", name)
			}
			// the other connection's C in place of this one's, with this connection's keys
			swapped := testCloneStatement(statement)
			swapped.keyCommitment = otherStatement.keyCommitment
			if accepted, _, _ := testRunPartCircuit(swapped, witness); accepted {
				t.Errorf("%s: the circuit accepts the other connection's C", name)
			}
		}
	}
}

// The hash commitments (MAIL-PROOF-TESTS.md C1, C2, C4): one state committed twice under fresh blinds gives
// two commitments; a header carry is no body carry; a blind of 31 or 33 octets commits nothing.
func TestHashCommitmentsAreFreshAndKeptApart(t *testing.T) {
	first, err := newHashBlind("test carry")
	if err != nil {
		t.Fatal(err)
	}
	second, err := newHashBlind("test carry")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := commitCarryHash(commitHashDomainHeader, uint32(scanStart), first)
	b, _ := commitCarryHash(commitHashDomainHeader, uint32(scanStart), second)
	if bytes.Equal(a, b) {
		t.Error("one state under two fresh blinds: one commitment")
	}
	body, _ := commitCarryHash(commitHashDomainBody, uint32(scanStart), first)
	if bytes.Equal(a, body) {
		t.Error("a header carry passes as a body carry")
	}
	for _, size := range []int{hashBlindBytes - 1, hashBlindBytes + 1} {
		if _, err := commitCarryHash(commitHashDomainHeader, 0, make([]byte, size)); err == nil {
			t.Errorf("a carry under a blind of %d octets", size)
		}
		if _, err := commitKeysHash(make([]byte, 16), make([]byte, 12), make([]byte, 16), make([]byte, 12), make([]byte, size)); err == nil {
			t.Errorf("a key commitment under a blind of %d octets", size)
		}
	}
	if err := checkCarryOpens(body, commitHashDomainHeader, scanStart, nil, first); err == nil {
		t.Error("a body carry opens as a header carry")
	}
	if _, err := commitCarryHash(commitHashDomainHeader, 1<<carryStateBits, first); err == nil {
		t.Error("a carry of a state past 24 bits")
	}
}
