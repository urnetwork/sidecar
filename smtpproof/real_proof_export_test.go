// Real proofs under whole connections, for the tests that ask whether a proof of a forged message can pass:
// everywhere else a part's proof is a handle on its witness, held to the relation. Each part is proven and checked by
// testVoleProofs (real_proof_vole_test.go), as the sidecar proves it and the edge checks it.

package smtpproof

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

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
	// The time the parts took to prove.
	Proving time.Duration
}

type testVerifierFunc func(ctx context.Context, statement *partStatement, proof []byte) error

func (self testVerifierFunc) verifyPart(ctx context.Context, statement *partStatement, proof []byte) error {
	return self(ctx, statement, proof)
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

// The capture of a kind: "split name" is ExportSplitNameCapture's, "groups" ExportGroupsCapture's, and empty
// ExportCapture's.
func ExportKindCapture(t *testing.T, kind string, legIndex int, data bool) *ExportedCapture {
	t.Helper()
	switch kind {
	case "":
		return ExportCapture(t, legIndex, data)
	case "groups":
		return ExportGroupsCapture(t, legIndex, data)
	case "split name":
		return ExportSplitNameCapture(t, legIndex, data)
	}
	t.Fatalf("no capture is %q", kind)
	return nil
}

// Proves every part of an honest capture for real and passes it through the gate on those proofs. Then every
// proof is held against every other part's statement, which none may fit.
func ExportProveHonest(t *testing.T, name string, capture *ExportedCapture) *ExportedHonestProofs {
	t.Helper()
	proofs := testVoleProofs()
	honest := &ExportedHonestProofs{capture: capture, parts: map[int]*testProvenPart{}}
	at := 0
	err := testReplayThrough(capture, testVerifierFunc(func(ctx context.Context, statement *partStatement, _ []byte) error {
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
	}), &at)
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
	proofs := testVoleProofs()
	forgery := &ExportedForgery{}
	at := 0
	err := testReplayThrough(forged, testVerifierFunc(func(ctx context.Context, statement *partStatement, _ []byte) error {
		public, err := proofs.publicInputs(statement)
		if err != nil {
			t.Errorf("%s: part %d's statement has no encoding: %v", name, statement.index, err)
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
		lie, err := proofs.lyingProof(ctx, statement, importedWitness(forged.Witnesses[at]))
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
	}), &at)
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

// Holds every part's proof to each unit of what it is checked against, under the real-proof system, and returns how
// many units there are.
func (self *ExportedHonestProofs) ExpectPublicInputsCount(t *testing.T, name string) int {
	t.Helper()
	return testVoleProofs().expectPublicInputsCount(t, name, self.ordered())
}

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
		domain := byte(commitHashDomainHeader)
		if headerCount < seen {
			domain = commitHashDomainBody
		}
		if part.Carry, err = commitCarryHash(domain, uint32(state), witness.CarryOutBlind); err != nil {
			t.Fatal(err)
		}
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
