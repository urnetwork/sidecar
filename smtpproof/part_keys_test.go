package smtpproof

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
)

// Z1 over F2, where a sidecar lies about its keys (SPEC.md 7, 9.2): what the pairing circuits' own tests held, on the
// circuits that replaced them.

// Requires the part's circuit to take the witness, or to refuse it.
func testExpectCircuit(t *testing.T, name string, statement *partStatement, witness *partWitness, want bool) {
	t.Helper()
	if accepted, evaluator, circuit := testRunPartCircuit(statement, witness); accepted != want {
		t.Errorf("%s: %s accepts %v, want %v (%v)", name, circuit.name, accepted, want, evaluator.Err())
	}
}

// The witness's C, over whatever keys it holds, under its own blind.
func testCommitWitnessKeys(t *testing.T, witness *partWitness) []byte {
	t.Helper()
	commitment, err := commitKeysHash(witness.clientKey, witness.clientIv, witness.serverKey, witness.serverIv, witness.keyHashBlind)
	if err != nil {
		t.Fatal(err)
	}
	return commitment
}

// The headline attack (SPEC.md 9.2): a record authored to open to the honest EHLO under a key of the sidecar's
// choosing, and a C over that key. Everything but Z1 holds under it, which is what makes the record dangerous.
func TestTheKeyPartRefusesTheKeyThatOpensARecordBenignly(t *testing.T) {
	for _, leg := range testTlsLegs() {
		statement, witness := testBdatCapture(t, leg).part(t, 1)
		testExpectCircuit(t, leg.name+": the honest key part", statement, witness, true)
		substitute := testCloneWitness(witness)
		substitute.clientKey[0] ^= 1
		testSeal(t, statement, statement.clientRecords[0], substitute.clientKey, bytes.Clone(witness.clientIv), witness.clientPlaintexts[0])
		statement.keyCommitment = testCommitWitnessKeys(t, substitute)
		// Z1 alone refuses it: the record opens under the substitute and its content keeps every other rule
		testExpectOnly(t, leg.name+": the substitute and its C", statement, substitute, checkZ1)
		// the handshake's secret gives the honest key, whichever key the witness claims beside it
		testExpectCircuit(t, leg.name+": the handshake's key under the substitute's C", statement, witness, false)
	}
}

// The key part derives both directions always, so a C over another server key is refused, and so is a witness that
// claims that key with it.
func TestTheKeyPartBindsBothDirections(t *testing.T) {
	for _, leg := range testTlsLegs() {
		statement, witness := testBdatCapture(t, leg).part(t, 1)
		other := testCloneWitness(witness)
		other.serverKey = bytes.Clone(witness.serverKey)
		other.serverKey[0] ^= 1
		statement.keyCommitment = testCommitWitnessKeys(t, other)
		testExpectCircuit(t, leg.name+": a C over another server key", statement, witness, false)
		testExpectOnly(t, leg.name+": another server key and its C", statement, other, checkZ1)
	}
}

// Every later part opens the key part's C: a bit off in a key or an IV of either direction, or in the blind, is refused
// in every kind of later part, and the relation names Z1 for each.
func TestEveryLaterPartOpensTheKeyPartsCommitment(t *testing.T) {
	flip := func(octets []byte, at int) []byte {
		flipped := bytes.Clone(octets)
		flipped[at] ^= 0x80
		return flipped
	}
	mutations := []struct {
		what   string
		mutate func(witness *partWitness)
	}{
		{what: "a client key bit", mutate: func(witness *partWitness) {
			witness.clientKey = flip(witness.clientKey, len(witness.clientKey)-1)
		}},
		{what: "a server key bit", mutate: func(witness *partWitness) { witness.serverKey = flip(witness.serverKey, 0) }},
		{what: "a client IV bit", mutate: func(witness *partWitness) { witness.clientIv = flip(witness.clientIv, 0) }},
		{what: "a server IV bit", mutate: func(witness *partWitness) {
			witness.serverIv = flip(witness.serverIv, len(witness.serverIv)-1)
		}},
		{what: "another blind", mutate: func(witness *partWitness) { witness.keyHashBlind = flip(witness.keyHashBlind, hashBlindBytes-1) }},
	}
	for _, leg := range testTlsLegs() {
		kinds := map[partKind]bool{}
		for _, capture := range []*testCapturedParts{testBdatCapture(t, leg), testDataCapture(t, leg), testTwoRecordHeaderCapture(t, leg)} {
			for index := uint32(2); int(index) <= len(capture.statements); index += 1 {
				statement, witness := capture.part(t, index)
				kind := newF2PartCircuit(statement).kind
				if kinds[kind] {
					continue
				}
				kinds[kind] = true
				name := fmt.Sprintf("%s: %s", leg.name, testFormat(statement))
				testExpectCircuit(t, name, statement, witness, true)
				for _, mutation := range mutations {
					mutated := testCloneWitness(witness)
					mutation.mutate(mutated)
					testExpectCircuit(t, name+": "+mutation.what, statement, mutated, false)
					if failures := relationCheckPart(statement, mutated); len(failures) == 0 || failures[0].check != checkZ1 {
						t.Errorf("%s: %s: the relation says %v", name, mutation.what, failures)
					}
				}
			}
		}
		for _, kind := range []partKind{partKindEnvelope, partKindMessage, partKindHeader, partKindBody} {
			if !kinds[kind] {
				t.Errorf("%s: no part of kind %v", leg.name, kind)
			}
		}
	}
}

// In TLS 1.2 the client Finished's offset follows the transcript's length, and so which blocks of the server Finished's
// hash it falls in. A real handshake lands on one tail length; this walks all 64 over a transcript made up for each, and
// a server Finished over another transcript is refused at each.
func TestTheTls12KeyPartCoversEveryTailLength(t *testing.T) {
	leg := testTlsLegs()[2]
	capture := testBdatCapture(t, leg)
	for tail := range sha256BlockBytes {
		statement, witness := capture.part(t, 1)
		session := statement.session
		messages := make([]byte, 3*sha256BlockBytes+tail)
		for i := range messages {
			messages[i] = byte(11*i + tail)
		}
		state, err := newSha256State(messages)
		if err != nil {
			t.Fatal(err)
		}
		session.preFinishedState = state
		// the record the MX would have sent for this transcript
		clientHash, err := state.finish(nil)
		if err != nil {
			t.Fatal(err)
		}
		clientFinished := tls12FinishedMessage(witness.masterSecret, tlsLabelClientFinished, clientHash)
		serverHash, err := state.finish(clientFinished)
		if err != nil {
			t.Fatal(err)
		}
		seal := func(hash []byte) {
			record := &partRecord{raw: bytes.Clone(session.serverFinishedRecord)}
			testSeal(t, statement, record, witness.serverKey, witness.serverIv, tls12FinishedMessage(witness.masterSecret, tlsLabelServerFinished, hash))
			session.serverFinishedRecord = record.raw
		}
		name := fmt.Sprintf("a tail of %d octets", tail)
		seal(serverHash)
		if failures := relationCheckPart(statement, witness); len(failures) != 0 {
			t.Fatalf("%s: %v", name, failures)
		}
		testExpectCircuit(t, name, statement, witness, true)
		other := bytes.Clone(serverHash)
		other[0] ^= 1
		seal(other)
		testExpectOnly(t, name+" and another transcript", statement, witness, checkZ1)
	}
}

// Every blind of a real connection is drawn anew: no two of the key's, the carries' and another connection's are equal,
// and each part opens the carry the part before it published under that part's blind.
func TestNoBlindIsUsedTwice(t *testing.T) {
	zeros := make([]byte, hashBlindBytes)
	for _, leg := range testTlsLegs() {
		var seen [][]byte
		fresh := func(name string, blind []byte) {
			t.Helper()
			if len(blind) != hashBlindBytes || bytes.Equal(blind, zeros) {
				t.Errorf("%s: a blind of %d octets, or of zeros", name, len(blind))
			}
			if slices.ContainsFunc(seen, func(other []byte) bool { return bytes.Equal(other, blind) }) {
				t.Errorf("%s: a blind used before", name)
			}
			seen = append(seen, blind)
		}
		carries := 0
		for connection, capture := range []*testCapturedParts{testTwoRecordHeaderCapture(t, leg), testTwoRecordHeaderCapture(t, leg), testDataCapture(t, leg)} {
			keyBlind := capture.witnesses[0].keyHashBlind
			fresh(fmt.Sprintf("%s: connection %d's keys", leg.name, connection), keyBlind)
			var carried []byte
			for i, statement := range capture.statements {
				witness := capture.witnesses[i]
				name := fmt.Sprintf("%s: connection %d: %s", leg.name, connection, testFormat(statement))
				if !bytes.Equal(witness.keyHashBlind, keyBlind) {
					t.Errorf("%s: another key blind than the key part's", name)
				}
				if len(statement.carryIn) != 0 && !bytes.Equal(witness.carryInHashBlind, zeros) && !bytes.Equal(witness.carryInHashBlind, carried) {
					t.Errorf("%s: opens its carry under another blind than the part before published it", name)
				}
				// a part that opens no client record publishes the carry it opened again
				if len(statement.carryOut) != 0 && !bytes.Equal(statement.carryOut, statement.carryIn) {
					fresh(name+": its carry", witness.carryOutHashBlind)
					carried = witness.carryOutHashBlind
					carries += 1
				}
			}
		}
		if carries < 2 {
			t.Errorf("%s: %d carries published", leg.name, carries)
		}
	}
}
