// The keys' half of the part circuits (SPEC.md Z1): that the key part's keys and IVs, both directions', are what the
// handshake's secret gives and what its commitment C holds, and that every later part opens that C with them.

package smtpproof

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
)

type testKeyMutation struct {
	name   string
	mutate func(statement *partStatement, witness *partWitness)
}

// Holds the key part of a real connection to its circuit, then each mutation of it to a refusal, by the relation too.
func testKeyPartRefuses(t *testing.T, leg *testTlsLeg, mutations []testKeyMutation) {
	t.Helper()
	capture := testBdatCapture(t, leg)
	statement, witness := capture.part(t, 1)
	testCircuitAgrees(t, leg.name, statement, witness, true)
	for _, mutation := range mutations {
		statement, witness := capture.part(t, 1)
		mutation.mutate(statement, witness)
		testCircuitAgrees(t, leg.name+": "+mutation.name, statement, witness, false)
	}
}

func testFlipFirst(octets []byte) []byte {
	flipped := bytes.Clone(octets)
	flipped[0] ^= 1
	return flipped
}

func TestZ1CircuitDerivesARealConnectionsKeys(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs()[:2] {
		testKeyPartRefuses(t, leg, []testKeyMutation{
			{name: "another HS", mutate: func(_ *partStatement, witness *partWitness) { witness.handshakeSecret[0] ^= 1 }},
			{name: "a substituted client key", mutate: func(_ *partStatement, witness *partWitness) { witness.clientKey[0] ^= 1 }},
			{name: "a substituted client iv", mutate: func(_ *partStatement, witness *partWitness) { witness.clientIv = testFlipFirst(witness.clientIv) }},
			{name: "a substituted server key", mutate: func(_ *partStatement, witness *partWitness) { witness.serverKey = testFlipFirst(witness.serverKey) }},
			{name: "a substituted server iv", mutate: func(_ *partStatement, witness *partWitness) { witness.serverIv = testFlipFirst(witness.serverIv) }},
			{name: "another H_shts", mutate: func(statement *partStatement, _ *partWitness) {
				statement.session.shtsHash = testFlipFirst(statement.session.shtsHash)
			}},
			{name: "another hello hash", mutate: func(statement *partStatement, _ *partWitness) {
				statement.session.helloHash = testFlipFirst(statement.session.helloHash)
			}},
			{name: "another H_sf", mutate: func(statement *partStatement, _ *partWitness) {
				statement.session.finishedHash = testFlipFirst(statement.session.finishedHash)
			}},
		})
	}
}

func TestZ1CircuitIn12DerivesARealConnectionsKeys(t *testing.T) {
	t.Parallel()
	testKeyPartRefuses(t, testTlsLegs()[2], []testKeyMutation{
		{name: "another master secret", mutate: func(_ *partStatement, witness *partWitness) { witness.masterSecret[0] ^= 1 }},
		{name: "a substituted client key", mutate: func(_ *partStatement, witness *partWitness) { witness.clientKey[0] ^= 1 }},
		{name: "a substituted server key", mutate: func(_ *partStatement, witness *partWitness) { witness.serverKey = testFlipFirst(witness.serverKey) }},
		{name: "another client random", mutate: func(statement *partStatement, _ *partWitness) {
			statement.session.clientRandom = testFlipFirst(statement.session.clientRandom)
		}},
		{name: "another server random", mutate: func(statement *partStatement, _ *partWitness) {
			statement.session.serverRandom = testFlipFirst(statement.session.serverRandom)
		}},
		{name: "another server Finished", mutate: func(statement *partStatement, _ *partWitness) {
			statement.session.serverFinishedRecord = bytes.Clone(statement.session.serverFinishedRecord)
			statement.session.serverFinishedRecord[tlsRecordHeaderBytes+tlsExplicitNonceBytes] ^= 1
		}},
		{name: "another server Finished nonce", mutate: func(statement *partStatement, _ *partWitness) {
			statement.session.serverFinishedRecord = bytes.Clone(statement.session.serverFinishedRecord)
			statement.session.serverFinishedRecord[tlsRecordHeaderBytes] ^= 1
		}},
		{name: "another transcript", mutate: func(statement *partStatement, _ *partWitness) {
			state := *statement.session.preFinishedState
			state.chaining[0] ^= 1
			statement.session.preFinishedState = &state
		}},
	})
}

// The client Finished's offset depends on the transcript's length, and so on which blocks it falls in: a real
// handshake lands on one tail length, so this walks all 64 over a made-up transcript, each through the whole key part.
func TestZ1CircuitIn12CoversEveryTailLength(t *testing.T) {
	t.Parallel()
	capture := testBdatCapture(t, testTlsLegs()[2])
	for tail := range 64 {
		statement, witness := capture.part(t, 1)
		session := statement.session
		messages := make([]byte, 3*64+tail)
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
		serverHash, err := state.finish(tls12FinishedMessage(witness.masterSecret, tlsLabelClientFinished, clientHash))
		if err != nil {
			t.Fatal(err)
		}
		record := &partRecord{raw: bytes.Clone(session.serverFinishedRecord)}
		seal := func(hash []byte) {
			testSeal(t, statement, record, witness.serverKey, witness.serverIv, tls12FinishedMessage(witness.masterSecret, tlsLabelServerFinished, hash))
			session.serverFinishedRecord = record.raw
		}
		seal(serverHash)
		testCircuitAgrees(t, fmt.Sprintf("tail %d", tail), statement, witness, true)
		seal(testFlipFirst(serverHash))
		testCircuitAgrees(t, fmt.Sprintf("tail %d, another transcript hash", tail), statement, witness, false)
	}
}

// The headline attack (SPEC.md 9.2): a record authored to open to the honest EHLO under a key of the sidecar's
// choosing. Every check but Z1 is satisfied by that key, which is what makes the record dangerous.
func TestZ1CircuitRefusesTheKeyThatOpensARecordBenignly(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs() {
		statement, witness := testBdatCapture(t, leg).part(t, 1)
		substitute := testCloneWitness(witness)
		substitute.clientKey[0] ^= 1
		testSeal(t, statement, statement.clientRecords[0], substitute.clientKey, bytes.Clone(witness.clientIv), witness.clientPlaintexts[0])
		// the key part publishes its own C, so the sidecar commits to the key it chose
		forged, err := commitKeysHash(substitute.clientKey, substitute.clientIv, substitute.serverKey, substitute.serverIv, substitute.keyHashBlind)
		if err != nil {
			t.Fatal(err)
		}
		statement.keyCommitment = forged
		testCircuitAgrees(t, leg.name+": the substitute under its own commitment", statement, substitute, false, checkZ1)
		// the handshake's secret gives the honest key, whichever key the witness claims beside it
		testCircuitAgrees(t, leg.name+": the handshake's key", statement, witness, false)
	}
}

func TestKeyPartBindsBothDirections(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs() {
		for name, value := range map[string]func(witness *partWitness) *[]byte{
			"client key": func(witness *partWitness) *[]byte { return &witness.clientKey },
			"client IV":  func(witness *partWitness) *[]byte { return &witness.clientIv },
			"server key": func(witness *partWitness) *[]byte { return &witness.serverKey },
			"server IV":  func(witness *partWitness) *[]byte { return &witness.serverIv },
		} {
			statement, witness := testBdatCapture(t, leg).part(t, 1)
			other := testCloneWitness(witness)
			*value(other) = testFlipFirst(*value(other))
			forged, err := commitKeysHash(other.clientKey, other.clientIv, other.serverKey, other.serverIv, other.keyHashBlind)
			if err != nil {
				t.Fatal(err)
			}
			statement.keyCommitment = forged
			testCircuitAgrees(t, fmt.Sprintf("%s: a C that holds another %s", leg.name, name), statement, witness, false, checkZ1)
			// nor does a witness that claims it alongside, over an EHLO sealed to match: C opens and every record
			// reads as it should, and the derivation alone refuses it
			testSeal(t, statement, statement.clientRecords[0], other.clientKey, other.clientIv, other.clientPlaintexts[0])
			testCircuitAgrees(t, fmt.Sprintf("%s: another %s, claimed too", leg.name, name), statement, other, false, checkZ1)
		}
	}
}

func TestLaterPartOpensTheKeyPartsCommitment(t *testing.T) {
	t.Parallel()
	mutations := []testKeyMutation{
		{name: "a client key bit", mutate: func(_ *partStatement, witness *partWitness) { witness.clientKey[len(witness.clientKey)-1] ^= 0x80 }},
		{name: "a server key bit", mutate: func(_ *partStatement, witness *partWitness) { witness.serverKey = testFlipFirst(witness.serverKey) }},
		{name: "a client IV bit", mutate: func(_ *partStatement, witness *partWitness) { witness.clientIv = testFlipFirst(witness.clientIv) }},
		{name: "a server IV bit", mutate: func(_ *partStatement, witness *partWitness) { witness.serverIv = testFlipFirst(witness.serverIv) }},
		{name: "another blind", mutate: func(_ *partStatement, witness *partWitness) {
			witness.keyHashBlind = testFlipFirst(witness.keyHashBlind)
		}},
	}
	for _, leg := range testTlsLegs() {
		for name, capture := range map[string]*testCapturedParts{"bdat": testBdatCapture(t, leg), "data": testDataCapture(t, leg)} {
			for index := uint32(2); int(index) <= len(capture.statements); index += 1 {
				name := fmt.Sprintf("%s, %s, part %d", leg.name, name, index)
				statement, witness := capture.part(t, index)
				testCircuitAgrees(t, name, statement, witness, true)
				for _, mutation := range mutations {
					statement, witness := capture.part(t, index)
					mutation.mutate(statement, witness)
					testCircuitAgrees(t, name+": "+mutation.name+" off", statement, witness, false)
					failures := relationCheckPart(statement, witness)
					if !slices.ContainsFunc(failures, func(failure *relationFailure) bool { return failure.check == checkZ1 }) {
						t.Errorf("%s: %s off: the relation says %v, without Z1", name, mutation.name, failures)
					}
				}
			}
		}
	}
}
