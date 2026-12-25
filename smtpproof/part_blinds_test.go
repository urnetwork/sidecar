package smtpproof

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
)

// The blinds of a connection's commitments (SPEC.md 5.1, 10.2), and the hdr part's opening of C, beside
// part_keys_test.go's envelope, message and body parts.

// A hdr part opens the key part's C like every later part: a bit off in a key or an IV of either direction, or in the
// blind, is refused, and the relation names Z1 for each.
func TestAHeaderPartOpensTheKeyPartsCommitment(t *testing.T) {
	for _, leg := range testTlsLegs() {
		capture := testTwoRecordHeaderCapture(t, leg)
		statement, _ := capture.part(t, 4)
		if kind := newF2PartCircuit(statement).kind; kind != partKindHeader {
			t.Fatalf("%s: part 4 is of kind %v", leg.name, kind)
		}
		for name, field := range map[string]func(witness *partWitness) *[]byte{
			"client key": func(witness *partWitness) *[]byte { return &witness.clientKey },
			"client IV":  func(witness *partWitness) *[]byte { return &witness.clientIv },
			"server key": func(witness *partWitness) *[]byte { return &witness.serverKey },
			"server IV":  func(witness *partWitness) *[]byte { return &witness.serverIv },
			"blind":      func(witness *partWitness) *[]byte { return &witness.keyHashBlind },
		} {
			statement, witness := capture.part(t, 4)
			octets := field(witness)
			*octets = bytes.Clone(*octets)
			(*octets)[len(*octets)-1] ^= 0x80
			testCircuitAgrees(t, leg.name+": another "+name, statement, witness, false)
			if failures := relationCheckPart(statement, witness); len(failures) == 0 || failures[0].check != checkZ1 {
				t.Errorf("%s: another %s: the relation says %v", leg.name, name, failures)
			}
		}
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
