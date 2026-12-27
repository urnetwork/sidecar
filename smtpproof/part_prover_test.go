//go:build !smtpproof_part

package smtpproof

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/urnetwork/sidecar/zk/vole"
)

// A part's statement and witness as a prover hands them over.
type testHandedPart struct {
	name      string
	statement *partStatement
	witness   *partWitness
}

func testHandedParts(t *testing.T, leg *testTlsLeg, capture *testCapturedParts) []*testHandedPart {
	t.Helper()
	var parts []*testHandedPart
	for i := range capture.statements {
		statement, witness := testCloneProven(capture.statements[i], capture.witnesses[i])
		statement.session.sendId = []byte("synthetic-id")
		parts = append(parts, &testHandedPart{name: leg.name + ": " + testFormat(statement), statement: statement, witness: witness})
	}
	return parts
}

// The witness's bytes hold every one of its fields, and what is cut short, has an octet too many or names another format
// is refused. Clearing the bytes clears what was read from them.
func TestPartWitnessBytesHoldTheWholeWitness(t *testing.T) {
	secretCount := 0
	for i := range reflect.TypeFor[partWitness]().NumField() {
		field := reflect.TypeFor[partWitness]().Field(i)
		switch {
		case field.Type == reflect.TypeFor[[]byte]():
			secretCount++
		case field.Name == "carryInState" || field.Name == "clientPlaintexts" || field.Name == "serverPlaintexts":
		default:
			t.Errorf("encodePartWitness doesn't know %s", field.Name)
		}
	}
	if listed := len(new(partWitness).secrets()); listed != secretCount {
		t.Errorf("%d of %d secrets are listed", listed, secretCount)
	}
	for _, leg := range testTlsLegs() {
		for _, part := range append(testHandedParts(t, leg, testBdatCapture(t, leg)), testHandedParts(t, leg, testDataCapture(t, leg))...) {
			encoded, err := encodePartWitness(part.witness)
			if err != nil {
				t.Fatalf("%s: %v", part.name, err)
			}
			if len(encoded) != cap(encoded) {
				t.Errorf("%s: %d octets in %d: the buffer grew or was too large", part.name, len(encoded), cap(encoded))
			}
			decoded, err := decodePartWitness(encoded)
			if err != nil {
				t.Fatalf("%s: %v", part.name, err)
			}
			if failures := relationCheckPart(part.statement, decoded); len(failures) != 0 {
				t.Errorf("%s: the witness read back: %v", part.name, failures)
			}
			again, err := encodePartWitness(decoded)
			if err != nil || !bytes.Equal(again, encoded) || decoded.carryInState != part.witness.carryInState {
				t.Errorf("%s: the witness read back has other bytes: %v", part.name, err)
			}
			for size := range encoded {
				if _, err := decodePartWitness(encoded[:size]); err == nil {
					t.Fatalf("%s: %d of %d octets were taken", part.name, size, len(encoded))
				}
			}
			if _, err := decodePartWitness(append(bytes.Clone(encoded), 0)); err == nil {
				t.Errorf("%s: an octet past the end was taken", part.name)
			}
			clear(encoded)
			for i, secret := range decoded.secrets() {
				if !bytes.Equal(*secret, make([]byte, len(*secret))) {
					t.Errorf("%s: secret %d outlives its bytes", part.name, i)
				}
			}
			if _, err := decodePartWitness(encoded); err == nil {
				t.Errorf("%s: format 0 was taken", part.name)
			}
		}
	}
}

// A prover whose proofs are made elsewhere hands over all that they need: the edge's check takes each one. A refusal
// there, and a statement or a witness that isn't one, is an error and no proof.
func TestPartProofsMadeElsewhereVerify(t *testing.T) {
	ctx := context.Background()
	settings := DefaultPartVerifySettings()
	leg := testTlsLegs()[0]
	var statement, witness []byte
	backend := NewProverWith(DefaultProverSettings(), func(ctx context.Context, partStatement []byte, partWitness []byte) ([]byte, error) {
		statement, witness = partStatement, bytes.Clone(partWitness)
		defer clear(partWitness)
		var proof bytes.Buffer
		err := ProveEncodedPart(ctx, vole.DefaultProveSettings(), partStatement, partWitness, &proof)
		return proof.Bytes(), err
	}).backend
	for _, part := range testHandedParts(t, leg, testBdatCapture(t, leg)) {
		proof, err := backend.provePart(ctx, part.statement, part.witness)
		if err != nil {
			t.Fatalf("%s: %v", part.name, err)
		}
		encoded, err := encodePartStatement(part.statement)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyPartStatement(ctx, settings, encoded, bytes.NewReader(proof)); err != nil {
			t.Errorf("%s: %v", part.name, err)
		}
		if failures := relationCheckPart(part.statement, part.witness); len(failures) != 0 {
			t.Errorf("%s: the send's own witness was changed: %v", part.name, failures)
		}
	}
	if err := ProveEncodedPart(ctx, vole.DefaultProveSettings(), statement[:len(statement)-1], witness, &bytes.Buffer{}); !errors.Is(err, ErrPartStatement) {
		t.Errorf("a statement cut short: %v", err)
	}
	if err := ProveEncodedPart(ctx, vole.DefaultProveSettings(), statement, witness[:len(witness)-1], &bytes.Buffer{}); err == nil {
		t.Error("a witness cut short was proven")
	}
	refusal := errors.New("no")
	refused := NewProverWith(DefaultProverSettings(), func(context.Context, []byte, []byte) ([]byte, error) { return nil, refusal }).backend
	part := testHandedParts(t, leg, testBdatCapture(t, leg))[0]
	if proof, err := refused.provePart(ctx, part.statement, part.witness); !errors.Is(err, refusal) || proof != nil {
		t.Errorf("a refusal: %d octets, %v", len(proof), err)
	}
}
