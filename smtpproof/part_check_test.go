package smtpproof

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/urnetwork/sidecar/zk/vole"
)

// One honest part's canonical statement and proof: the key part of a connection on the first leg.
func testCheckedPart(t *testing.T) (*partStatement, []byte, []byte) {
	t.Helper()
	capture := testBdatCapture(t, testTlsLegs()[0])
	statement, witness := testCloneProven(capture.statements[0], capture.witnesses[0])
	statement.session.sendId = []byte(ExportCheckedPartSendId)
	var proof bytes.Buffer
	encoded, err := provePartF2(context.Background(), vole.DefaultProveSettings(), statement, witness, &proof)
	if err != nil {
		t.Fatal(err)
	}
	return statement, encoded, proof.Bytes()
}

// Counts what a check reads of a proof.
type testCountingReader struct {
	next      io.Reader
	readCount int
}

func (self *testCountingReader) Read(p []byte) (int, error) {
	n, err := self.next.Read(p)
	self.readCount += n
	return n, err
}

// What a sender declared and was charged for bounds its check: a length that isn't the proof's is refused, a proof whose
// head names more witness than its octets carry is refused by its head alone, and a proof past the edge's own limit
// says nothing of its sender.
func TestCheckPartHoldsASenderToItsDeclaredLength(t *testing.T) {
	ctx := context.Background()
	_, encoded, proof := testCheckedPart(t)
	settings := DefaultPartVerifySettings()
	check := func(settings *PartVerifySettings, octets []byte) (bool, error, int) {
		reader := &testCountingReader{next: bytes.NewReader(octets)}
		holds, err := CheckPart(ctx, settings, encoded, reader, int64(len(octets)))
		return holds, err, reader.readCount
	}
	if holds, err, _ := check(settings, proof); !holds || err != nil {
		t.Fatalf("the honest proof: %t, %v", holds, err)
	}
	inflated := bytes.Clone(proof)
	bits := testHeadWitnessBits(t, inflated)
	binary.LittleEndian.PutUint32(inflated[bits:], uint32(len(proof)))
	for _, c := range []struct {
		name         string
		octets       []byte
		readMaxCount int
	}{
		{name: "nothing", octets: nil, readMaxCount: 0},
		{name: "less than any proof has", octets: proof[:1024], readMaxCount: 0},
		{name: "half", octets: proof[:len(proof)/2], readMaxCount: 32},
		{name: "one octet short", octets: proof[:len(proof)-1], readMaxCount: len(proof)},
		{name: "one octet over", octets: append(bytes.Clone(proof), 0), readMaxCount: len(proof) + 1},
		{name: "a head past its octets", octets: inflated, readMaxCount: 32},
	} {
		if holds, err, readCount := check(settings, c.octets); holds || err != nil || c.readMaxCount < readCount {
			t.Errorf("%s: %t, %v, %d octets read", c.name, holds, err, readCount)
		}
	}
	if holds, err := CheckPart(ctx, settings, encoded[:len(encoded)-1], bytes.NewReader(proof), int64(len(proof))); holds || err != nil {
		t.Errorf("a statement cut short: %t, %v", holds, err)
	}

	small := DefaultPartVerifySettings()
	small.Vole.WitnessBitMaxCount = 1024
	if holds, err, _ := check(small, proof); holds || !errors.Is(err, vole.ErrTooLarge) {
		t.Errorf("an edge too small for the proof: %t, %v", holds, err)
	}
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if holds, err := CheckPart(ended, settings, encoded, bytes.NewReader(proof), int64(len(proof))); holds || !errors.Is(err, context.Canceled) {
		t.Errorf("an ended check: %t, %v", holds, err)
	}
	if limit := small.Vole.WitnessBitMaxCount; limit != 1024 {
		t.Errorf("the check changed its settings to %d", limit)
	}
}

// Where a proof's head names its witness bits: the four octets that hold the count its length follows from.
func testHeadWitnessBits(t *testing.T, proof []byte) int {
	t.Helper()
	for offset := 0; offset+4 <= 32; offset += 1 {
		if vole.ProofByteCountFor(int(binary.LittleEndian.Uint32(proof[offset:]))) == int64(len(proof)) {
			return offset
		}
	}
	t.Fatal("no field of the head gives the proof's length")
	return 0
}

// The send id of ExportCheckedPart's honest part.
const ExportCheckedPartSendId = "synthetic-id"

// For the package's external tests: one honest part, as what a verifier says of its proof under a send's id.
func ExportCheckedPart(t *testing.T) func(verifier *Verifier, sendId string) error {
	t.Helper()
	statement, _, proof := testCheckedPart(t)
	return func(verifier *Verifier, sendId string) error {
		under := testCloneStatement(statement)
		under.session.sendId = []byte(sendId)
		return verifier.backend.verifyPart(context.Background(), under, proof)
	}
}
