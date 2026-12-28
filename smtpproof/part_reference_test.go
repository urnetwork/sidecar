package smtpproof

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/zk/vole"
)

var testUpdateReferences = flag.Bool("update-references", false, "write the part circuits' reference statements again")

const testReferenceDir = "testdata/reference"

// A reference statement's file, by its circuit's name.
func testReferencePath(name string) string {
	return filepath.Join(testReferenceDir, strings.ReplaceAll(strings.TrimPrefix(name, "smtpproof/"), "/", "-")+".statement")
}

// A captured statement with every value that only fills the gates made fixed: the ciphertexts, the hashes,
// the randoms, S_ckx's words, the commitments and send_id. Its lengths, roles and preamble stay, so its
// circuit has the captured part's shape.
func testReferenceStatement(statement *partStatement) *partStatement {
	reference := testCloneStatement(statement)
	fill := func(value []byte, seed byte) []byte {
		filled := make([]byte, len(value))
		for i := range filled {
			filled[i] = seed + byte(i*31)
		}
		return filled
	}
	session := *reference.session
	session.sendId = []byte("reference-id")
	session.shtsHash = fill(session.shtsHash, 1)
	session.helloHash = fill(session.helloHash, 2)
	session.finishedHash = fill(session.finishedHash, 3)
	session.clientRandom = fill(session.clientRandom, 4)
	session.serverRandom = fill(session.serverRandom, 5)
	reference.session = &session
	reference.keyCommitment = fill(reference.keyCommitment, 6)
	if reference.carryIn != nil {
		reference.carryIn = fill(reference.carryIn, 7)
	}
	if reference.carryOut != nil {
		reference.carryOut = fill(reference.carryOut, 8)
	}
	for i, record := range reference.clientRecords {
		raw := append([]byte{}, record.raw[:tlsRecordHeaderBytes]...)
		reference.clientRecords[i] = &partRecord{seq: record.seq, raw: append(raw, fill(record.raw[tlsRecordHeaderBytes:], byte(9+i))...)}
	}
	for i, record := range reference.serverRecords {
		raw := append([]byte{}, record.raw[:tlsRecordHeaderBytes]...)
		reference.serverRecords[i] = &partRecord{seq: record.seq, raw: append(raw, fill(record.raw[tlsRecordHeaderBytes:], byte(99+i))...)}
	}
	return reference
}

// The circuit set's digest over the reference statements in testdata.
func testCircuitSetDigest(t *testing.T) [32]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(testReferenceDir, "*.statement"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(paths)
	var names []string
	ops := map[string][32]byte{}
	for _, path := range paths {
		encoded, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := partVerifierClaim(DefaultProofSettings(), encoded)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if testReferencePath(claim.Circuit) != path {
			t.Fatalf("%s holds the reference of %s", path, claim.Circuit)
		}
		shape, err := vole.Measure(context.Background(), claim)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, claim.Circuit)
		ops[claim.Circuit] = shape.OpDigest()
	}
	return partCircuitSetDigestOf(names, ops)
}

// Every circuit of the set has its reference statement, and the pinned digest is the reference
// statements' own: a change to any circuit's gates fails here, and then its version changes with the pin.
func TestCircuitSetDigestIsPinned(t *testing.T) {
	if *testUpdateReferences {
		if err := os.MkdirAll(testReferenceDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, leg := range testTlsLegs() {
			for _, capture := range []*testCapturedParts{testBdatCapture(t, leg), testDataCapture(t, leg), testTwoRecordHeaderCapture(t, leg)} {
				for i, statement := range capture.statements {
					hashed, _ := testCloneProven(statement, capture.witnesses[i])
					reference := testReferenceStatement(hashed)
					circuit := newF2PartCircuit(reference)
					if circuit.refusal != nil {
						t.Fatalf("%s: %s: the reference is refused: %v", leg.name, testFormat(statement), circuit.refusal)
					}
					path := testReferencePath(circuit.name)
					if _, err := os.Stat(path); err == nil {
						continue
					}
					encoded, err := encodePartStatement(reference)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, encoded, 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	for _, name := range partCircuitNames() {
		if _, err := os.Stat(testReferencePath(name)); err != nil {
			t.Errorf("%s has no reference statement: %v", name, err)
		}
	}
	digest := testCircuitSetDigest(t)
	if got := hex.EncodeToString(digest[:]); got != partCircuitSetDigestHex {
		t.Errorf("the circuit set's digest is %s, pinned %s: a circuit's gates changed, so its version must too", got, partCircuitSetDigestHex)
	}
}

func TestPartProofVersionDependsOnTheFormatAndTheSet(t *testing.T) {
	version := PartProofVersion()
	set, _ := hex.DecodeString(partCircuitSetDigestHex)
	formatId := vole.FormatId()
	want := sha256.Sum256(append(append([]byte("urnetwork smtpproof proof version 1"), formatId[:]...), set...))
	if version != want {
		t.Errorf("the proof version %x, want %x", version, want)
	}
}
