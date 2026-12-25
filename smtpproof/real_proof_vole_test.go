// The new method (decision 1214) under whole connections: each part proven by provePartF2 and checked by
// VerifyPartStatement over its canonical statement, as the edge checks it in one pass. Registered, it is the real
// proof system of every test that asks for one (testRealProofs; SMTPPROOF_PROOF_SYSTEM=groth16 asks for the old):
// the forged messages, the mutation table's rows and the honest mails all run under these proofs
// (plan/MAIL-PROOF-TESTS.md A, D and E). A forgery passes here only if a proof of its statement verifies: nothing is
// assumed of the circuits.

package smtpproof

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/zk/vole"
)

func init() {
	testVoleRealProofs = func() testRealProofSystem { return testVoleProofs() }
}

// The edge's own settings: vole's defaults, with the part limit of DefaultPartVerifySettings.
type testVoleProofSystem struct {
	settings *PartVerifySettings
}

var testVoleProofs = sync.OnceValue(func() *testVoleProofSystem {
	return &testVoleProofSystem{settings: DefaultPartVerifySettings()}
})

// The send id a captured connection's statements carry, where the capture has none: the test jobs' own. A
// statement names its send (PROOF-V2.md section 2), and no check reads the id; the prover sets it from the job.
const testVoleSendId = "synthetic-send-id"

// Encodes statement, giving its session the test's send id first where it has none.
func testVoleEncode(statement *partStatement) ([]byte, error) {
	if statement.session != nil && len(statement.session.sendId) == 0 {
		statement.session.sendId = []byte(testVoleSendId)
	}
	return encodePartStatement(statement)
}

// prepare of testRealProofSystem: a vole part needs no keys.
func (self *testVoleProofSystem) prepare(statement *partStatement) error {
	_, err := testVoleEncode(statement)
	return err
}

// provePart of partProver, as the sidecar proves: fresh randomness, the default parameter set.
func (self *testVoleProofSystem) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	if _, err := testVoleEncode(statement); err != nil {
		return nil, err
	}
	var proof bytes.Buffer
	if _, err := provePartF2(ctx, vole.DefaultProveSettings(), statement, witness, &proof); err != nil {
		return nil, err
	}
	return proof.Bytes(), nil
}

// A proof of statement from a witness that may not satisfy it, by a prover that doesn't look; set in the hooked build.
var testVoleLyingProof func(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error)

// lyingProof of testLyingProofSystem.
func (self *testVoleProofSystem) lyingProof(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	if testVoleLyingProof == nil {
		return nil, nil
	}
	return testVoleLyingProof(ctx, statement, witness)
}

// hashCommitments: a vole part takes the hash commitments of PROOF-V2.md section 8, so the prover makes those
// for a send through it, not the old circuits' Pedersen ones.
func (self *testVoleProofSystem) hashCommitments() bool {
	return true
}

// hashCommitments: the counted prover's, so that counting a send's proofs doesn't change the commitments made
// for them.
func (self *testCountedProofs) hashCommitments() bool {
	committer, ok := self.prover.(interface{ hashCommitments() bool })
	return ok && committer.hashCommitments()
}

// verifyPart of partVerifier, as the edge checks: the canonical statement and the proof, nothing after it.
func (self *testVoleProofSystem) verifyPart(ctx context.Context, statement *partStatement, proof []byte) error {
	encoded, err := testVoleEncode(statement)
	if err != nil {
		return err
	}
	return VerifyPartStatement(ctx, self.settings, encoded, bytes.NewReader(proof))
}

// publicInputs of testRealProofSystem: what a vole proof is held to is the part's canonical statement.
func (self *testVoleProofSystem) publicInputs(statement *partStatement) ([]byte, error) {
	return testVoleEncode(statement)
}

// Format 1's head (PROOF-V2.md section 3): the parameter set's octet and the two counts.
const (
	testVolePartParams      = 1
	testVolePartWitnessBits = 4
	testVolePartConstraints = 8
	testVolePartIv          = 16
	testVolePartFixed       = 6832
)

// attempts of testRealProofSystem. What a sender who holds the honest proofs and no proof of statement can send:
// each honest proof as it is and relabeled to the other release set; each refitted to statement's own cost, its
// head naming statement's counts and its length statement's proof's, cut or filled from another proof, which is
// the attempt that reaches every check; and for two proofs of one length, the fixed fields of one with the chunks
// of the other.
func (self *testVoleProofSystem) attempts(t *testing.T, honest []*testProvenPart, statement *partStatement) [][]byte {
	t.Helper()
	attempts := [][]byte{}
	for _, part := range honest {
		attempts = append(attempts, part.encoded)
		relabeled := bytes.Clone(part.encoded)
		relabeled[testVolePartParams] = 3 - relabeled[testVolePartParams]
		attempts = append(attempts, relabeled)
	}
	encoded, err := testVoleEncode(statement)
	if err == nil {
		witnessBits, constraints, proofBytes, err := partCost(context.Background(), self.settings, encoded)
		if err == nil {
			for i, part := range honest {
				filler := honest[(i+1)%len(honest)].encoded
				if len(filler) <= testVolePartFixed {
					t.Fatalf("a proof of %d octets", len(filler))
				}
				refitted := make([]byte, 0, proofBytes)
				refitted = append(refitted, part.encoded[:min(int64(len(part.encoded)), proofBytes)]...)
				for int64(len(refitted)) < proofBytes {
					refitted = append(refitted, filler[testVolePartFixed:][:min(int64(len(filler)-testVolePartFixed), proofBytes-int64(len(refitted)))]...)
				}
				binary.LittleEndian.PutUint32(refitted[testVolePartWitnessBits:], uint32(witnessBits))
				binary.LittleEndian.PutUint32(refitted[testVolePartConstraints:], uint32(constraints))
				attempts = append(attempts, refitted)
			}
		} else if !errors.Is(err, vole.ErrTooLarge) {
			t.Logf("part %d's forged statement has no cost: %v", statement.index, err)
		}
	}
	for i, part := range honest {
		for _, other := range honest[i+1:] {
			if len(part.encoded) == len(other.encoded) {
				mixed := append(bytes.Clone(part.encoded[:testVolePartFixed]), other.encoded[testVolePartFixed:]...)
				attempts = append(attempts, mixed)
			}
		}
	}
	return attempts
}

// expectPublicInputsCount of testRealProofSystem. Each part's proof holds for its own statement, and for no statement
// with one octet changed, each at a bit of its own: 24 octets spread over it in an ordinary run, and where
// SMTPPROOF_REAL_PROOFS_LEGS names the legs every octet up to 512 of them, or 512 spread over a longer one. A changed
// statement either doesn't decode or is another claim, which the proof's first challenge binds. Returns the
// statements' octets.
func (self *testVoleProofSystem) expectPublicInputsCount(t *testing.T, name string, honest []*testProvenPart) int {
	t.Helper()
	octets, changed, undecoded := 0, 0, 0
	most := 24
	if os.Getenv("SMTPPROOF_REAL_PROOFS_LEGS") != "" {
		most = 512
	}
	for _, part := range honest {
		statement := part.public
		if err := VerifyPartStatement(context.Background(), self.settings, statement, bytes.NewReader(part.encoded)); err != nil {
			t.Fatalf("%s: part %d: an honest proof did not verify: %v", name, part.index, err)
		}
		step := max(1, len(statement)/most)
		for i, at := 0, int(part.index)%step; at < len(statement); i, at = i+1, at+step {
			if !ExportProofPartTakes(t, i) {
				continue
			}
			forged := bytes.Clone(statement)
			forged[at] ^= 1 << (at % 8)
			changed += 1
			if _, err := decodePartStatement(self.settings.Proof, forged); err != nil {
				undecoded += 1
				continue
			}
			if err := VerifyPartStatement(context.Background(), self.settings, forged, bytes.NewReader(part.encoded)); err == nil {
				t.Errorf("%s: part %d: its statement with octet %d changed: VERIFIED", name, part.index, at)
			}
		}
		octets += len(statement)
	}
	t.Logf("%s: %d statement octets; %d changed, each refused (%d didn't decode, the rest by the proof)", name, octets, changed, undecoded)
	return octets
}
