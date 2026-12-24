package smtpproof

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/urnetwork/sidecar/zk/f2"
	"github.com/urnetwork/sidecar/zk/vole"
)

// A part's proof by VOLE-in-the-head over F2 (PROOF-V2.md sections 2 and 12): the claim is the part's circuit
// over its statement's canonical bytes, so the verifier builds the same circuit from the bytes alone.

// A part's statement that does not decode under the settings, or that the relation refuses for a public
// reason: no proof of it can be accepted.
var ErrPartStatement = errors.New("smtpproof: a part statement that cannot be proven")

// The most witness bits a part's proof may have at the edge: about 32 MiB of proof (proof_part_bytes).
const partWitnessBitMaxCount = 1 << 24

// How a part's statement and its proof are checked: the proof settings the statement is decoded under,
// and the proof system's limits and parameters. Vole.WitnessBitMaxCount bounds partCost's run too.
type PartVerifySettings struct {
	Proof *ProofSettings
	Vole  *vole.VerifySettings
}

func DefaultPartVerifySettings() *PartVerifySettings {
	settings := vole.DefaultVerifySettings()
	settings.WitnessBitMaxCount = min(settings.WitnessBitMaxCount, partWitnessBitMaxCount)
	return &PartVerifySettings{
		Proof: DefaultProofSettings(),
		Vole:  settings,
	}
}

// Counts the witness bits a circuit makes and stops it at the first past the limit, so that a statement
// past it costs no more than the limit to refuse.
type partLimitBuilder struct {
	f2.Builder
	witnessBitMaxCount int
	witnessBitCount    int
}

type partLimitAbort struct{}

func (self *partLimitBuilder) Input(bit uint64) f2.Wire {
	self.witnessBitCount += 1
	if self.witnessBitMaxCount < self.witnessBitCount {
		panic(partLimitAbort{})
	}
	return self.Builder.Input(bit)
}

// vole.Measure of the claim, stopped with vole.ErrTooLarge at the first witness bit past the limit, and
// with ctx's error soon after ctx ends.
func measurePart(ctx context.Context, witnessBitMaxCount int, claim *vole.Claim) (shape *vole.Shape, err error) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(partLimitAbort); !ok {
				panic(r)
			}
			shape, err = nil, vole.ErrTooLarge
		}
	}()
	define := claim.Define
	limited := *claim
	limited.Define = func(builder f2.Builder) {
		define(&partLimitBuilder{Builder: builder, witnessBitMaxCount: witnessBitMaxCount})
	}
	return vole.Measure(ctx, &limited)
}

// The claim of a decoded statement over its canonical bytes. The prover passes its witness, the verifier
// nil; the circuit's calls depend on the statement alone.
func partClaim(statement *partStatement, encoded []byte, witness *partWitness) (*vole.Claim, error) {
	circuit := newF2PartCircuit(statement)
	if circuit.refusal != nil {
		return nil, fmt.Errorf("%w: %v", ErrPartStatement, circuit.refusal)
	}
	return &vole.Claim{
		Circuit:   circuit.name,
		Statement: encoded,
		Define: func(builder f2.Builder) {
			circuit.define(builder, witness)
		},
	}, nil
}

// The decoded statement and the verifier's claim of canonical statement bytes.
func partVerifierClaim(proof *ProofSettings, encoded []byte) (*vole.Claim, error) {
	statement, err := decodePartStatement(proof, encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPartStatement, err)
	}
	return partClaim(statement, encoded, nil)
}

// What the proof of a part's statement costs: its witness bits, its constraints and the proof's octets.
// One run of the circuit's Go code with no field work, stopped at the settings' witness bit limit
// (vole.ErrTooLarge) and when ctx ends.
func partCost(ctx context.Context, settings *PartVerifySettings, encoded []byte) (witnessBitCount int, constraintCount int, proofByteCount int64, err error) {
	claim, err := partVerifierClaim(settings.Proof, encoded)
	if err != nil {
		return 0, 0, 0, err
	}
	shape, err := measurePart(ctx, settings.Vole.WitnessBitMaxCount, claim)
	if err != nil {
		return 0, 0, 0, err
	}
	return shape.WitnessBitCount, shape.ConstraintCount, shape.ProofByteCount(), nil
}

// Checks a proof of a part's statement, given as its canonical bytes, in one run of the circuit. The proof
// must be the whole of what the reader holds: an octet past it is malformed, so the reader must end where
// the proof does.
//
// Errors: ErrPartStatement for a statement that cannot be proven, else vole's own (vole.ErrMalformed,
// vole.ErrRefused, vole.ErrTooLarge) or ctx's, unwrapped. A limit of the verifier's is ErrTooLarge, never
// ErrRefused or ErrMalformed.
func VerifyPartStatement(ctx context.Context, settings *PartVerifySettings, statement []byte, proof io.Reader) error {
	claim, err := partVerifierClaim(settings.Proof, statement)
	if err != nil {
		return err
	}
	// one pass: the shape is the proof head's, held to the settings' limits before anything past the head
	// is read, and to the circuit's own run at its end
	if err := vole.Verify(ctx, settings.Vole, claim, nil, proof); err != nil {
		return err
	}
	var past [1]byte
	if n, _ := io.ReadFull(proof, past[:]); n != 0 {
		return vole.ErrMalformed
	}
	return nil
}

// Proves a part: its statement's canonical bytes, and the proof written to out.
func provePartF2(ctx context.Context, settings *vole.ProveSettings, statement *partStatement, witness *partWitness, out io.Writer) ([]byte, error) {
	encoded, err := encodePartStatement(statement)
	if err != nil {
		return nil, err
	}
	claim, err := partClaim(statement, encoded, witness)
	if err != nil {
		return nil, err
	}
	if err := vole.Prove(ctx, settings, claim, out); err != nil {
		return nil, err
	}
	return encoded, nil
}

// Every part circuit's name: kinds by TLS version and cipher.
func partCircuitNames() []string {
	var names []string
	for _, kind := range []string{"key", "env", "msg", "hdr", "body"} {
		for _, variant := range []string{"13-aes", "13-chacha", "12-aes"} {
			names = append(names, "smtpproof/"+kind+variant+"/1")
		}
	}
	sort.Strings(names)
	return names
}

// The circuit set's digest (PROOF-V2.md section 2): SHA-256 over each circuit's name, in sorted order, and
// the op digest of its fixed reference statement (testdata/reference). Pinned, and held to the circuits by
// TestCircuitSetDigestIsPinned: a change to any circuit's gates changes it.
const partCircuitSetDigestHex = "0000000000000000000000000000000000000000000000000000000000000000"

func partCircuitSetDigestOf(names []string, ops map[string][32]byte) [32]byte {
	sorted := append([]string{}, names...)
	sort.Strings(sorted)
	hash := sha256.New()
	hash.Write([]byte("urnetwork smtpproof circuit set 1"))
	for _, name := range sorted {
		hash.Write([]byte{byte(len(name))})
		hash.Write([]byte(name))
		op := ops[name]
		hash.Write(op[:])
	}
	var digest [32]byte
	hash.Sum(digest[:0])
	return digest
}

// The proof version SmtpPreamble.proof_key_set names (PROOF-V2.md section 2): SHA-256("urnetwork smtpproof
// proof version 1" ‖ vole.FormatId() ‖ the circuit set's digest).
func PartProofVersion() [32]byte {
	set, err := hex.DecodeString(partCircuitSetDigestHex)
	if err != nil || len(set) != 32 {
		panic("smtpproof: the pinned circuit set digest is not 32 octets of hex")
	}
	formatId := vole.FormatId()
	hash := sha256.New()
	hash.Write([]byte("urnetwork smtpproof proof version 1"))
	hash.Write(formatId[:])
	hash.Write(set)
	var version [32]byte
	hash.Sum(version[:0])
	return version
}
