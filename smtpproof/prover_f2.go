package smtpproof

import (
	"bytes"
	"context"
	"fmt"

	"github.com/urnetwork/sidecar/zk/vole"
)

// The prover's side of the new proof (PROOF-V2.md 12.3c): each part proven by VOLE-in-the-head over its F2
// circuit, and a bound on a part's witness bits that the planner reads in place of the old shapes.

// Proves each part through vole over its statement's canonical bytes.
type f2PartProver struct {
	settings *vole.ProveSettings
}

func newF2PartProver(settings *vole.ProveSettings) *f2PartProver {
	if settings == nil {
		settings = vole.DefaultProveSettings()
	}
	return &f2PartProver{settings: settings}
}

func (self *f2PartProver) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	var proof bytes.Buffer
	if _, err := provePartF2(ctx, self.settings, statement, witness, &proof); err != nil {
		return nil, err
	}
	return proof.Bytes(), nil
}

// An upper bound on a part's witness bits from its public lengths alone, so that the planner can keep
// every part under the edge's limit without running a circuit. Each term is at least what its gadget
// takes (PROOF-V2.md 12.3), held to partCost by TestPartBitBoundHoldsOverRealParts.
const (
	// Z1 from the handshake secret or the master secret, with the keys' commitment: 577,685 and the
	// opening's measured.
	partBoundKeySchedule = 700_000
	// C opened from the keys as witness bits: up to 3 compressions (ChaCha20's 121 hashed octets) and the
	// inputs.
	partBoundKeyOpening = 80_000
	// A carry in or out: 1 compression, the blind and the state.
	partBoundCarry = 30_000
	// A direction's keystream setup: AES's key schedule, or nothing for ChaCha20.
	partBoundKeystreamSetup = 1_000
	// Each 16-octet AES block or 64-octet ChaCha20 block, the block's own share whatever is shared.
	partBoundAesBlock    = 1_300
	partBoundChachaBlock = 10_100
	// What the grammar reads of each client octet at most, the header scan's 259 the largest, and of each
	// server octet, the reply automaton.
	partBoundClientOctet = 300
	partBoundServerOctet = 200
)

func partKeystreamBound(suite uint16, contentBytes int) int {
	if suite == tlsSuiteChacha20Poly1305Sha256 {
		return (contentBytes + 63) / 64 * partBoundChachaBlock
	}
	return (contentBytes + 15) / 16 * partBoundAesBlock
}

// The bound of one header octet in a record under suite, its share of the keystream included.
func partHeaderOctetBound(suite uint16) int {
	return partKeystreamBound(suite, 64)/64 + partBoundClientOctet
}

// The bound for a statement: what its records' lengths and its carries can cost.
func partBitBound(statement *partStatement) int {
	session := statement.session
	bound := partBoundKeyOpening
	if statement.index == 1 {
		bound += partBoundKeySchedule
	}
	if 0 < len(statement.carryIn) {
		bound += partBoundCarry
	}
	if 0 < len(statement.carryOut) {
		bound += partBoundCarry
	}
	for _, records := range [][]*partRecord{statement.clientRecords, statement.serverRecords} {
		if 0 < len(records) {
			bound += partBoundKeystreamSetup
		}
	}
	for _, record := range statement.clientRecords {
		contentBytes := max(0, len(record.raw)-tlsRecordHeaderBytes)
		bound += partKeystreamBound(session.suite, contentBytes) + contentBytes*partBoundClientOctet
	}
	for _, record := range statement.serverRecords {
		contentBytes := max(0, len(record.raw)-tlsRecordHeaderBytes)
		bound += partKeystreamBound(session.suite, contentBytes) + contentBytes*partBoundServerOctet
	}
	return bound
}

func (self *f2PartProver) hashCommitments() bool {
	return true
}

// A Prover of the new proof: every part through vole, no key set to load or check. Its KeySet is the
// proof version (PROOF-V2.md section 2). voleSettings nil is vole's defaults.
func NewProverF2(settings *ProverSettings, voleSettings *vole.ProveSettings) *Prover {
	return &Prover{settings: settings, backend: newF2PartProver(voleSettings)}
}

// The sizes a send's parts are cut to under the new proof. A circuit is as long as what it opens, so nothing
// has to fill a shape: what every part costs again, its key opening and its carries, is about 0.1 M witness
// bits, and fewer, larger parts cost less. All three are functions of lengths and counts the edge sees
// (DESIGN-DETAILS 3.3, K3).

// The header block's records: one, since a block is at most a record's content. Only a test cuts it.
func (self *proverRun) headerSizes(length int) ([]int, error) {
	proof := self.settings.Proof
	if !self.hashCommitments {
		return proof.headerSplit(length, suiteFamily(self.result.suite), self.result.version)
	}
	recordBytes := proof.RecordContentMaxByteCount
	if 0 < self.settings.testHeaderRecordByteCount {
		recordBytes = min(recordBytes, self.settings.testHeaderRecordByteCount)
	}
	return proof.headerCut(length, recordBytes, recordBytes)
}

// The body octets one DATA body record holds.
func partBodyRecordBytes(settings *ProverSettings) int {
	recordBytes := min(settings.DataRecordByteCount, settings.Proof.RecordContentMaxByteCount)
	if 0 < settings.testDataRecordByteCount {
		recordBytes = min(recordBytes, settings.testDataRecordByteCount)
	}
	return recordBytes
}

// The commands an envelope group holds, each a record: what a part may open, up to groupMax when that is
// positive. The part's bound isn't asked: even 64 RCPTs of the longest local part and domain stay under the
// limit (TestTheLargestPlannedPartsStayUnderTheLimit), and replies that no longer fit beside them go in parts of
// their own (coverBefore).
func partEnvelopeGroupSize(proof *ProofSettings, commandCount int, groupMax int) int {
	size := min(commandCount, proof.PartRecordMaxCount)
	if 0 < groupMax {
		size = min(size, groupMax)
	}
	return size
}

// Whether a part can be proven and verified: under the new proof, its bound within the edge's witness bit
// limit; under the old, a catalog shape that holds it.
func (self *proverRun) partFits(statement *partStatement) error {
	if self.hashCommitments {
		if bound := partBitBound(statement); partWitnessBitMaxCount < bound {
			return fmt.Errorf("a part of up to %d witness bits, past the edge's %d", bound, partWitnessBitMaxCount)
		}
		return nil
	}
	_, err := partShapeFor(self.settings.Proof, statement)
	return err
}
