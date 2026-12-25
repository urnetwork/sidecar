package smtpproof

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/urnetwork/sidecar/zk/vole"
)

// Makes a part's proof, here or in another program. The other program gets the statement's canonical bytes and the
// witness's (encodePartWitness), so it needs nothing of the send, the connection or the core: under the build tag
// smtpproof_part this package is only the parts' statements, circuits and proofs.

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

// Makes the proof of a part from its statement and its witness as bytes, elsewhere: ProveEncodedPart takes both. The
// witness holds the mail's text and the connection's keys. It is prove's own from the call on, to clear or to hand over.
type PartProve func(ctx context.Context, statement []byte, witness []byte) ([]byte, error)

// Has each part proven by a PartProve.
type encodedPartProver struct {
	prove PartProve
}

func (self *encodedPartProver) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	encoded, err := encodePartStatement(statement)
	if err != nil {
		return nil, err
	}
	encodedWitness, err := encodePartWitness(witness)
	if err != nil {
		return nil, err
	}
	return self.prove(ctx, encoded, encodedWitness)
}

// Proves a part given as encodePartStatement's and encodePartWitness's bytes and writes the proof to out. The caller
// clears witness. On an error, what out holds is no proof.
func ProveEncodedPart(ctx context.Context, settings *vole.ProveSettings, statement []byte, witness []byte, out io.Writer) error {
	decoded, err := decodePartStatement(DefaultProofSettings(), statement)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPartStatement, err)
	}
	decodedWitness, err := decodePartWitness(witness)
	if err != nil {
		return err
	}
	claim, err := partClaim(decoded, statement, decodedWitness)
	if err != nil {
		return err
	}
	return vole.Prove(ctx, settings, claim, out)
}

// The witness's bytes between two programs of one release: a format octet, the secrets, keys and blinds as strings, the
// carry's state in 4 octets, then for each direction the count of its records in 2 octets and each plaintext with its
// length in 2. Never kept and never sent to another device.
const partWitnessFormat = 1

func encodePartWitness(witness *partWitness) ([]byte, error) {
	// made whole at once: a buffer that grows would leave copies of the secrets behind
	size := 1 + 4 + 2*2
	for _, secret := range witness.secrets() {
		size += 1 + len(*secret)
	}
	for _, plaintexts := range [][][]byte{witness.clientPlaintexts, witness.serverPlaintexts} {
		for _, plaintext := range plaintexts {
			size += 2 + len(plaintext)
		}
	}
	writer := &partStatementWriter{octets: make([]byte, 0, size)}
	writer.u8(partWitnessFormat)
	var errs []error
	for _, secret := range witness.secrets() {
		errs = append(errs, writer.short(*secret))
	}
	writer.u32(uint32(witness.carryInState))
	for _, plaintexts := range [][][]byte{witness.clientPlaintexts, witness.serverPlaintexts} {
		if 65535 < len(plaintexts) {
			return nil, errors.New("more than 65,535 plaintexts")
		}
		writer.u16(uint16(len(plaintexts)))
		for _, plaintext := range plaintexts {
			errs = append(errs, writer.long(plaintext))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return writer.octets, nil
}

// The decoded witness holds slices of octets, so clearing octets clears it.
func decodePartWitness(octets []byte) (*partWitness, error) {
	reader := &partStatementReader{octets: octets}
	if format := reader.u8(); reader.err == nil && format != partWitnessFormat {
		return nil, fmt.Errorf("witness format %d", format)
	}
	witness := &partWitness{}
	for _, secret := range witness.secrets() {
		*secret = reader.take(int(reader.u8()))
	}
	witness.carryInState = scanState(reader.u32())
	for _, plaintexts := range []*[][]byte{&witness.clientPlaintexts, &witness.serverPlaintexts} {
		for range reader.u16() {
			if reader.err != nil {
				break
			}
			*plaintexts = append(*plaintexts, reader.take(int(reader.u16())))
		}
	}
	if reader.err == nil && 0 < len(reader.octets) {
		reader.err = errors.New("octets past the end")
	}
	if reader.err != nil {
		return nil, fmt.Errorf("a part's witness: %w", reader.err)
	}
	return witness, nil
}

// Every secret, key and blind, in the order their bytes have.
func (self *partWitness) secrets() []*[]byte {
	return []*[]byte{
		&self.handshakeSecret, &self.masterSecret, &self.clientKey, &self.clientIv, &self.serverKey, &self.serverIv,
		&self.keyHashBlind, &self.carryInHashBlind, &self.carryOutHashBlind,
	}
}
