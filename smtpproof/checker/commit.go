package checker

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// The hash commitments of plan PROOF-V2.md section 8, read from that text alone: Com = SHA-256(domain || blind ||
// value), one domain octet naming the kind, a 32-octet blind, and a value of the kind's fixed length.

// The kinds' domains, and a commitment's and a blind's octets: identifiers and fixed sizes.
const (
	commitDomainKeyAes    = 1
	commitDomainKeyChacha = 2
	commitDomainHeader    = 3
	commitDomainBody      = 4

	commitByteCount      = 32
	commitBlindByteCount = 32
	// an IV as C holds it: 1.3's 12 octets, or 1.2's salt of 4 and 8 zero octets
	commitIvByteCount = 12
)

func hashCommitment(domain byte, blind []byte, value []byte) []byte {
	sum := sha256.Sum256(append(append([]byte{domain}, blind...), value...))
	return sum[:]
}

// A commitment as the wire carries it, checked as the gate checks C and a carry. Any 32 octets may be one.
func parseCommitment(encoded []byte) error {
	if len(encoded) != commitByteCount {
		return errors.New("a commitment is 32 octets")
	}
	return nil
}

// Z1's opening: the keys and the blind give C. Keys, IVs or a blind of other widths than the session's suite and
// version give no opening.
func checkKeyCommitment(version uint16, suite uint16, witness *PartWitness, encoded []byte) error {
	if err := parseCommitment(encoded); err != nil {
		return err
	}
	keyBytes, ivBytes := keyBytesOf(suite), ivBytesOf(version)
	if len(witness.ClientKey) != keyBytes || len(witness.ServerKey) != keyBytes || len(witness.ClientIv) != ivBytes || len(witness.ServerIv) != ivBytes {
		return errors.New("the witness holds keys or IVs of other widths than the session's")
	}
	if len(witness.KeyBlind) != commitBlindByteCount {
		return errors.New("the blind is not 32 octets")
	}
	domain := byte(commitDomainKeyAes)
	if keyBytes == 32 {
		domain = commitDomainKeyChacha
	}
	padding := make([]byte, commitIvByteCount-ivBytes)
	value := bytes.Join([][]byte{witness.ClientKey, witness.ClientIv, padding, witness.ServerKey, witness.ServerIv, padding}, nil)
	if !bytes.Equal(hashCommitment(domain, witness.KeyBlind, value), encoded) {
		return errors.New("the keys and blind do not open C")
	}
	return nil
}

// A carry over a scan's 24-bit state, least significant octet first, of the header's or the body's domain.
func carryCommitment(domain byte, state uint32, blind []byte) []byte {
	value := binary.LittleEndian.AppendUint32(nil, state)
	return hashCommitment(domain, blind, value[:3])
}

// The carry the edge holds where a body's scan starts: the start state, pos 2 alone, under a blind of zeros.
func startCarry() []byte {
	return carryCommitment(commitDomainBody, scanPosLf, make([]byte, commitBlindByteCount))
}

// Whether a carry on the wire opens to state under blind.
func checkCarry(encoded []byte, domain byte, state uint32, blind []byte) error {
	if err := parseCommitment(encoded); err != nil {
		return err
	}
	if 1<<24 <= state || len(blind) != commitBlindByteCount {
		return errors.New("a carry holds 24 state bits under a blind of 32 octets")
	}
	if !bytes.Equal(carryCommitment(domain, state, blind), encoded) {
		return errors.New("the carry does not open to the scan's state there")
	}
	return nil
}
