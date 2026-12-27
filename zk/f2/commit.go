package f2

import (
	"crypto/sha256"
)

// Hash commitments, which tie a connection's proofs together where Pedersen commitments did (PROOF-V2.md
// section 8): Com(value, blind) = SHA-256(domain || blind || value), one domain octet naming the kind, a
// 32-octet blind and a value of the kind's fixed length. Binding is SHA-256's collision resistance; hiding
// holds in the random oracle model, the blind being fresh from crypto/rand for each commitment.

const CommitBlindBytes = 32

// The commitment of a value under a blind, outside the circuit.
func CommitValue(domain byte, blind []byte, value []byte) []byte {
	hash := sha256.New()
	hash.Write([]byte{domain})
	hash.Write(blind)
	hash.Write(value)
	return hash.Sum(nil)
}

// Asserts that value under blind commits to the public commitment: one SHA-256 of 33 + len(value) octets,
// a compression for each 64 octets of it and its padding.
func AssertCommitment(builder Builder, domain byte, blind []Octet, value []Octet, commitment []byte) {
	message := append([]Octet{PublicOctet(domain)}, blind...)
	message = append(message, value...)
	AssertOctetsEqual(builder, Sha256(builder, message), commitment)
}
