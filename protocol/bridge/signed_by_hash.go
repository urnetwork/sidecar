// Checks a Signed whose verifier holds only its signing key's 32-byte hash (§6.9's keys row; owner decision 821;
// D-TEAM-44): rows, pins and links keep SigningKeyHash, and the whole key rides in Signed.public_key, or a
// verifier finds it by hash in its own store (the sidecar's SigningKeyStore) before it calls VerifySigned.
//
// Package-level functions are safe for concurrent use.

package bridge

import (
	"bytes"
	"fmt"
)

// Checks signed as VerifySigned does under keyAlg, the key being the one Signed.public_key carries once its
// SigningKeyHash is keyHash. Answers that key, a copy, beside nil, so a caller keeps it by its hash and checks the
// signer's next statement without it riding along.
//
// Only a double key rides in a statement (§6.9's keys row), every kind of key decision 821 names having switched to
// it, the identity key last: under SignedKeyAlgDouble this is VerifySigned with the hash as the record, which takes the
// carried key, and both halves must verify. Any other algorithm has no key that a statement carries, so it refuses, as
// does a carried key that is absent or whose hash differs.
func VerifySignedByHash(signed *Signed, purpose string, expectedType SignedType, keyAlg SignedKeyAlg, keyHash []byte) ([]byte, error) {
	if signed == nil {
		return nil, ErrSignedMissing
	}
	if len(keyHash) != SigningKeyHashSize {
		return nil, fmt.Errorf("%w: a key hash of %d bytes", ErrSignedKey, len(keyHash))
	}
	if keyAlg != SignedKeyAlgDouble {
		return nil, fmt.Errorf("%w: algorithm %d carries no key", ErrSignedKey, int(keyAlg))
	}
	if err := VerifySigned(signed, purpose, expectedType, keyAlg, keyHash); err != nil {
		return nil, err
	}
	return bytes.Clone(signed.GetPublicKey()), nil
}
