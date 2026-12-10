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
// Under SignedKeyAlgDouble this is VerifySigned with the hash as the record, which already takes the carried key.
// Under SignedKeyAlgEd25519, the seam's key until its kind switches (signing_seam.go), the carried key must be 32
// bytes and hash to keyHash, and VerifySigned then checks it as an Ed25519 key. Any other algorithm has no key
// that a statement carries, so it refuses, as does a carried key that is absent or whose hash differs.
func VerifySignedByHash(signed *Signed, purpose string, expectedType SignedType, keyAlg SignedKeyAlg, keyHash []byte) ([]byte, error) {
	if signed == nil {
		return nil, ErrSignedMissing
	}
	if len(keyHash) != SigningKeyHashSize {
		return nil, fmt.Errorf("%w: a key hash of %d bytes", ErrSignedKey, len(keyHash))
	}
	carried := signed.GetPublicKey()
	switch keyAlg {
	case SignedKeyAlgDouble:
		if err := VerifySigned(signed, purpose, expectedType, keyAlg, keyHash); err != nil {
			return nil, err
		}
		return bytes.Clone(carried), nil

	case SignedKeyAlgEd25519:
		if len(carried) != SigningPublicKeyByteCount {
			return nil, fmt.Errorf("%w: a carried key of %d bytes", ErrSignedKey, len(carried))
		}
		carriedHash := SigningKeyHash(carried)
		if !bytes.Equal(carriedHash[:], keyHash) {
			return nil, fmt.Errorf("%w: a carried key whose hash is not the record's", ErrSignedKey)
		}
		if err := VerifySigned(signed, purpose, expectedType, keyAlg, carried); err != nil {
			return nil, err
		}
		return bytes.Clone(carried), nil

	default:
		return nil, fmt.Errorf("%w: algorithm %d carries no key", ErrSignedKey, int(keyAlg))
	}
}
