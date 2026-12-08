// The signing seam (SIGNATURES-821.md §2 step 2): one set of names in front of every signing key of decision 821,
// identity, recovery, Delegation, forwarding and share keys, so the sig-seam-* tracks move their raw Ed25519 here
// with no change of behaviour or bytes, and the sig-switch-* tracks later turn these names to the double key
// (signing_key.go) one kind of key at a time. Until then each name means exactly one Ed25519 key, as today.
//
// Not for keys outside decision 821 (the ClientKey, DPoP, agent subkeys, SSH, TLS, DKIM and the rest): those stay
// on crypto/ed25519.

package bridge

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
)

const (
	// The algorithm a seam key's record names: today Ed25519, later SignedKeyAlgDouble.
	SignedKeyAlgSigning = SignedKeyAlgEd25519
	// A seam key's seed.
	SigningSeedByteCount = ed25519.SeedSize
	// A seam public key: today 32, later SigningPublicKeySize.
	SigningPublicKeyByteCount = ed25519.PublicKeySize
	// A seam signature: today 64, later SigningSignatureSize.
	SigningSignatureByteCount = ed25519.SignatureSize
)

// A seam signing key: today an Ed25519 key. Safe for concurrent use.
type SigningSeamKey struct {
	privateKey ed25519.PrivateKey
}

// The seam key a 32-byte seed holds: today RFC 8032's Ed25519 key of that seed, the same bytes as
// ed25519.NewKeyFromSeed.
func SigningKeyFromSeed(seed []byte) (*SigningSeamKey, error) {
	if len(seed) != SigningSeedByteCount {
		return nil, fmt.Errorf("%w: %d bytes", ErrSigningKeySeed, len(seed))
	}
	return &SigningSeamKey{privateKey: ed25519.NewKeyFromSeed(seed)}, nil
}

// The seed, for a caller that stores it (a keychain, a bundle).
func (key *SigningSeamKey) Seed() []byte {
	return key.privateKey.Seed()
}

// SigningPublicKeyByteCount bytes. A copy.
func (key *SigningSeamKey) PublicKey() []byte {
	return append([]byte(nil), key.privateKey.Public().(ed25519.PublicKey)...)
}

// The signature over SignedBytes(purpose, signedType, body), which VerifySigned under SignedKeyAlgSigning checks.
func (key *SigningSeamKey) Sign(purpose string, signedType SignedType, body []byte) []byte {
	return ed25519.Sign(key.privateKey, SignedBytes(purpose, signedType, body))
}

// The signature over message as it is, for a layout that signs bytes other than SignedBytes.
func (key *SigningSeamKey) SignMessage(message []byte) []byte {
	return ed25519.Sign(key.privateKey, message)
}

// Whether signature is the seam key's over message. False for a key or signature of another length, never a panic.
func VerifySigningMessage(publicKey []byte, message []byte, signature []byte) bool {
	if len(publicKey) != SigningPublicKeyByteCount || len(signature) != SigningSignatureByteCount {
		return false
	}
	return ed25519.Verify(publicKey, message, signature)
}

// The seam key's hash: SHA-256 of the public key, what rows hold today (recovery_key_sha256 and the like). Apart from
// SigningKeyHash, the double key's domain-separated hash, so neither changes meaning when a switch track moves a kind
// of key from one to the other.
func SigningPublicKeyHash(publicKey []byte) [sha256.Size]byte {
	return sha256.Sum256(publicKey)
}

// A fixed seam key for tests, from a label: the seed is SHA-256("urnetwork-sidecar-v1/test-signing-key" || 0x00 ||
// label). Synthetic; tests write their keys through it so a switch changes one line.
func TestSigningKey(label string) *SigningSeamKey {
	seed := sha256.Sum256(append([]byte("urnetwork-sidecar-v1/test-signing-key\x00"), label...))
	key, err := SigningKeyFromSeed(seed[:])
	if err != nil {
		panic(err)
	}
	return key
}
