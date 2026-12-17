// The signing seam (SIGNATURES-821.md §2 step 2): one set of names in front of every signing key of decision 821,
// identity, recovery, Delegation, forwarding and share keys. The sig-seam-* tracks moved their raw Ed25519 here with no
// change of behaviour or bytes, and the sig-switch-* tracks moved one kind of key at a time to the double key
// (signing_key.go). Identity keys switched last (sig-switch-identity), and every name here switched with them: each
// now means the double key, Ed25519 and ML-DSA-65 of one 32-byte seed, a 1,984-byte public key and a 3,373-byte
// signature of which both halves must verify (§6.9, D-PROTO-27; owner decision 821). No name here means an Ed25519
// key alone any more, and since sig-old-out no algorithm does (signed.go). The names stay, as names of the double key,
// while tracks in flight still use them; retiring them for signing_key.go's own is one mechanical rename across
// sidecar, sdk and server once those tracks land (question sig-old-out-seam-names).
//
// Not for keys outside decision 821 (the ClientKey, DPoP, agent subkeys, SSH, TLS, DKIM and the rest): those stay
// on crypto/ed25519.

package bridge

import (
	"bytes"
	"crypto/sha256"
)

const (
	// The algorithm a seam key's record names: the double key.
	SignedKeyAlgSigning = SignedKeyAlgDouble
	// A seam key's seed.
	SigningSeedByteCount = SigningKeySeedSize
	// A seam public key: the double key's, 1,984 B.
	SigningPublicKeyByteCount = SigningPublicKeySize
	// A seam signature: the double signature, 3,373 B.
	SigningSignatureByteCount = SigningSignatureSize
)

// A seam signing key: the double key of its seed. Safe for concurrent use.
type SigningSeamKey struct {
	seed       []byte
	signingKey *SigningKey
	// a test key's ML-DSA half signs deterministically, so a test's statements and vectors are the same bytes on every
	// run and leg; every other key's is hedged, as the product's is (§6.9)
	deterministic bool
}

// The seam key a 32-byte seed holds: the double key NewSigningKey makes of it, which signs hedged.
func SigningKeyFromSeed(seed []byte) (*SigningSeamKey, error) {
	return newSigningSeamKey(seed, false)
}

// SigningKeyFromSeed's key, its ML-DSA half deterministic (FIPS 204's deterministic variant): for tests and their
// vectors only, which every leg rebuilds to the byte. What the product signs is hedged.
func TestSigningKeyFromSeed(seed []byte) (*SigningSeamKey, error) {
	return newSigningSeamKey(seed, true)
}

func newSigningSeamKey(seed []byte, deterministic bool) (*SigningSeamKey, error) {
	signingKey, err := NewSigningKey(seed)
	if err != nil {
		return nil, err
	}
	return &SigningSeamKey{seed: bytes.Clone(seed), signingKey: signingKey, deterministic: deterministic}, nil
}

// The seed, for a caller that stores it (a keychain, a bundle). A copy.
func (key *SigningSeamKey) Seed() []byte {
	return bytes.Clone(key.seed)
}

// SigningPublicKeyByteCount bytes. A copy.
func (key *SigningSeamKey) PublicKey() []byte {
	return key.signingKey.PublicKey()
}

// The double key itself, for a caller that signs or checks through signing_key.go's functions.
func (key *SigningSeamKey) SigningKey() *SigningKey {
	return key.signingKey
}

// The double signature over SignedBytes(purpose, signedType, body), which VerifySigned under SignedKeyAlgSigning
// checks. Nil where the double key cannot sign, which no key this file makes meets, and which verifies nowhere.
func (key *SigningSeamKey) Sign(purpose string, signedType SignedType, body []byte) []byte {
	return key.SignMessage(SignedBytes(purpose, signedType, body))
}

// The double signature over message as it is, for a layout that signs bytes other than SignedBytes. Nil where the
// double key cannot sign, as for Sign.
func (key *SigningSeamKey) SignMessage(message []byte) []byte {
	signature, err := key.signingKey.signMessage(message, key.deterministic)
	if err != nil {
		return nil
	}
	return signature
}

// Whether signature is the seam key's double signature over message, both halves. False for a key or signature of
// another length, never a panic.
func VerifySigningMessage(publicKey []byte, message []byte, signature []byte) bool {
	return VerifyMessage(publicKey, message, signature) == nil
}

// SHA-256 of the public key alone, the plain hash rows held while the seam meant Ed25519. Apart from SigningKeyHash,
// the double key's domain-separated hash, which rows, pins and links hold (§6.9's key hash): nothing checks a signer
// by this one, and a test holds it up as the hash a row must not take.
func SigningPublicKeyHash(publicKey []byte) [sha256.Size]byte {
	return sha256.Sum256(publicKey)
}

// A fixed seam key for tests, from a label: the seed is SHA-256("urnetwork-sidecar-v1/test-signing-key" || 0x00 ||
// label), its signatures deterministic (TestSigningKeyFromSeed). Synthetic.
func TestSigningKey(label string) *SigningSeamKey {
	seed := sha256.Sum256(append([]byte("urnetwork-sidecar-v1/test-signing-key\x00"), label...))
	key, err := TestSigningKeyFromSeed(seed[:])
	if err != nil {
		panic(err)
	}
	return key
}
