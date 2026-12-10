// The signing seam (SIGNATURES-821.md §2 step 2) for sidecartest's fakes: the few names its worlds sign and size
// decision 821's keys through (identity, recovery, Delegation, forwarding and share keys), so a switch track changes
// them here, not at each fake. Keys outside decision 821 (the ClientKey, DPoP, SSH, TLS, DKIM, ticket and receipt keys)
// stay on crypto/ed25519 and never come here.

package sidecartest

import (
	"crypto/ed25519"
	"crypto/sha256"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The seam key of a fixture's identity, recovery, Delegation or share key, which exported fixtures still hold as an
// ed25519.PrivateKey because tests outside sidecartest build them; byte-identical to signing with key itself until a
// switch track moves the fixture to *bridge.SigningSeamKey. A forwarding key is a double key already
// (TestForwardingKey).
func SigningKeyOf(key ed25519.PrivateKey) *bridge.SigningSeamKey {
	seamKey, err := bridge.SigningKeyFromSeed(key.Seed())
	if err != nil {
		panic(err)
	}
	return seamKey
}

// A fixed seam key for a fixture, from a label (bridge.TestSigningKey).
func TestSigningKey(label string) *bridge.SigningSeamKey {
	return bridge.TestSigningKey(label)
}

// A fixed forwarding key for a fixture, from a label: a double signing key, as every forwarding key is (§6.9; owner
// decision 821), its seed SHA-256("urnetwork-sidecar-v1/test-forwarding-key" || 0x00 || label). Synthetic.
func TestForwardingKey(label string) *bridge.SigningKey {
	seed := sha256.Sum256(append([]byte("urnetwork-sidecar-v1/test-forwarding-key\x00"), label...))
	key, err := bridge.NewSigningKey(seed[:])
	if err != nil {
		panic(err)
	}
	return key
}

// The bridge.SigningKeyHash a row, pin or Pending holds of publicKey (D-TEAM-44), as a slice.
func SigningKeyHashOf(publicKey []byte) []byte {
	keyHash := bridge.SigningKeyHash(publicKey)
	return keyHash[:]
}
