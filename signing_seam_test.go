package sidecar

import (
	"crypto/rand"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The seam key (protocol/bridge's signing seam) a fixture's identity seed holds: byte-identical to
// ed25519.NewKeyFromSeed(seed) until a switch track turns the seam to the double key. Only for keys of decision
// 821 (identity keys); the ClientKey, ticket, TLS and DKIM keys of these tests stay on crypto/ed25519.
func testSigningKeyFromSeed(seed []byte) *bridge.SigningSeamKey {
	key, err := bridge.SigningKeyFromSeed(seed)
	if err != nil {
		panic(err)
	}
	return key
}

// The seam public key of a fixture's identity seed.
func testSigningPublicKeyFromSeed(seed []byte) []byte {
	return testSigningKeyFromSeed(seed).PublicKey()
}

// A fresh random seam key, for a fixture that needs a key no other fixture holds.
func testRandomSigningKey() *bridge.SigningSeamKey {
	seed := make([]byte, bridge.SigningSeedByteCount)
	if _, err := rand.Read(seed); err != nil {
		panic(err)
	}
	return testSigningKeyFromSeed(seed)
}
