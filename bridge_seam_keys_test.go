// The bridge tests' decision-821 keys through protocol/bridge's signing seam: one place, built on every leg the bridge's
// tests build on, including ios_extension and sidecar_http, which leave bridge_sign_test.go out.

package sidecar

import (
	"crypto/ed25519"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The seam key of a test seed (protocol/bridge's signing seam): the double key, deterministic (testSigningKeyFromSeed).
func bridgeTestSeamKey(seed []byte) *bridge.SigningSeamKey {
	return testSigningKeyFromSeed(seed)
}

// The seam key of a fixture's decision-821 key, which fixtures outside this area still hold as an Ed25519 key.
func bridgeTestSeamKeyOf(key ed25519.PrivateKey) *bridge.SigningSeamKey {
	return bridgeTestSeamKey(key.Seed())
}
