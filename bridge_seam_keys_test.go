// The bridge tests' decision-821 keys through protocol/bridge's signing seam: one place, built on every leg the bridge's
// tests build on (the ios_extension and sidecar_http legs too, which leave bridge_sign_test.go out), so a switch track
// changes a line here and not each test's key.

package sidecar

import (
	"crypto/ed25519"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The seam key of a test seed (protocol/bridge's signing seam): a switch track changes this line, not each test's key.
func bridgeTestSeamKey(seed []byte) *bridge.SigningSeamKey {
	key, err := bridge.SigningKeyFromSeed(seed)
	if err != nil {
		panic(err)
	}
	return key
}

// The seam key of a fixture's decision-821 key, which fixtures outside this area still hold as an Ed25519 key.
func bridgeTestSeamKeyOf(key ed25519.PrivateKey) *bridge.SigningSeamKey {
	return bridgeTestSeamKey(key.Seed())
}
