// The signing seam (SIGNATURES-821.md §2 step 2) for package sidecar's record, directory, disclosure, harness origin,
// approval and safety tests: a fixture's identity or approver key, still held as an ed25519.PrivateKey, signs through
// bridge's seam so a switch track changes this one line. Not for agent subkeys, record log notes, TLS or the ClientKey.

package sidecar

import (
	"crypto/ed25519"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The seam key of key's seed: byte-identical to signing with key itself while the seam means Ed25519.
func testRecordSigningKey(key ed25519.PrivateKey) *bridge.SigningSeamKey {
	seamKey, err := bridge.SigningKeyFromSeed(key.Seed())
	if err != nil {
		panic(err)
	}
	return seamKey
}
