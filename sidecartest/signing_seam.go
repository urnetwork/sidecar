// The signing seam (SIGNATURES-821.md §2 step 2) for sidecartest's fakes: the few names its worlds sign and size
// decision 821's keys through (identity, recovery, Delegation, forwarding and share keys), so a switch track changes
// them here, not at each fake. Keys outside decision 821 (the ClientKey, DPoP, SSH, TLS, DKIM, ticket and receipt keys)
// stay on crypto/ed25519 and never come here.

package sidecartest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The seam key of a fixture's identity, recovery, Delegation or share key, which exported fixtures hold as an
// ed25519.PrivateKey because tests outside sidecartest build them: the double key of key.Seed() (§6.9; owner decision
// 821), its signatures deterministic (bridge.TestSigningKeyFromSeed), so a fixture's bytes are the same on every run.
// The key's public key is this key's PublicKey (IdentityPublicKeyOf), never key's own Ed25519 one. A forwarding key
// is a double key already (TestForwardingKey).
func SigningKeyOf(key ed25519.PrivateKey) *bridge.SigningSeamKey {
	seed := key.Seed()
	signingKeysBySeed.stateLock.Lock()
	seamKey, found := signingKeysBySeed.keys[string(seed)]
	signingKeysBySeed.stateLock.Unlock()
	if found {
		return seamKey
	}
	seamKey, err := bridge.TestSigningKeyFromSeed(seed)
	if err != nil {
		panic(err)
	}
	signingKeysBySeed.stateLock.Lock()
	defer signingKeysBySeed.stateLock.Unlock()
	if signingKeyCacheCount <= len(signingKeysBySeed.keys) {
		// past the bound the cache starts again, and a key still in use is made again at its next use
		clear(signingKeysBySeed.keys)
	}
	signingKeysBySeed.keys[string(seed)] = seamKey
	return seamKey
}

// The most seam keys signingKeysBySeed holds: 256. A fixture signs many statements under one key, and the ML-DSA
// half's key expansion costs about half a signature, while each key holds about 100 KB, so a test binary that makes
// tens of thousands of keys keeps a few MB of them rather than gigabytes.
const signingKeyCacheCount = 256

// The seam keys SigningKeyOf made lately, by seed. A seam key is safe for concurrent use.
var signingKeysBySeed = struct {
	stateLock sync.Mutex
	keys      map[string]*bridge.SigningSeamKey
}{keys: map[string]*bridge.SigningSeamKey{}}

// The identity public key of a fixture that holds its identity seed as an ed25519.PrivateKey: the double key's 1,984
// bytes (SigningKeyOf).
func IdentityPublicKeyOf(key ed25519.PrivateKey) []byte {
	return SigningKeyOf(key).PublicKey()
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
