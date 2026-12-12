package sidecar

import (
	"crypto/ed25519"
	"crypto/rand"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The seam key (protocol/bridge's signing seam) a fixture's identity seed holds: the double key of that seed (§6.9;
// owner decision 821), its ML-DSA half deterministic (bridge.TestSigningKeyFromSeed), so a fixture's statements and
// vectors are the same bytes on every run and leg. Only for keys of decision 821 (identity keys); the ClientKey,
// ticket, TLS and DKIM keys of these tests stay on crypto/ed25519.
func testSigningKeyFromSeed(seed []byte) *bridge.SigningSeamKey {
	testSigningKeys.stateLock.Lock()
	key, found := testSigningKeys.keys[string(seed)]
	testSigningKeys.stateLock.Unlock()
	if found {
		return key
	}
	key, err := bridge.TestSigningKeyFromSeed(seed)
	if err != nil {
		panic(err)
	}
	testSigningKeys.stateLock.Lock()
	defer testSigningKeys.stateLock.Unlock()
	if testSigningKeyCacheCount <= len(testSigningKeys.keys) {
		// past the bound the cache starts again, and a key still in use is made again at its next use
		clear(testSigningKeys.keys)
	}
	testSigningKeys.keys[string(seed)] = key
	return key
}

// The most seam keys testSigningKeys holds: 256. A fixture signs many statements under one key, and the ML-DSA half's
// key expansion costs about half a signature, while each key holds about 100 KB, so a test binary that makes tens of
// thousands of keys, as the http leg's one Worker does, keeps a few MB of them rather than gigabytes.
const testSigningKeyCacheCount = 256

// The seam keys made lately, by seed. A seam key is safe for concurrent use.
var testSigningKeys = struct {
	stateLock sync.Mutex
	keys      map[string]*bridge.SigningSeamKey
}{keys: map[string]*bridge.SigningSeamKey{}}

// The double signature over SignedBytes(purpose, signedType, body) by the identity key of a fixture that holds its
// identity seed as an ed25519.PrivateKey (testIdentityPublicKey's key).
func testIdentitySign(key ed25519.PrivateKey, purpose string, signedType bridge.SignedType, body []byte) []byte {
	return testSigningKeyFromSeed(key.Seed()).Sign(purpose, signedType, body)
}

// The seam public key of a fixture's identity seed: the double key's 1,984 bytes.
func testSigningPublicKeyFromSeed(seed []byte) []byte {
	return testSigningKeyFromSeed(seed).PublicKey()
}

// The identity public key of a fixture that holds its identity seed as an ed25519.PrivateKey, as the config, record and
// directory fixtures do: the double key of key.Seed(), never key's own Ed25519 public key.
func testIdentityPublicKey(key ed25519.PrivateKey) []byte {
	return testSigningPublicKeyFromSeed(key.Seed())
}

// A fresh random seam key, for a fixture that needs a key no other fixture holds.
func testRandomSigningKey() *bridge.SigningSeamKey {
	seed := make([]byte, bridge.SigningSeedByteCount)
	if _, err := rand.Read(seed); err != nil {
		panic(err)
	}
	return testSigningKeyFromSeed(seed)
}
