//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The signing keys' store on state_open_swap_test.go's medium, which replaces and removes no file somebody has open.

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A signing key's file whose bytes are another key's is removed, and the key asked for anew. The file was open at its
// removal, so on Windows it stayed, and the key was refused at every look.
func TestASigningKeysWrongFileIsClosedBeforeItsRemoval(t *testing.T) {
	instance, _ := newOpenSwapInstance(t)
	disk := instance.Store(&testNetworkId)
	keysDisk, err := disk.Directory(signingKeysStoreDirectory, signingKeysStoreClass)
	if err != nil {
		t.Fatal(err)
	}
	key, other := bridge.TestSigningKey("open-swap-key"), bridge.TestSigningKey("open-swap-other")
	keyHash := bridge.SigningKeyHash(key.PublicKey())
	name := hex.EncodeToString(keyHash[:])
	writeStoreFile(t, keysDisk, name, other.PublicKey())
	keys := newTestSigningKeyStore(t, &SigningKeyStoreArgs{Disk: disk, Api: newTestSigningKeyApi(key.PublicKey())})
	if found, err := keys.Lookup(t.Context(), keyHash); err != nil || !bytes.Equal(found, key.PublicKey()) {
		t.Fatalf("the key was answered with %d bytes, %v", len(found), err)
	}
	requireStoreFile(t, keysDisk, name, key.PublicKey())
}
