//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// Step 7's auth key on the hooks leg (ENC-M14-09): the privacy harness sees it where it is minted and where it is
// sealed, and as ParseAuthKey reads it, under those kinds alone, and the admitter keeps nothing of it once the bundle is
// sealed.

package sidecar

import (
	"bytes"
	"context"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The auth key reaches testHookSecret at its mint and at the seal as enclave_auth_key, and once as the parse's auth_key,
// as nothing else, and is erased once sealed.
func TestEnclaveAuthKeyErased(t *testing.T) {
	stateLock := sync.Mutex{}
	seen := map[string]int{}
	bearer := []byte(testAuthKeyBearer())
	SetTestHooks(&TestHooks{Secret: func(kind string, secret []byte) {
		stateLock.Lock()
		defer stateLock.Unlock()
		if bytes.Contains(secret, bearer) {
			seen[kind] += 1
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })

	world := newTestEnclaveAdmitWorld(t, false, 0)
	bootstrapBytes := world.bootstrap(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, testConfigId("hooked enclave"))
	authKey, err := world.admitter.MintAuthKey(context.Background(), bootstrapBytes)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := testEnclaveKeys(t)
	if _, err := world.admitter.SealBundle(&EnclaveSealArgs{
		Bootstrap: bootstrapBytes, ProvisioningPublicKey: keys.ProvisioningPublicKey, SidecarId: NewId(), AuthKey: authKey,
	}); err != nil {
		t.Fatal(err)
	}
	if authKey.Bearer() != "" {
		t.Errorf("the auth key outlived its seal")
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	// ParseAuthKey's own sighting as it reads api's answer, auth_key, is the parse's (config_authkey.go)
	if seen["enclave_auth_key"] != 2 || seen["auth_key"] != 1 || len(seen) != 2 {
		t.Errorf("the key reached the hook as %v, want enclave_auth_key at its mint and its seal, and the parse's auth_key", seen)
	}
}
