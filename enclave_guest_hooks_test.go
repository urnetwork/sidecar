//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The measured init's keys on the hooks leg (ENC-M14-10): the privacy harness sees each of step 4's keys where it is
// made, and P is erased before the enrollment it opened the bundle for begins.

package sidecar

import (
	"bytes"
	"context"
	"sync"
	"testing"
)

// P reaches testHookSecret once, as enclave_provisioning_key, beside the identity key, ClientKey, ReaderKey and SSH host
// key, and is erased, its seed gone from the guest, before the enrollment starts (§11.7 step 8: "opens them, erases P,
// enrolls").
func TestEnclaveBootErasesP(t *testing.T) {
	stateLock := sync.Mutex{}
	seen := map[string][][]byte{}
	var world *testEnclaveGuestWorld
	provisioningAtEnroll := []byte("unread")
	SetTestHooks(&TestHooks{
		Secret: func(kind string, secret []byte) {
			stateLock.Lock()
			defer stateLock.Unlock()
			seen[kind] = append(seen[kind], secret)
		},
		Barrier: func(name string, key string) {
			if name != "enclave.guest.enroll.before" {
				return
			}
			world.guest.stateLock.Lock()
			defer world.guest.stateLock.Unlock()
			provisioningAtEnroll = bytes.Clone(world.guest.keys.provisioningSeed)
		},
	})
	t.Cleanup(func() { SetTestHooks(nil) })

	bootstrapBytes, _ := testEnclaveGuestBootstrap(t)
	settings := DefaultEnclaveGuestSettings()
	directory := testEnclaveLaunchDirectory(t, bootstrapBytes, nil)
	world = newTestEnclaveGuestWorld(t, &EnclaveLaunchDirectory{Path: directory, Settings: settings}, bootstrapBytes, nil)
	if err := world.guest.Boot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if provisioningAtEnroll != nil {
		t.Errorf("P was still held when the enrollment began: %d bytes", len(provisioningAtEnroll))
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	for _, kind := range []string{"enclave_provisioning_key", "enclave_ssh_host_key", "identity_key", "ClientKey", "ReaderKey"} {
		if len(seen[kind]) != 1 {
			t.Errorf("%s reached the hook %d times", kind, len(seen[kind]))
		}
	}
	// the enrollment took the keys the hook saw, and P was none of them
	if !bytes.Equal(world.attested.IdentitySeed, seen["identity_key"][0]) || !bytes.Equal(world.attested.ReaderKeySeed, seen["ReaderKey"][0]) {
		t.Errorf("the enrollment's keys are not the ones made at boot")
	}
	for _, kept := range [][]byte{world.guest.keys.identitySeed, world.guest.keys.clientKeySeed, world.guest.keys.readerKeySeed, world.guest.keys.sshHostSeed} {
		if !bytes.Equal(kept, make([]byte, len(kept))) {
			t.Errorf("a seed outlived the boot")
		}
	}
}
