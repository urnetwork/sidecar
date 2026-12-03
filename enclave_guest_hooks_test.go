//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The measured init's keys on the hooks leg (ENC-M14-10): the privacy harness sees each of step 4's keys where it is
// made, P is erased before the enrollment it opened the bundle for begins, and a refused attested enrollment reaches no
// send.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

// A second attested enrollment of an enrolled sidecar is refused before it reaches api (§11.7 step 8): no barrier of an
// enrollment's or a binding's send runs, whatever the generation the first enrollment started is sending meanwhile, which
// a count of the fake api's requests cannot tell apart.
func TestEnrollAttestedRefusalReachesNoSend(t *testing.T) {
	keys, err := newEnclaveGuestKeys()
	if err != nil {
		t.Fatal(err)
	}
	defer keys.erase()
	attested := func() *SidecarAttestedKeys {
		return &SidecarAttestedKeys{
			SidecarId:     testEnclaveAttestedSidecarId,
			IdentitySeed:  bytes.Clone(keys.identitySeed),
			ClientKeySeed: bytes.Clone(keys.clientKeySeed),
			ReaderKeySeed: bytes.Clone(keys.readerKeySeed),
		}
	}
	stateLock := sync.Mutex{}
	reached := []string{}
	taken := func() []string {
		stateLock.Lock()
		defer stateLock.Unlock()
		names := reached
		reached = []string{}
		return names
	}
	SetTestHooks(&TestHooks{
		Barrier: func(name string, key string) {
			if !strings.HasPrefix(name, "identity.enroll.") && !strings.HasPrefix(name, "identity.bind.") {
				return
			}
			stateLock.Lock()
			defer stateLock.Unlock()
			reached = append(reached, name)
		},
	})
	t.Cleanup(func() { SetTestHooks(nil) })

	// the first enrollment's sends pass the barriers the hook watches, so their absence below is the refusal's
	world := newTestEnrollWorld(t)
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), AttestedKeys: attested()}); err != nil {
		t.Fatal(err)
	}
	if names := taken(); !strings.Contains(strings.Join(names, " "), "identity.enroll.before") || !strings.Contains(strings.Join(names, " "), "identity.bind.before") {
		t.Fatalf("the first enrollment's sends passed %v", names)
	}
	err = world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), AttestedKeys: attested()})
	if !errors.Is(err, ErrSidecarEnrollAttested) {
		t.Errorf("a second attested enrollment: %v", err)
	}
	if names := taken(); len(names) != 0 {
		t.Errorf("a refused attested enrollment reached %v", names)
	}
}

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
