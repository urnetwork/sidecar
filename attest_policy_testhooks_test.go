//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"

	"golang.org/x/crypto/ssh"
)

// The settings seam a test that opens a whole Sidecar stands its release in through (QD-1821): settings carrying a test
// release make the Sidecar's policy store trust that release's key alone and read its copy, so the copy's policy is the
// newest; a copy no key of the settings' release signed is refused, nothing taken; and settings carrying none leave the
// store's args this build's.
func TestComputeAttestTestReleaseStandsInThroughSettings(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	document, signature := world.policy(t, 5)
	open := func(settings *AttestSettings) *ComputePolicyStore {
		t.Helper()
		args := &ComputePolicyStoreArgs{Store: newTestAttestStoreWorld(t).store, Verifier: NewComputePolicyVerifier(settings),
			Settings: settings, Clock: world.clock}
		computeAttestTestStoreArgs(settings, args)
		store, err := NewComputePolicyStore(args)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}

	trusted := DefaultAttestSettings()
	trusted.SetTestReleaseForTest([]ssh.PublicKey{world.keys.release.PublicKey()}, false, document, signature)
	if version := testAttestNewestVersion(open(trusted)); version != 5 {
		t.Fatalf("the stood-in release's copy: version %d", version)
	}

	other := DefaultAttestSettings()
	other.SetTestReleaseForTest([]ssh.PublicKey{world.keys.otherRelease.PublicKey()}, false, document, signature)
	if version := testAttestNewestVersion(open(other)); version != 0 {
		t.Fatalf("a copy no key of the settings' release signed was taken: version %d", version)
	}

	plain := DefaultAttestSettings()
	args := &ComputePolicyStoreArgs{Verifier: NewComputePolicyVerifier(plain)}
	verifier := args.Verifier
	computeAttestTestStoreArgs(plain, args)
	if args.Verifier != verifier || args.releaseGiven || args.releaseDocument != nil {
		t.Fatal("settings carrying no test release changed the store's args")
	}
}
