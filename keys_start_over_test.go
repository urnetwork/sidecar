//go:build !ios_extension

// Only the enrolling host can confirm a lost network and retain its keychain.

package sidecar

import (
	"bytes"
	"testing"
)

func TestConfirmNewNetworkDeviceRetainsOnlyThatNetwork(t *testing.T) {
	instance, backend, keyStore := enrolledInstance(t)
	enrollTestNetwork(t, instance, otherTestNetworkId)
	records := readBackend(t, backend, networkFilePath(testNetworkId, keychainRecordsName))
	instance.Close()
	if err := backend.Remove(keychainWrapPath(testNetworkId)); err != nil {
		t.Fatal(err)
	}
	reopened := newInstanceOn(t, backend, keyStore)
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	if err := reopened.ConfirmNewNetworkDevice(testNetworkId, testEnrolledSignIn); err != nil {
		t.Fatal(err)
	}
	if networks := reopened.Networks(); len(networks) != 1 || networks[0].NetworkId != otherTestNetworkId {
		t.Errorf("networks %+v", networks)
	}
	retained, ok := reopened.retainedStartOverNetwork(testNetworkId)
	if !ok || retained.ReplacementCommitted {
		t.Fatalf("retained network = %+v, present = %t", retained, ok)
	}
	if got := readBackend(t, backend, retained.path()+"/"+keychainRecordsName); !bytes.Equal(got, records) {
		t.Fatal("the retired keychain changed")
	}
	if _, err := reopened.createKeychain(testNetworkId); err != nil {
		t.Errorf("the network's next enrollment: %v", err)
	}
	if _, err := reopened.keychainFor(otherTestNetworkId); err != nil {
		t.Errorf("the other network: %v", err)
	}
	if !reopened.startOverPending(testNetworkId) {
		t.Error("making a new root consumed the retirement receipt")
	}
}

// The host can still confirm a loss after the keychain rotation.
func requireConfirmationAfterRotation(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("the loss cannot be confirmed: %v", err)
	}
}
