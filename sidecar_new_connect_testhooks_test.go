//go:build sidecar_testhooks && !sidecar_http

package sidecar

// The connect identity a stand-in takes from a device's seed (sidecar_new_connect_testhooks.go).

import (
	"bytes"
	"maps"
	"testing"

	connectprotocol "github.com/urnetwork/connect/protocol"
)

// A stand-in built from a device's seed presents what the device's own client does, and one from another seed nothing of
// it.
func TestDeriveSidecarConnectIdentityForTestIsTheGenerations(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, sidecarConnectIdentitySeedByteCount)
	generation, err := newSidecarConnectIdentity(seed)
	if err != nil {
		t.Fatal(err)
	}
	derived := DeriveSidecarConnectIdentityForTest(t, seed)
	if !bytes.Equal(derived.TlsCertificatePem, generation.tlsCertificatePem) || !bytes.Equal(derived.TlsPrivateKeyPem, generation.tlsPrivateKeyPem) ||
		!maps.EqualFunc(derived.ProvideSecretKeys, generation.provideSecretKeys, bytes.Equal) {
		t.Fatal("the derived identity is not the generation's")
	}
	other := DeriveSidecarConnectIdentityForTest(t, bytes.Repeat([]byte{8}, sidecarConnectIdentitySeedByteCount))
	if bytes.Equal(derived.TlsCertificatePem, other.TlsCertificatePem) ||
		bytes.Equal(derived.ProvideSecretKeys[connectprotocol.ProvideMode_Network], other.ProvideSecretKeys[connectprotocol.ProvideMode_Network]) {
		t.Fatal("two seeds derive one identity")
	}
}
