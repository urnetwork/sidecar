//go:build sidecar_testhooks && !sidecar_http

package sidecar

import (
	"testing"

	connectprotocol "github.com/urnetwork/connect/protocol"
)

// What one generation's connect client presents to its peers beside its ClientKey (sidecarConnectIdentity).
type SidecarConnectIdentityForTest struct {
	TlsCertificatePem []byte
	TlsPrivateKeyPem  []byte
	ProvideSecretKeys map[connectprotocol.ProvideMode][]byte
}

// The connect identity a generation derives from seed, the secret the privacy harness holds as connect_identity_seed. A
// test's stand-in for a device takes the device's place with it, as the device's own next start would: a peer's running
// contract verifies, so what the peer refuses is the stand-in's session proof and nothing before it.
func DeriveSidecarConnectIdentityForTest(t testing.TB, seed []byte) *SidecarConnectIdentityForTest {
	t.Helper()
	identity, err := newSidecarConnectIdentity(seed)
	if err != nil {
		t.Fatalf("derive a connect identity: %v", err)
	}
	return &SidecarConnectIdentityForTest{
		TlsCertificatePem: identity.tlsCertificatePem, TlsPrivateKeyPem: identity.tlsPrivateKeyPem, ProvideSecretKeys: identity.provideSecretKeys,
	}
}
