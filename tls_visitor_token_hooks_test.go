//go:build sidecar_testhooks && !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The privacy harness sees the visitor tokens' key where it is derived (owner decision 811): a seed the hook saw is the
// one whose public key the JWKS publishes, under which the service's token verifies.
func TestTlsVisitorTokenReachesTheHooks(t *testing.T) {
	recorder := recordHooks(t)
	fixture := newTlsVisitorTokenFixture(t, nil)
	session := fixture.sealAccountSession(t, NewId(), protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)
	keys := fixture.fetchJwks(t)
	tlsVisitorTokenTestVerify(t, fixture.serviceToken(t, fixture.httpClient(tlsAlpnHttp11), "/x", session), keys)

	recorder.stateLock.Lock()
	defer recorder.stateLock.Unlock()
	if !recorder.kinds["tls_front_visitor_token_key"] {
		t.Fatal("no tls_front_visitor_token_key reached the hook")
	}
	found := false
	for _, secret := range recorder.secrets {
		if len(secret) != ed25519.SeedSize {
			continue
		}
		public := ed25519.NewKeyFromSeed(secret).Public().(ed25519.PublicKey)
		for _, key := range keys {
			found = found || bytes.Equal(public, key)
		}
	}
	if !found {
		t.Error("no seed the hook saw signs the JWKS's key")
	}
}
