//go:build sidecar_testhooks && !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The privacy harness sees the actual independent secret used to authenticate the service token.
func TestTlsVisitorTokenReachesTheHooks(t *testing.T) {
	recorder := recordHooks(t)
	fixture := newTlsVisitorTokenFixture(t, nil)
	session := fixture.sealAccountSession(t, NewId(), protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)
	tlsVisitorTokenTestVerify(t, fixture.serviceToken(t, fixture.httpClient(tlsAlpnHttp11), "/x", session), fixture)
	key, err := fixture.front.tokens.key(tlsFrontTestOrigin, fixture.front.visitorAuthority(tlsFrontTestOrigin, fixture.clock.Now()), false)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key.secret[:])

	recorder.stateLock.Lock()
	defer recorder.stateLock.Unlock()
	if !recorder.kinds["tls_front_visitor_token_key"] {
		t.Fatal("no tls_front_visitor_token_key reached the hook")
	}
	for _, secret := range recorder.secrets {
		if bytes.Equal(secret, key.secret[:]) {
			return
		}
	}
	t.Error("the privacy harness missed the visitor MAC key")
}
