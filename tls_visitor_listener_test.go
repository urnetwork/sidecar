//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The registration's real HTTP app verifies a browser session through the listener without any private
// key API. Only its exact listener and origin can use the generation. Grant replacement and close retire it.
func TestTlsVisitorListenerVerifiesOnlyItsOwnToken(t *testing.T) {
	clock := newTlsFrontTestClock()
	now := clock.Now()
	registration := &testTlsListenRegistration{tlsFrontTestListener: newTlsFrontTestListener(NewId())}
	policy := newTlsFrontTestPolicy()
	grant := policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	grant.Expires = now.Add(46 * time.Second)
	listener := newTlsListenTestListener(t, clock, registration, policy, nil)
	app := serveTestTlsApp(t, listener)
	client := tlsListenTestClient(t, tlsFrontTestServerName, func() net.Conn {
		return tlsListenTestVisit(t, registration, tlsFrontTestServerName, now.Add(time.Hour))
	})
	userId, networkId := NewId(), NewId()
	session := &tlsSession{kind: tlsSessionKindAccount, userId: userId, networkId: networkId,
		audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, issueTime: now, expireTime: now.Add(time.Hour)}
	copy(session.sessionId[:], NewId().Bytes())
	cookie, err := listener.front.sessions.sealSession(tlsFrontTestOrigin, session)
	if err != nil {
		t.Fatal(err)
	}
	visit := func() string {
		t.Helper()
		request := tlsAudienceTestRequest(t, "/private", cookie, false)
		request.Header.Set("Authorization", "Bearer synthetic-caller")
		response, _ := tlsFrontTestDo(t, client, request)
		if response.StatusCode != http.StatusOK {
			t.Fatalf("private request returned %d", response.StatusCode)
		}
		passed := testSocketAwait(t, app.requests, "the local app request")
		token, ok := strings.CutPrefix(passed.header.Get("Authorization"), "Bearer ")
		if !ok || token == "" || token == "synthetic-caller" || passed.header.Get("Cookie") != "" {
			t.Fatal("a caller credential crossed the listener")
		}
		return token
	}
	first := visit()
	claims, err := listener.VerifyVisitorToken(tlsFrontTestOrigin, first, now)
	if err != nil || claims.Subject != userId.String() || claims.NetworkId != networkId.String() || claims.ClientId != "" ||
		claims.ExpireAt != grant.Expires.Unix() || claims.Route != "required" || claims.Charge != "none" {
		t.Fatal("the listener did not verify the grant-bounded browser identity")
	}
	other := newTlsListenTestListener(t, clock, &testTlsListenRegistration{tlsFrontTestListener: newTlsFrontTestListener(NewId())}, policy, nil)
	if _, err := other.VerifyVisitorToken(tlsFrontTestOrigin, first, now); err == nil {
		t.Fatal("another registered listener accepted the service identity")
	}
	if _, err := listener.VerifyVisitorToken(tlsFrontTestOrigin+":8443", first, now); err == nil {
		t.Fatal("another port was accepted")
	}
	if _, err := listener.VerifyVisitorToken(tlsFrontTestOrigin, first, grant.Expires); err == nil {
		t.Fatal("the exclusive expiry instant was accepted")
	}
	policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	if _, err := listener.VerifyVisitorToken(tlsFrontTestOrigin, first, now); err == nil {
		t.Fatal("a grant replacement preserved the prior signing authority")
	}
	second := visit()
	if _, err := listener.VerifyVisitorToken(tlsFrontTestOrigin, second, now); err != nil || first == second {
		t.Fatal("the new grant did not deliver an independent generation")
	}
	if _, err := listener.VerifyVisitorToken(tlsFrontTestOrigin, first, now); err == nil {
		t.Fatal("the retired generation came back")
	}
	listener.Close()
	if _, err := listener.VerifyVisitorToken(tlsFrontTestOrigin, second, now); err == nil {
		t.Fatal("a closed listener accepted a token")
	}
}
