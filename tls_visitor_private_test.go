//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The retired visitor key path reaches neither a public key nor the service, under every audience.
func TestTlsVisitorTokenNoPublicKeys(t *testing.T) {
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_PUBLIC, protocol.AclAudience_ACL_AUDIENCE_LINK,
		protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE,
		protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED} {
		fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
			fixture.policy.setGrant(audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		})
		client := fixture.httpClient(tlsAlpnHttp11)
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			request := tlsAudienceTestRequest(t, tlsVisitorTokenJwksPath, "", false)
			request.Method = method
			if response, _ := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusNotFound {
				t.Errorf("%s: %s returned %d", audience, method, response.StatusCode)
			}
		}
		if dials, _ := fixture.backend.counts(); dials != 0 {
			t.Errorf("%s: %d dials", audience, dials)
		}
	}
}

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

// Even with a correct MAC, only the exact current issuer profile can represent a visitor.
func TestTlsVisitorTokenRejectsOtherProfiles(t *testing.T) {
	fixture := newTlsVisitorTokenFixture(t, nil)
	now := fixture.clock.Now()
	session := fixture.sealAccountSession(t, NewId(), protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)
	token := fixture.serviceToken(t, fixture.httpClient(tlsAlpnHttp11), "/x", session)
	authority := fixture.front.visitorAuthority(tlsFrontTestOrigin, now)
	key, err := fixture.front.tokens.key(tlsFrontTestOrigin, authority, false)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key.secret[:])
	claims, err := fixture.front.VerifyVisitorToken(tlsFrontTestOrigin, token, now)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(candidate string) {
		t.Helper()
		if _, err := fixture.front.VerifyVisitorToken(tlsFrontTestOrigin, candidate, now); err == nil {
			t.Fatal("an invalid visitor profile was accepted")
		}
	}
	header := tlsVisitorTokenHeader{Alg: "HS256", Type: "JWT", KeyId: key.kid()}
	makeToken := func(h tlsVisitorTokenHeader, c TlsVisitorToken) string {
		t.Helper()
		first, _ := json.Marshal(&h)
		second, _ := json.Marshal(&c)
		input := base64.RawURLEncoding.EncodeToString(first) + "." + base64.RawURLEncoding.EncodeToString(second)
		return input + "." + base64.RawURLEncoding.EncodeToString(key.mac(input))
	}
	for _, change := range []func(*tlsVisitorTokenHeader){
		func(h *tlsVisitorTokenHeader) { h.Alg = "EdDSA" },
		func(h *tlsVisitorTokenHeader) { h.Alg = "none" },
		func(h *tlsVisitorTokenHeader) { h.Type = "other" },
		func(h *tlsVisitorTokenHeader) { h.KeyId = "" },
	} {
		other := header
		change(&other)
		reject(makeToken(other, *claims))
	}
	for _, change := range []func(*TlsVisitorToken){
		func(c *TlsVisitorToken) { c.Issuer += ":8443" },
		func(c *TlsVisitorToken) { c.Audience += ":8443" },
		func(c *TlsVisitorToken) { c.NetworkId = "" },
		func(c *TlsVisitorToken) { c.Subject = "" },
		func(c *TlsVisitorToken) { c.ClientId = "invalid" },
		func(c *TlsVisitorToken) { c.Route = "public" },
		func(c *TlsVisitorToken) { c.Charge = "other" },
		func(c *TlsVisitorToken) { c.JwtId = "" },
		func(c *TlsVisitorToken) { c.IssuedAt += 1 },
		func(c *TlsVisitorToken) { c.ExpireAt += 1 },
		func(c *TlsVisitorToken) { c.ExpireAt = now.Unix() },
	} {
		other := *claims
		change(&other)
		reject(makeToken(header, other))
	}
	reject(token + ".")
	reject(token + "=")
	reject(token[:len(token)-1])
	reject("synthetic")
}

// A lost or unsafe handoff never degrades to an anonymous or unsigned request, even on an optional route.
func tlsVisitorAssertNoDelivery(t *testing.T, fixture *tlsFrontFixture, session string) {
	t.Helper()
	dials, read := fixture.backend.counts()
	client := fixture.httpClient(tlsAlpnHttp11)
	for _, path := range []string{"/x", "/maybe"} {
		request := tlsAudienceTestRequest(t, path, session, false)
		request.Header.Set("Authorization", "Bearer synthetic-visitor")
		response, body := tlsFrontTestDo(t, client, request)
		if response.StatusCode != http.StatusServiceUnavailable || strings.Contains(body, session) || response.Header.Get("Authorization") != "" {
			t.Fatal("failed delivery did not refuse the signed request privately")
		}
	}
	if finalDials, finalRead := fixture.backend.counts(); finalDials != dials || finalRead != read {
		t.Fatal("a failed private handoff reached the service")
	}
}

// A non-loopback address, missing desktop state and another network's private directory cannot receive
// signed credentials. Anonymous optional and public requests still follow the existing header rules.
func TestTlsVisitorTokenMissingDeliveryRefusesOnlySignedIn(t *testing.T) {
	for _, configure := range []func(fixture *tlsFrontFixture){
		func(fixture *tlsFrontFixture) { fixture.target.LocalAddress = "192.0.2.1:8080" },
		func(fixture *tlsFrontFixture) { fixture.visitorTokenDirectory = "missing" },
		func(fixture *tlsFrontFixture) { fixture.visitorTokenDirectory = t.TempDir() },
	} {
		fixture := newTlsVisitorTokenFixture(t, configure)
		session := fixture.sealAccountSession(t, NewId(), protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)
		tlsVisitorAssertNoDelivery(t, fixture, session)
		client := fixture.httpClient(tlsAlpnHttp11)
		if value := fixture.serviceToken(t, client, "/maybe", ""); value != "" {
			t.Fatal("an anonymous optional request carried a visitor credential")
		}
		request := tlsAudienceTestRequest(t, "/open", session, false)
		request.Header.Set("Authorization", "Bearer synthetic-public")
		request.Header.Set("Ur-Example", "preserved")
		response, _ := tlsFrontTestDo(t, client, request)
		if response.StatusCode != http.StatusOK {
			t.Fatalf("a public route returned %d", response.StatusCode)
		}
		header := fixture.backend.nextRequest(t).header
		if header.Get("Authorization") != "Bearer synthetic-public" || header.Get("Ur-Example") != "preserved" {
			t.Fatal("a public route lost the caller's headers")
		}
	}
}
