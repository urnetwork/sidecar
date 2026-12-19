//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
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

// Before charge or delivery, a legacy member session needs fresh sign-in even on an optional route.
// The device and membership are otherwise valid, and the v2 fixture holds a charge grant.
func TestTlsVisitorLegacyMemberNeedsUserBeforeCharge(t *testing.T) {
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE} {
		memberId := NewId()
		var deviceId Id
		kind := tlsSessionKindMembers
		if audience == protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE {
			kind = tlsSessionKindMembersDevice
			deviceId = NewId()
		}
		edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
		fixture := newTlsVisitorTokenFixture(t, func(fixture *tlsFrontFixture) {
			grant := fixture.policy.setGrant(audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
			grant.OpenRoutes = true
			grant.VisitorPays = protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK
			fixture.policy.members[memberId] = true
			fixture.policy.consentedDevices[[2]Id{deviceId, memberId}] = true
			fixture.edge = edge.call
		})
		client := fixture.httpClient(tlsAlpnHttp11)
		now := fixture.clock.Now()
		first := tlsSessionTestSealV1(t, fixture.front.sessions, tlsFrontTestOrigin, memberId, now, now.Add(time.Hour), deviceId)
		second := fixture.sealSessionOf(t, &tlsSession{kind: kind, memberId: memberId, deviceSidecarId: deviceId,
			networkId: fixture.networkId, issueTime: now, expireTime: now.Add(time.Hour), chargeGrant: "a.b.c"})
		for _, cookie := range []string{first, second} {
			for _, path := range []string{"/x", "/maybe"} {
				refused, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, path, cookie, false))
				if refused.StatusCode != http.StatusUnauthorized {
					t.Fatalf("%s %s returned %d without a user", audience, path, refused.StatusCode)
				}
				navigation, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, path, cookie, true))
				if navigation.StatusCode != http.StatusFound || tlsEdgeTestCookie(navigation, tlsPreLoginCookieName) == nil {
					t.Fatalf("%s %s returned %d instead of fresh sign-in", audience, path, navigation.StatusCode)
				}
			}
		}
		if dials, _ := fixture.backend.counts(); dials != 0 || len(edge.taken()) != 0 {
			t.Fatal("a legacy session reached charging or the service")
		}
	}
}

// A member id by itself never identifies a user. The issuer may omit a local network's name while
// continuing to supply the authenticated user, whose subject the independent service verifies.
func TestTlsVisitorMemberIssuerNeedsTheUser(t *testing.T) {
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE} {
		memberId, userId := NewId(), NewId()
		fixture, issuer := newTlsEdgeLoginAccountFixture(t, audience, func(fixture *tlsFrontFixture) {
			fixture.policy.members[memberId] = true
		})
		client := fixture.httpClient(tlsAlpnHttp11)
		for _, claims := range []map[string]any{nil, {"ur_user_id": Id{}.String()}, {"ur_user_id": "invalid"}} {
			query, preCookie := tlsEdgeTestStart(t, client, "/")
			response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, memberId, fixture.networkId, claims, nil),
				query.Get("state"), preCookie)
			if response.StatusCode != http.StatusForbidden || tlsEdgeTestCookie(response, tlsSessionCookieName) != nil ||
				tlsEdgeTestCookie(response, tlsDevicePendingCookieName) != nil {
				t.Fatal("a member without an authenticated user advanced through sign-in")
			}
		}
		if audience == protocol.AclAudience_ACL_AUDIENCE_MEMBERS {
			query, preCookie := tlsEdgeTestStart(t, client, "/")
			response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, memberId, fixture.networkId,
				map[string]any{"ur_user_id": userId.String()}, nil), query.Get("state"), preCookie)
			cookie := tlsEdgeTestCookie(response, tlsSessionCookieName)
			if cookie == nil {
				t.Fatal("a local member with an authenticated user could not sign in")
			}
			token := fixture.serviceToken(t, client, "/x", cookie.Value)
			claims, err := fixture.front.VerifyVisitorToken(tlsFrontTestOrigin, token, fixture.clock.Now())
			if err != nil || claims.Subject != userId.String() || claims.NetworkName != "" || claims.ClientId != "" {
				t.Fatal("the local service did not receive the true user")
			}
		}
	}
}

// An older pending device challenge cannot manufacture the missing user id.
func TestTlsVisitorDevicePendingNeedsTheUser(t *testing.T) {
	memberId := NewId()
	fixture, _ := newTlsMembersDeviceFixture(t, memberId)
	pending := &tlsDevicePending{memberId: memberId, expireTime: fixture.clock.Now().Add(time.Minute), returnPath: "/"}
	copy(pending.nonce[:], NewId().Bytes())
	value, err := fixture.front.sessions.sealDevicePending(tlsFrontTestOrigin, pending)
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: tlsDevicePendingCookieName, Value: value}
	client := fixture.httpClient(tlsAlpnHttp11)
	if response, _ := tlsMembersDeviceTestChallenge(t, client, cookie); response.StatusCode != http.StatusForbidden {
		t.Fatal("a device challenge proceeded without a user")
	}
	if response := tlsMembersDeviceTestPost(t, client, cookie, "synthetic", tlsFetchSiteSameOrigin); response.StatusCode != http.StatusForbidden ||
		tlsEdgeTestCookie(response, tlsSessionCookieName) != nil {
		t.Fatal("a pending device step advanced without a user")
	}
}

// No request runs between removal and restoration. The service must still reject the previous alias
// generation, and a newer verified policy with the same grant terms cannot revive an earlier key.
func TestTlsVisitorGenerationDoesNotRevive(t *testing.T) {
	// Hold the first registration callback. Both source changes coalesce before the watch can run.
	release := make(chan struct{})
	defer close(release)
	var source *testTlsFrontCustomSource
	var entry *TlsFrontCustomCertificate
	fixture := newTlsVisitorTokenFixture(t, func(fixture *tlsFrontFixture) {
		entry = &TlsFrontCustomCertificate{
			Name:        tlsFrontTestCustomName,
			Certificate: tlsFrontTestCustomCertificate(t, fixture.clock, tlsFrontTestCustomName),
			NotAfter:    fixture.clock.Now().Add(24 * time.Hour),
		}
		source = newTestTlsFrontCustomSource(entry)
		fixture.custom = source
		fixture.onUpdate = func(update *TlsFrontUpdate) { <-release }
		fixture.policy.grant.PolicyVersion = 10
	})
	fixture.nextUpdate()
	now := fixture.clock.Now()
	origin := "https://" + tlsFrontTestCustomName
	client := fixture.httpClient(tlsAlpnHttp11)
	client.Transport.(*http.Transport).DialTLSContext = func(ctx context.Context, network string, address string) (net.Conn, error) {
		return fixture.dialName(tlsFrontTestCustomName, tlsAlpnHttp11)
	}
	session := &tlsSession{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(),
		audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, issueTime: now, expireTime: now.Add(time.Hour)}
	copy(session.sessionId[:], NewId().Bytes())
	cookie, err := fixture.front.sessions.sealSession(origin, session)
	if err != nil {
		t.Fatal(err)
	}
	visit := func() string {
		t.Helper()
		request := tlsAudienceTestRequest(t, "/x", cookie, false)
		request.Host = tlsFrontTestCustomName
		request.URL.Host = tlsFrontTestCustomName
		if response, _ := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusOK {
			t.Fatalf("the authenticated custom origin returned %d", response.StatusCode)
		}
		token, _ := strings.CutPrefix(fixture.backend.nextRequest(t).header.Get("Authorization"), "Bearer ")
		if _, err := fixture.front.VerifyVisitorToken(origin, token, now); err != nil {
			t.Fatal("the current custom origin failed verification")
		}
		return token
	}
	first := visit()
	source.set()
	source.set(entry)
	if _, err := fixture.front.VerifyVisitorToken(origin, first, now); err == nil {
		t.Fatal("a reinstated custom origin revived its old key")
	}
	second := visit()
	restore := func() *TlsPublishGrant {
		fixture.policy.stateLock.Lock()
		defer fixture.policy.stateLock.Unlock()
		grant := *fixture.policy.grant
		fixture.policy.grant = nil
		return &grant
	}()
	restore.PolicyVersion += 2
	func() {
		fixture.policy.stateLock.Lock()
		defer fixture.policy.stateLock.Unlock()
		fixture.policy.grant = restore
	}()
	if _, err := fixture.front.VerifyVisitorToken(origin, second, now); err == nil {
		t.Fatal("an identical re-grant revived a previous authorization")
	}
	if third := visit(); third == first || third == second {
		t.Fatal("the current custom origin reused a retired token")
	}
}
