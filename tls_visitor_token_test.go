//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Check the real verifier and independently check the compact HS256 wire value at the mock service.
func tlsVisitorTokenTestVerify(t *testing.T, token string, fixture *tlsFrontFixture) (map[string]any, map[string]any) {
	t.Helper()
	now := fixture.clock.Now()
	if _, err := fixture.front.VerifyVisitorToken(tlsFrontTestOrigin, token, now); err != nil {
		t.Fatalf("the registered service refused a valid token: %v", err)
	}
	key, err := fixture.front.tokens.key(tlsFrontTestOrigin, fixture.front.visitorAuthority(tlsFrontTestOrigin, now), false)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key.secret[:])
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("a token of %d parts", len(parts))
	}
	header, claims := map[string]any{}, map[string]any{}
	for index, target := range []map[string]any{header, claims} {
		decoded, err := base64.RawURLEncoding.DecodeString(parts[index])
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(decoded, &target); err != nil {
			t.Fatal(err)
		}
	}
	kid, _ := header["kid"].(string)
	mac := hmac.New(sha256.New, key.secret[:])
	mac.Write([]byte(parts[0] + "." + parts[1]))
	tag, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || !hmac.Equal(mac.Sum(nil), tag) || len(kid) != 22 || kid != key.kid() {
		t.Fatal("the service did not receive a compact HS256 JWT for this generation")
	}
	return header, claims
}

// An accounts fixture with open routes: /maybe optional, /open public, every other route required.
func newTlsVisitorTokenFixture(t *testing.T, configure func(fixture *tlsFrontFixture)) *tlsFrontFixture {
	t.Helper()
	return newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		grant := fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.OpenRoutes = true
		fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}, {Prefix: "/maybe", Mode: AclTlsRouteModeOptional},
			{Prefix: "/open", Mode: AclTlsRouteModePublic}}, nil)
		if configure != nil {
			configure(fixture)
		}
	})
}

// The token the service got for session's request to path, "" for none.
func (self *tlsFrontFixture) serviceToken(t *testing.T, client *http.Client, path string, session string) string {
	t.Helper()
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, path, session, false)); response.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d", path, response.StatusCode)
	}
	token, _ := strings.CutPrefix(self.backend.nextRequest(t).header.Get("Authorization"), "Bearer ")
	return token
}

// A service authenticates user, network, client and routing claims without consulting a public key.
func TestTlsVisitorTokenClaimsAndPrivateKey(t *testing.T) {
	fixture := newTlsVisitorTokenFixture(t, nil)
	userId, networkId, clientId := NewId(), NewId(), NewId()
	now := fixture.clock.Now()
	session := fixture.sealSessionOf(t, &tlsSession{kind: tlsSessionKindAccount, userId: userId, networkId: networkId, clientId: clientId,
		networkName: "visitor-network", audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, issueTime: now, expireTime: now.Add(time.Hour)})
	client := fixture.httpClient(tlsAlpnHttp11)
	for _, c := range []struct {
		path  string
		route string
	}{{path: "/x", route: "required"}, {path: "/maybe/x", route: "optional"}} {
		header, claims := tlsVisitorTokenTestVerify(t, fixture.serviceToken(t, client, c.path, session), fixture)
		if header["alg"] != "HS256" || header["typ"] != "JWT" || len(header) != 3 {
			t.Errorf("%s: header %v", c.path, header)
		}
		want := map[string]any{
			"iss": tlsFrontTestOrigin, "aud": tlsFrontTestOrigin, "sub": userId.String(), "network_id": networkId.String(),
			"network_name": "visitor-network", "client_id": clientId.String(), "route": c.route, "charge": "none",
			"iat": float64(now.Unix()), "exp": float64(now.Add(5 * time.Minute).Unix()),
		}
		for name, value := range want {
			if claims[name] != value {
				t.Errorf("%s: %s is %v, not %v", c.path, name, claims[name], value)
			}
		}
		if jti, _ := claims["jti"].(string); len(jti) < 16 || len(claims) != len(want)+1 {
			t.Errorf("%s: jti %q, %d claims", c.path, jti, len(claims))
		}
	}
}

// One token per session, minute, route and charge state (§13.7): two requests inside the minute get one token, the next
// minute's request a new one with its own iat, another route's or another session's request another; and a token's exp
// is never past its session's end.
func TestTlsVisitorTokenReusedWithinItsMinute(t *testing.T) {
	fixture := newTlsVisitorTokenFixture(t, nil)
	client := fixture.httpClient(tlsAlpnHttp11)
	first := fixture.sealAccountSession(t, NewId(), protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)
	second := fixture.sealAccountSession(t, NewId(), protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)

	minted := fixture.serviceToken(t, client, "/x", first)
	fixture.clock.advance(59 * time.Second)
	if again := fixture.serviceToken(t, client, "/y", first); again != minted {
		t.Error("a request inside the minute got another token")
	}
	if optional := fixture.serviceToken(t, client, "/maybe", first); optional == minted {
		t.Error("an optional route's request got the required route's token")
	}
	if other := fixture.serviceToken(t, client, "/x", second); other == minted {
		t.Error("another session got the token")
	}
	fixture.clock.advance(time.Second)
	next := fixture.serviceToken(t, client, "/x", first)
	if next == minted {
		t.Fatal("the next minute reused the token")
	}
	_, mintedClaims := tlsVisitorTokenTestVerify(t, minted, fixture)
	_, nextClaims := tlsVisitorTokenTestVerify(t, next, fixture)
	if nextClaims["iat"].(float64)-mintedClaims["iat"].(float64) != 60 || mintedClaims["exp"].(float64)-mintedClaims["iat"].(float64) != 300 {
		t.Errorf("iat %v then %v, exp %v", mintedClaims["iat"], nextClaims["iat"], mintedClaims["exp"])
	}

	// a session two minutes from its end: the token ends with it
	now := fixture.clock.Now()
	ending := fixture.sealSessionOf(t, &tlsSession{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(), networkName: "visitor-network",
		audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, issueTime: now.Add(-time.Hour), expireTime: now.Add(2 * time.Minute)})
	if _, claims := tlsVisitorTokenTestVerify(t, fixture.serviceToken(t, client, "/x", ending), fixture); claims["exp"] != float64(now.Add(2*time.Minute).Unix()) {
		t.Errorf("an ending session's token: exp %v", claims["exp"])
	}
}

// A members session's token names its user, the ID token's ur_user_id, and this network; one that holds no user, a
// v1 cookie's, names its member, with no network_name; under members-device alike.
func TestTlsVisitorTokenMembersSubject(t *testing.T) {
	memberId, userId, deviceId := NewId(), NewId(), NewId()
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE} {
		fixture := newTlsVisitorTokenFixture(t, func(fixture *tlsFrontFixture) {
			grant := fixture.policy.setGrant(audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
			grant.OpenRoutes = true
			fixture.policy.members[memberId] = true
			fixture.policy.consentedDevices[[2]Id{deviceId, memberId}] = true
		})
		client := fixture.httpClient(tlsAlpnHttp11)

		session := tlsAudienceTestSession(t, fixture, audience, memberId, deviceId, userId)
		_, claims := tlsVisitorTokenTestVerify(t, fixture.serviceToken(t, client, "/x", session), fixture)
		if claims["sub"] != userId.String() || claims["network_id"] != fixture.networkId.String() || claims["network_name"] != "home-network" {
			t.Errorf("%s: %v", audience, claims)
		}
		device := Id{}
		if audience == protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE {
			device = deviceId
		}
		now := fixture.clock.Now()
		v1 := tlsSessionTestSealV1(t, fixture.front.sessions, tlsFrontTestOrigin, memberId, now, now.Add(time.Hour), device)
		_, claims = tlsVisitorTokenTestVerify(t, fixture.serviceToken(t, client, "/x", v1), fixture)
		if _, named := claims["network_name"]; claims["sub"] != memberId.String() || claims["network_id"] != fixture.networkId.String() || named {
			t.Errorf("%s, a v1 cookie: %v", audience, claims)
		}
	}
}

// No token on a public route or a public endpoint, signed in or not (§13.7's routes row).
func TestTlsVisitorTokenNoneOnPublic(t *testing.T) {
	fixture := newTlsVisitorTokenFixture(t, nil)
	session := fixture.sealAccountSession(t, NewId(), protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)
	if token := fixture.serviceToken(t, fixture.httpClient(tlsAlpnHttp11), "/open/x", session); token != "" {
		t.Error("a public route carried a token")
	}
	public := newTlsFrontFixture(t, nil)
	if token := public.serviceToken(t, public.httpClient(tlsAlpnHttp11), "/", ""); token != "" {
		t.Error("a public endpoint carried a token")
	}
}

// Direct local token tests supply a standing, verified HTTP grant.
func tlsVisitorTestIssuer(settings *TlsFrontSettings, now time.Time) (*tlsVisitorTokens, tlsVisitorAuthority) {
	grant := &TlsPublishGrant{GrantIds: [][]byte{NewId().Bytes()}, Audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, AppMode: protocol.AclAppMode_ACL_APP_MODE_HTTP}
	authority := tlsVisitorGrant(grant, now)
	tokens := newTlsVisitorTokens(settings, nil)
	tokens.reconcile(authority, nil, false)
	return tokens, authority
}

// A new front never resurrects a prior generation, even with the same session root. A port is part of
// the origin, so the same session id at another origin cannot retrieve the cached JWT.
func TestTlsVisitorTokenKeyPerOriginAndDevice(t *testing.T) {
	settings := DefaultTlsFrontSettings()
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	tokens, authority := tlsVisitorTestIssuer(settings, now)
	session := &tlsSession{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(), expireTime: now.Add(time.Hour)}
	bare, err := tokens.token(tlsFrontTestOrigin, session, AclTlsRouteModeRequired, false, now, authority)
	if err != nil {
		t.Fatal(err)
	}
	otherOrigin := tlsFrontTestOrigin + ":8443"
	ported, err := tokens.token(otherOrigin, session, AclTlsRouteModeRequired, false, now, authority)
	if err != nil || bare == ported {
		t.Fatal("two origins share a token")
	}
	key, err := tokens.key(otherOrigin, authority, false)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key.secret[:])
	if _, err := key.verify(otherOrigin, ported, now); err != nil {
		t.Fatal(err)
	}
	if _, err := key.verify(tlsFrontTestOrigin, bare, now); err == nil {
		t.Fatal("an alias accepted another origin's key")
	}
	if _, err := tokens.token(tlsFrontTestOrigin, session, AclTlsRouteModePublic, false, now, authority); !errors.Is(err, ErrTlsVisitorToken) {
		t.Errorf("a public route's token: %v", err)
	}
	if _, err := tokens.token(tlsFrontTestOrigin, &tlsSession{expireTime: now.Add(time.Hour)}, AclTlsRouteModeRequired, false, now, authority); !errors.Is(err, ErrTlsVisitorToken) {
		t.Errorf("a session naming no one: %v", err)
	}
	tokens.close()
	if _, err := tokens.token(tlsFrontTestOrigin, session, AclTlsRouteModeRequired, false, now, authority); !errors.Is(err, errTlsVisitorTokenClosed) {
		t.Errorf("a closed front's token: %v", err)
	}
	if _, err := tokens.key(otherOrigin, authority, false); !errors.Is(err, errTlsVisitorTokenClosed) {
		t.Fatal("a closed front handed out a key")
	}
}

// The charge claim says visitor for a bound connection, with a distinct token for each charge state.
func TestTlsVisitorTokenChargeClaim(t *testing.T) {
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	tokens, authority := tlsVisitorTestIssuer(DefaultTlsFrontSettings(), now)
	defer tokens.close()
	session := &tlsSession{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(), expireTime: now.Add(time.Hour)}
	for _, test := range []struct {
		charged bool
		want    string
	}{{charged: false, want: "none"}, {charged: true, want: "visitor"}} {
		token, err := tokens.token(tlsFrontTestOrigin, session, AclTlsRouteModeRequired, test.charged, now, authority)
		if err != nil {
			t.Fatal(err)
		}
		key, err := tokens.key(tlsFrontTestOrigin, authority, false)
		if err != nil {
			t.Fatal(err)
		}
		claims, err := key.verify(tlsFrontTestOrigin, token, now)
		clear(key.secret[:])
		if err != nil || claims.Charge != test.want {
			t.Fatal("a visitor's charge state was lost")
		}
	}
}

// The cache holds at most VisitorTokenCacheMaxCount tokens, the past windows' dropped first, and a non-positive bound
// keeps none, so each request mints its own.
func TestTlsVisitorTokenCacheBound(t *testing.T) {
	settings := DefaultTlsFrontSettings()
	settings.VisitorTokenCacheMaxCount = 2
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	tokens, authority := tlsVisitorTestIssuer(settings, now)
	defer tokens.close()
	sessions := []*tlsSession{}
	for index := 0; index < 3; index += 1 {
		session := &tlsSession{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(), expireTime: now.Add(time.Hour)}
		session.sessionId[0] = byte(index + 1)
		sessions = append(sessions, session)
	}
	_, firstErr := tokens.token(tlsFrontTestOrigin, sessions[0], AclTlsRouteModeRequired, false, now, authority)
	tokens.token(tlsFrontTestOrigin, sessions[1], AclTlsRouteModeRequired, false, now.Add(time.Minute), authority)
	tokens.token(tlsFrontTestOrigin, sessions[2], AclTlsRouteModeRequired, false, now.Add(time.Minute), authority)
	if count := len(tokens.windowTokens); count != 2 {
		t.Errorf("%d tokens kept", count)
	}
	if firstErr != nil {
		t.Fatal(firstErr)
	}
	for kept := range tokens.windowTokens {
		if kept.sessionId == sessions[0].sessionId {
			t.Fatal("the past window was kept over this window")
		}
	}
	settings.VisitorTokenCacheMaxCount = 0
	uncached, authority := tlsVisitorTestIssuer(settings, now)
	defer uncached.close()
	one, _ := uncached.token(tlsFrontTestOrigin, sessions[0], AclTlsRouteModeRequired, false, now, authority)
	two, _ := uncached.token(tlsFrontTestOrigin, sessions[0], AclTlsRouteModeRequired, false, now, authority)
	if one == two || len(uncached.windowTokens) != 0 {
		t.Error("a cache bound of none kept a token")
	}
}

// The front refuses token settings it cannot run on: a reuse window past the token's life, and a name or grant bound
// past what a session's format holds.
func TestTlsVisitorTokenSettingsRefused(t *testing.T) {
	for name, change := range map[string]func(settings *TlsFrontSettings){
		"reuse past the life":   func(settings *TlsFrontSettings) { settings.VisitorTokenReuse = 6 * time.Minute },
		"reuse past minute":     func(settings *TlsFrontSettings) { settings.VisitorTokenReuse = time.Minute + time.Nanosecond },
		"life past protocol":    func(settings *TlsFrontSettings) { settings.VisitorTokenLifetime = 5*time.Minute + time.Nanosecond },
		"no life":               func(settings *TlsFrontSettings) { settings.VisitorTokenLifetime = 0 },
		"a long network name":   func(settings *TlsFrontSettings) { settings.NetworkNameMaxByteCount = 256 },
		"a long charge grant":   func(settings *TlsFrontSettings) { settings.ChargeGrantMaxByteCount = 65536 },
		"a negative invite cap": func(settings *TlsFrontSettings) { settings.InviteMaxCount = -1 },
	} {
		settings := DefaultTlsFrontSettings()
		change(settings)
		if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := DefaultTlsFrontSettings().validate(); err != nil {
		t.Errorf("the defaults: %v", err)
	}
}
