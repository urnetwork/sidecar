//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"crypto/ed25519"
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

// The JWKS the fixture's front serves its origin, as an app reached over a LAN fetches it.
func (self *tlsFrontFixture) fetchJwks(t *testing.T) map[string]ed25519.PublicKey {
	t.Helper()
	response, body := tlsFrontTestDo(t, self.httpClient(tlsAlpnHttp11), tlsAudienceTestRequest(t, tlsVisitorTokenJwksPath, "", false))
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("the JWKS: %d, %q", response.StatusCode, response.Header.Get("Content-Type"))
	}
	jwks := struct {
		Keys []map[string]string `json:"keys"`
	}{}
	if err := json.Unmarshal([]byte(body), &jwks); err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{}
	for _, jwk := range jwks.Keys {
		if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" || jwk["alg"] != "EdDSA" || jwk["use"] != "sig" || len(jwk) != 6 {
			t.Fatalf("a JWK %v", jwk)
		}
		x, err := base64.RawURLEncoding.DecodeString(jwk["x"])
		if err != nil || len(x) != ed25519.PublicKeySize {
			t.Fatalf("a JWK's x %q", jwk["x"])
		}
		// RFC 7638 §3.2's example form: the required members in order, no whitespace
		thumbprint := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + jwk["x"] + `"}`))
		if jwk["kid"] != base64.RawURLEncoding.EncodeToString(thumbprint[:]) {
			t.Fatalf("a kid %q that is not its key's thumbprint", jwk["kid"])
		}
		keys[jwk["kid"]] = ed25519.PublicKey(x)
	}
	return keys
}

// A token's header and claims, its signature verified under keys.
func tlsVisitorTokenTestVerify(t *testing.T, token string, keys map[string]ed25519.PublicKey) (map[string]any, map[string]any) {
	t.Helper()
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
	key := keys[kid]
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if key == nil || err != nil || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), signature) {
		t.Fatalf("a token that does not verify under the JWKS (kid %q)", kid)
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

// §13.7's visitor tokens (owner decision 811): an EdDSA JWT whose kid is its key's RFC 7638 thumbprint, verifying under
// the JWKS the front serves at /.well-known/ur/jwks.json, with iss and aud the origin, sub the visitor's user, the
// visitor's network and its name, the client that signed in, the route's mode, charge none, iat the minting, exp five
// minutes on, and a jti.
func TestTlsVisitorTokenClaimsAndJwks(t *testing.T) {
	fixture := newTlsVisitorTokenFixture(t, nil)
	userId, networkId, clientId := NewId(), NewId(), NewId()
	now := fixture.clock.Now()
	session := fixture.sealSessionOf(t, &tlsSession{kind: tlsSessionKindAccount, userId: userId, networkId: networkId, clientId: clientId,
		networkName: "visitor-network", audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, issueTime: now, expireTime: now.Add(time.Hour)})
	client := fixture.httpClient(tlsAlpnHttp11)
	keys := fixture.fetchJwks(t)
	if len(keys) != 1 {
		t.Fatalf("%d keys", len(keys))
	}
	for _, c := range []struct {
		path  string
		route string
	}{{path: "/x", route: "required"}, {path: "/maybe/x", route: "optional"}} {
		header, claims := tlsVisitorTokenTestVerify(t, fixture.serviceToken(t, client, c.path, session), keys)
		if header["alg"] != "EdDSA" || header["typ"] != "JWT" || len(header) != 3 {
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
	keys := fixture.fetchJwks(t)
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
	_, mintedClaims := tlsVisitorTokenTestVerify(t, minted, keys)
	_, nextClaims := tlsVisitorTokenTestVerify(t, next, keys)
	if nextClaims["iat"].(float64)-mintedClaims["iat"].(float64) != 60 || mintedClaims["exp"].(float64)-mintedClaims["iat"].(float64) != 300 {
		t.Errorf("iat %v then %v, exp %v", mintedClaims["iat"], nextClaims["iat"], mintedClaims["exp"])
	}

	// a session two minutes from its end: the token ends with it
	now := fixture.clock.Now()
	ending := fixture.sealSessionOf(t, &tlsSession{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(), networkName: "visitor-network",
		audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, issueTime: now.Add(-time.Hour), expireTime: now.Add(2 * time.Minute)})
	if _, claims := tlsVisitorTokenTestVerify(t, fixture.serviceToken(t, client, "/x", ending), keys); claims["exp"] != float64(now.Add(2*time.Minute).Unix()) {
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
		keys := fixture.fetchJwks(t)
		session := tlsAudienceTestSession(t, fixture, audience, memberId, deviceId, userId)
		_, claims := tlsVisitorTokenTestVerify(t, fixture.serviceToken(t, client, "/x", session), keys)
		if claims["sub"] != userId.String() || claims["network_id"] != fixture.networkId.String() || claims["network_name"] != "home-network" {
			t.Errorf("%s: %v", audience, claims)
		}
		device := Id{}
		if audience == protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE {
			device = deviceId
		}
		now := fixture.clock.Now()
		v1 := tlsSessionTestSealV1(t, fixture.front.sessions, tlsFrontTestOrigin, memberId, now, now.Add(time.Hour), device)
		_, claims = tlsVisitorTokenTestVerify(t, fixture.serviceToken(t, client, "/x", v1), keys)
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

// The JWKS is a front path on every route and audience: under public, link, members with no session and accounts
// without open routes alike it answers the endpoint's one key to GET, the headers alone to HEAD, 405 to anything else,
// and it reaches no service.
func TestTlsVisitorTokenJwksOnEveryRouteAndAudience(t *testing.T) {
	kids := map[string]bool{}
	secrets := newTlsFrontTestSecrets()
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_PUBLIC, protocol.AclAudience_ACL_AUDIENCE_LINK,
		protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS} {
		fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
			fixture.policy.setGrant(audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
			fixture.secrets = secrets
		})
		for kid := range fixture.fetchJwks(t) {
			kids[kid] = true
		}
		client := fixture.httpClient(tlsAlpnHttp11)
		head := tlsAudienceTestRequest(t, tlsVisitorTokenJwksPath, "", false)
		head.Method = http.MethodHead
		if response, body := tlsFrontTestDo(t, client, head); response.StatusCode != http.StatusOK || body != "" {
			t.Errorf("%s: HEAD %d %q", audience, response.StatusCode, body)
		}
		post := tlsAudienceTestRequest(t, tlsVisitorTokenJwksPath, "", false)
		post.Method = http.MethodPost
		if response, _ := tlsFrontTestDo(t, client, post); response.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s: POST %d", audience, response.StatusCode)
		}
		if dials, _ := fixture.backend.counts(); dials != 0 {
			t.Errorf("%s: %d dials", audience, dials)
		}
	}
	if len(kids) != 1 {
		t.Errorf("one device's endpoint served %d keys across audiences", len(kids))
	}
}

// Each origin has its own key, the same across a restart of the front on the same keychain, another on another device's
// keychain; and a closed front's tokens mint nothing.
func TestTlsVisitorTokenKeyPerOriginAndDevice(t *testing.T) {
	settings := DefaultTlsFrontSettings()
	secrets := newTlsFrontTestSecrets()
	tokens, err := newTlsVisitorTokens(secrets, settings)
	if err != nil {
		t.Fatal(err)
	}
	bare, err := tokens.key(tlsFrontTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	ported, err := tokens.key(tlsFrontTestOrigin + ":8443")
	if err != nil {
		t.Fatal(err)
	}
	if bare.kid == ported.kid {
		t.Error("two origins share a key")
	}
	restarted, err := newTlsVisitorTokens(secrets, settings)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := restarted.key(tlsFrontTestOrigin); again == nil || again.kid != bare.kid {
		t.Error("a restart on the same keychain changed the key")
	}
	otherDevice, err := newTlsVisitorTokens(newTlsFrontTestSecrets(), settings)
	if err != nil {
		t.Fatal(err)
	}
	if other, _ := otherDevice.key(tlsFrontTestOrigin); other == nil || other.kid == bare.kid {
		t.Error("another device signs with this one's key")
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	session := &tlsSession{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(), expireTime: now.Add(time.Hour)}
	if _, err := tokens.token(tlsFrontTestOrigin, session, AclTlsRouteModePublic, false, now); !errors.Is(err, errTlsVisitorTokenRefused) {
		t.Errorf("a public route's token: %v", err)
	}
	if _, err := tokens.token(tlsFrontTestOrigin, &tlsSession{expireTime: now.Add(time.Hour)}, AclTlsRouteModeRequired, false, now); !errors.Is(err, errTlsVisitorTokenRefused) {
		t.Errorf("a session naming no one: %v", err)
	}
	tokens.close()
	if _, err := tokens.token(tlsFrontTestOrigin, session, AclTlsRouteModeRequired, false, now); !errors.Is(err, errTlsVisitorTokenClosed) {
		t.Errorf("a closed front's token: %v", err)
	}
	if _, err := tokens.jwks(tlsFrontTestOrigin); !errors.Is(err, errTlsVisitorTokenClosed) {
		t.Errorf("a closed front's JWKS: %v", err)
	}
}

// The charge claim says visitor for a bound connection's token, which tls-signin-front-charge asks for, and a token is
// kept per charge state.
func TestTlsVisitorTokenChargeClaim(t *testing.T) {
	tokens, err := newTlsVisitorTokens(newTlsFrontTestSecrets(), DefaultTlsFrontSettings())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	session := &tlsSession{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(), expireTime: now.Add(time.Hour)}
	unbound, err := tokens.token(tlsFrontTestOrigin, session, AclTlsRouteModeRequired, false, now)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := tokens.token(tlsFrontTestOrigin, session, AclTlsRouteModeRequired, true, now)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := tokens.key(tlsFrontTestOrigin)
	keys := map[string]ed25519.PublicKey{key.kid: key.privateKey.Public().(ed25519.PublicKey)}
	_, unboundClaims := tlsVisitorTokenTestVerify(t, unbound, keys)
	_, boundClaims := tlsVisitorTokenTestVerify(t, bound, keys)
	if unboundClaims["charge"] != "none" || boundClaims["charge"] != "visitor" {
		t.Errorf("charge %v, then %v", unboundClaims["charge"], boundClaims["charge"])
	}
}

// The cache holds at most VisitorTokenCacheMaxCount tokens, the past windows' dropped first, and a non-positive bound
// keeps none, so each request mints its own.
func TestTlsVisitorTokenCacheBound(t *testing.T) {
	settings := DefaultTlsFrontSettings()
	settings.VisitorTokenCacheMaxCount = 2
	tokens, err := newTlsVisitorTokens(newTlsFrontTestSecrets(), settings)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	sessions := []*tlsSession{}
	for index := 0; index < 3; index += 1 {
		session := &tlsSession{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(), expireTime: now.Add(time.Hour)}
		session.sessionId[0] = byte(index + 1)
		sessions = append(sessions, session)
	}
	first, _ := tokens.token(tlsFrontTestOrigin, sessions[0], AclTlsRouteModeRequired, false, now)
	tokens.token(tlsFrontTestOrigin, sessions[1], AclTlsRouteModeRequired, false, now.Add(time.Minute))
	tokens.token(tlsFrontTestOrigin, sessions[2], AclTlsRouteModeRequired, false, now.Add(time.Minute))
	if count := len(tokens.windowTokens); count != 2 {
		t.Errorf("%d tokens kept", count)
	}
	if _, kept := tokens.cached(tlsVisitorTokenWindow{sessionId: sessions[0].sessionId, window: now.UnixNano() / int64(time.Minute), route: AclTlsRouteModeRequired}); kept {
		t.Errorf("the past window's token %q was kept over this window's", first)
	}
	settings.VisitorTokenCacheMaxCount = 0
	uncached, err := newTlsVisitorTokens(newTlsFrontTestSecrets(), settings)
	if err != nil {
		t.Fatal(err)
	}
	one, _ := uncached.token(tlsFrontTestOrigin, sessions[0], AclTlsRouteModeRequired, false, now)
	two, _ := uncached.token(tlsFrontTestOrigin, sessions[0], AclTlsRouteModeRequired, false, now)
	if one == two || len(uncached.windowTokens) != 0 {
		t.Error("a cache bound of none kept a token")
	}
}

// The front refuses token settings it cannot run on: a reuse window past the token's life, and a name or grant bound
// past what a session's format holds.
func TestTlsVisitorTokenSettingsRefused(t *testing.T) {
	for name, change := range map[string]func(settings *TlsFrontSettings){
		"reuse past the life":   func(settings *TlsFrontSettings) { settings.VisitorTokenReuse = 6 * time.Minute },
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
