//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One code the fake issuer granted: what its redemption must match and what its token says.
type tlsEdgeTestCode struct {
	clientId    string
	redirectUri string
	challenge   string
	nonce       string
	// the token's sub: a member under members kinds, a user under accounts and invited
	memberId  Id
	networkId Id
	// claims the token carries beside the issuer's own, such as network_name, ur_user_id and ur_client_id
	extraClaims map[string]any
	// fields the token response carries beside id_token, such as charge_grant
	responseExtra map[string]any
}

// TEAM-M5-01's issuer as the front reaches it: codes it granted redeem once, with their PKCE verifier, for a
// PS256+ML-DSA-65 ID token under its id- pair, whose key set it serves.
type tlsEdgeTestIssuer struct {
	clock Clock
	key   *TokenPairPrivateKey
	kid   string

	stateLock sync.Mutex
	codes     map[string]*tlsEdgeTestCode
	// changes the next token's header and claims before it is signed
	mutate func(header map[string]any, claims map[string]any)
	// signs the next token with this key in place of its own
	signKey *TokenPairPrivateKey
	// changes the next token's signature after it is signed
	tamper func(input []byte, signature []byte) []byte
	// runs as the key set's read numbered call, from 1, arrives, and may hold it; false answers it 503
	onJwks     func(call int) bool
	tokenCalls int
	jwksCalls  int
}

// An issuer with one id- key.
func newTlsEdgeTestIssuer(t *testing.T, clock Clock) *tlsEdgeTestIssuer {
	t.Helper()
	key := newTestTokenPairKey(t)
	thumbprint, err := TokenPairThumbprint(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return &tlsEdgeTestIssuer{clock: clock, key: key, kid: tlsEdgeLoginKidPrefix + thumbprint, codes: map[string]*tlsEdgeTestCode{}}
}

// A response with body.
func tlsEdgeTestAnswer(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

// See http.RoundTripper: the token route and the key set, as TEAM-M5-01 serves them.
func (self *tlsEdgeTestIssuer) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Host != "issuer.example" {
		return tlsEdgeTestAnswer(http.StatusNotFound, nil), nil
	}
	switch request.URL.Path {
	case tlsEdgeLoginTokenPath:
		if err := request.ParseForm(); err != nil {
			return tlsEdgeTestAnswer(http.StatusBadRequest, nil), nil
		}
		form := request.PostForm
		self.stateLock.Lock()
		self.tokenCalls += 1
		code := self.codes[form.Get("code")]
		delete(self.codes, form.Get("code"))
		mutate := self.mutate
		self.mutate = nil
		signKey := self.signKey
		self.signKey = nil
		tamper := self.tamper
		self.tamper = nil
		self.stateLock.Unlock()
		challenge := sha256.Sum256([]byte(form.Get("code_verifier")))
		if code == nil || form.Get("grant_type") != "authorization_code" || form.Get("client_id") != code.clientId ||
			form.Get("redirect_uri") != code.redirectUri || base64.RawURLEncoding.EncodeToString(challenge[:]) != code.challenge {
			return tlsEdgeTestAnswer(http.StatusBadRequest, []byte(`{"error":"invalid_grant"}`)), nil
		}
		now := self.clock.Now()
		header := map[string]any{"alg": TokenPairAlg, "kid": self.kid, "typ": "JWT"}
		claims := map[string]any{
			"iss":        tlsFrontTestIssuer,
			"sub":        code.memberId.String(),
			"aud":        []string{code.clientId},
			"iat":        now.Unix(),
			"exp":        now.Add(60 * time.Second).Unix(),
			"jti":        NewId().String(),
			"nonce":      code.nonce,
			"network_id": code.networkId.String(),
		}
		for name, value := range code.extraClaims {
			claims[name] = value
		}
		if mutate != nil {
			mutate(header, claims)
		}
		if signKey == nil {
			signKey = self.key
		}
		token, err := tlsEdgeTestSign(signKey, header, claims)
		if err != nil {
			return nil, err
		}
		if tamper != nil {
			parts := strings.Split(token, ".")
			signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
			token = parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(tamper([]byte(parts[0]+"."+parts[1]), signature))
		}
		answer := map[string]any{"id_token": token, "token_type": "Bearer", "expires_in": 60}
		for name, value := range code.responseExtra {
			answer[name] = value
		}
		body, _ := json.Marshal(answer)
		return tlsEdgeTestAnswer(http.StatusOK, body), nil
	case tlsEdgeLoginJwksPath:
		self.stateLock.Lock()
		self.jwksCalls += 1
		call := self.jwksCalls
		onJwks := self.onJwks
		self.stateLock.Unlock()
		if onJwks != nil && !onJwks(call) {
			return tlsEdgeTestAnswer(http.StatusServiceUnavailable, nil), nil
		}
		own, err := NewTokenPairJwk(self.kid, self.key.Public())
		if err != nil {
			return nil, err
		}
		// the same pair under another set's kid, which the front leaves out
		other := *own
		other.Kid = "mcp-" + strings.TrimPrefix(self.kid, tlsEdgeLoginKidPrefix)
		// an old ES256 key under an id- kid, which the front leaves out too
		old := map[string]string{"kty": "EC", "crv": "P-256", "kid": "id-old", "alg": "ES256", "use": "sig",
			"x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}
		body, _ := json.Marshal(map[string]any{"keys": []any{own, &other, old}})
		return tlsEdgeTestAnswer(http.StatusOK, body), nil
	}
	return tlsEdgeTestAnswer(http.StatusNotFound, nil), nil
}

// How many redemptions reached the issuer.
func (self *tlsEdgeTestIssuer) calls() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tokenCalls
}

// How many reads of the key set reached the issuer.
func (self *tlsEdgeTestIssuer) keySetReads() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.jwksCalls
}

// Sets what the next token's signing changes.
func (self *tlsEdgeTestIssuer) nextToken(mutate func(header map[string]any, claims map[string]any), signKey *TokenPairPrivateKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mutate = mutate
	self.signKey = signKey
}

// A compact JWS of header and claims under key's pair.
func tlsEdgeTestSign(key *TokenPairPrivateKey, header map[string]any, claims map[string]any) (string, error) {
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(claimsBytes)
	signature, err := SignTokenPair(key, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// Grants a code for the authorize request query names, signing memberId in to networkId.
func (self *tlsEdgeTestIssuer) grant(query url.Values, memberId Id, networkId Id) string {
	return self.grantWith(query, memberId, networkId, map[string]any{"ur_user_id": NewId().String()}, nil)
}

// Grants a code for the authorize request query names, its token's sub subjectId and network_id networkId with
// extraClaims beside them, and its token response carrying responseExtra beside the token.
func (self *tlsEdgeTestIssuer) grantWith(query url.Values, subjectId Id, networkId Id, extraClaims map[string]any, responseExtra map[string]any) string {
	code := "code-" + NewId().String()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.codes[code] = &tlsEdgeTestCode{
		clientId:      query.Get("client_id"),
		redirectUri:   query.Get("redirect_uri"),
		challenge:     query.Get("code_challenge"),
		nonce:         query.Get("nonce"),
		memberId:      subjectId,
		networkId:     networkId,
		extraClaims:   extraClaims,
		responseExtra: responseExtra,
	}
	return code
}

// A members fixture whose issuer is the fake, memberId a member.
func newTlsEdgeLoginFixture(t *testing.T, memberId Id, configure func(fixture *tlsFrontFixture)) (*tlsFrontFixture, *tlsEdgeTestIssuer) {
	t.Helper()
	var issuer *tlsEdgeTestIssuer
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		issuer = newTlsEdgeTestIssuer(t, fixture.clock)
		fixture.issuerClient = &http.Client{Transport: issuer}
		fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		fixture.policy.members[memberId] = true
		if configure != nil {
			configure(fixture)
		}
	})
	return fixture, issuer
}

// A navigation to path with no session: the front's redirect to the issuer, its query, and the pre-cookie.
func tlsEdgeTestStart(t *testing.T, client *http.Client, path string) (url.Values, *http.Cookie) {
	t.Helper()
	response, _ := tlsFrontTestDo(t, client, tlsFrontTestNavigation(t, http.MethodGet, path))
	location, err := url.Parse(response.Header.Get("Location"))
	if response.StatusCode != http.StatusFound || err != nil || location.Scheme+"://"+location.Host != tlsFrontTestIssuer ||
		location.Path != tlsEdgeLoginAuthorizePath {
		t.Fatalf("start: %d to %q", response.StatusCode, response.Header.Get("Location"))
	}
	for _, cookie := range response.Cookies() {
		if cookie.Name == tlsPreLoginCookieName {
			return location.Query(), cookie
		}
	}
	t.Fatal("start set no pre-cookie")
	return nil, nil
}

// The issuer's redirect back: the callback with code and state, as a top-level navigation from the issuer's site,
// carrying preCookie when it is not nil.
func tlsEdgeTestCallback(t *testing.T, client *http.Client, code string, state string, preCookie *http.Cookie) *http.Response {
	t.Helper()
	request := tlsFrontTestNavigation(t, http.MethodGet, tlsEdgeLoginCallbackPath+"?"+url.Values{"code": {code}, "state": {state}}.Encode())
	request.Header.Set(tlsHttpHeaderFetchSite, "cross-site")
	if preCookie != nil {
		request.AddCookie(&http.Cookie{Name: preCookie.Name, Value: preCookie.Value})
	}
	response, _ := tlsFrontTestDo(t, client, request)
	return response
}

// The cookie named name a response sets, nil for none.
func tlsEdgeTestCookie(response *http.Response, name string) *http.Cookie {
	for _, cookie := range response.Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

// §7.8 end to end: a navigation with no session goes to the issuer with the origin's client_id and callback, openid,
// S256, a state and a nonce; the callback redeems, verifies and sets a 12 h session, returning the visitor where it
// began; the session then reaches the service, and neither the login nor the callback ever did.
func TestTlsEdgeLoginFullFlow(t *testing.T) {
	memberId := NewId()
	fixture, issuer := newTlsEdgeLoginFixture(t, memberId, nil)
	client := fixture.httpClient(tlsAlpnHttp11)
	query, preCookie := tlsEdgeTestStart(t, client, "/private?x=1")
	origin := "https://" + tlsFrontTestServerName
	for name, want := range map[string]string{
		"response_type": "code", "client_id": origin, "redirect_uri": origin + tlsEdgeLoginCallbackPath, "scope": "openid",
		"code_challenge_method": "S256",
	} {
		if query.Get(name) != want {
			t.Errorf("%s %q", name, query.Get(name))
		}
	}
	for _, name := range []string{"state", "nonce", "code_challenge"} {
		if len(query.Get(name)) < 43 {
			t.Errorf("%s %q", name, query.Get(name))
		}
	}
	if !preCookie.Secure || !preCookie.HttpOnly || preCookie.SameSite != http.SameSiteLaxMode || preCookie.Path != "/" || preCookie.MaxAge <= 0 {
		t.Errorf("pre-cookie %+v", preCookie)
	}

	response := tlsEdgeTestCallback(t, client, issuer.grant(query, memberId, fixture.networkId), query.Get("state"), preCookie)
	if response.StatusCode != http.StatusFound || response.Header.Get("Location") != "/private?x=1" {
		t.Fatalf("callback: %d to %q", response.StatusCode, response.Header.Get("Location"))
	}
	session := tlsEdgeTestCookie(response, tlsSessionCookieName)
	if session == nil || !session.Secure || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode || session.Path != "/" ||
		session.MaxAge != int((12*time.Hour)/time.Second) {
		t.Fatalf("session %+v", session)
	}
	if cleared := tlsEdgeTestCookie(response, tlsPreLoginCookieName); cleared == nil || 0 <= cleared.MaxAge {
		t.Errorf("the pre-cookie stayed: %+v", cleared)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Fatalf("%d dials during the login", dials)
	}

	request := tlsFrontTestNavigation(t, http.MethodGet, "/private?x=1")
	request.AddCookie(&http.Cookie{Name: session.Name, Value: session.Value})
	if response, body := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusOK || body != "backend" {
		t.Fatalf("signed in: %d %q", response.StatusCode, body)
	}
	if backendRequest := fixture.backend.nextRequest(t); backendRequest.path != "/private?x=1" || 0 < len(backendRequest.header.Values("Cookie")) {
		t.Errorf("the backend saw %s with cookies %q", backendRequest.path, backendRequest.header.Values("Cookie"))
	}
}

// §7.8's front row: a token whose aud, nonce, issuer, network, times, signature or key is wrong sets no session.
func TestTlsEdgeLoginRefusesBadTokens(t *testing.T) {
	memberId := NewId()
	otherKey := newTestTokenPairKey(t)
	cases := []struct {
		name    string
		mutate  func(header map[string]any, claims map[string]any)
		signKey *TokenPairPrivateKey
		tamper  func(input []byte, signature []byte) []byte
	}{
		{name: "another aud", mutate: func(header map[string]any, claims map[string]any) {
			claims["aud"] = []string{"https://" + tlsFrontTestOtherName}
		}},
		{name: "two auds", mutate: func(header map[string]any, claims map[string]any) {
			claims["aud"] = []string{claims["aud"].([]string)[0], "https://" + tlsFrontTestOtherName}
		}},
		{name: "another nonce", mutate: func(header map[string]any, claims map[string]any) { claims["nonce"] = "other" }},
		{name: "another issuer", mutate: func(header map[string]any, claims map[string]any) { claims["iss"] = "https://other.example" }},
		{name: "another network", mutate: func(header map[string]any, claims map[string]any) { claims["network_id"] = NewId().String() }},
		{name: "expired", mutate: func(header map[string]any, claims map[string]any) {
			claims["exp"] = claims["iat"].(int64) - 120
			claims["iat"] = claims["iat"].(int64) - 180
		}},
		{name: "a long life", mutate: func(header map[string]any, claims map[string]any) {
			claims["exp"] = claims["iat"].(int64) + int64((time.Hour)/time.Second)
		}},
		{name: "issued ahead", mutate: func(header map[string]any, claims map[string]any) {
			claims["iat"] = claims["iat"].(int64) + 600
			claims["exp"] = claims["iat"].(int64) + 60
		}},
		{name: "no sub", mutate: func(header map[string]any, claims map[string]any) { claims["sub"] = "member" }},
		{name: "another key", signKey: otherKey},
		{name: "another set's kid", mutate: func(header map[string]any, claims map[string]any) {
			header["kid"] = "mcp-" + strings.TrimPrefix(header["kid"].(string), tlsEdgeLoginKidPrefix)
		}},
		{name: "the RSA half another key's, the ML-DSA half true", tamper: func(input []byte, signature []byte) []byte {
			other, _ := SignTokenPair(otherKey, input)
			return append(other[:tokenPairRsaSignatureByteCount], signature[tokenPairRsaSignatureByteCount:]...)
		}},
		{name: "the RSA half true, the ML-DSA half another key's", tamper: func(input []byte, signature []byte) []byte {
			other, _ := SignTokenPair(otherKey, input)
			return append(signature[:tokenPairRsaSignatureByteCount], other[tokenPairRsaSignatureByteCount:]...)
		}},
		{name: "the RSA half alone", tamper: func(input []byte, signature []byte) []byte {
			return signature[:tokenPairRsaSignatureByteCount]
		}},
		{name: "the old alg ES256", mutate: func(header map[string]any, claims map[string]any) { header["alg"] = "ES256" }},
		{name: "the old ES256 key's kid", mutate: func(header map[string]any, claims map[string]any) { header["kid"] = "id-old" }},
		{name: "an unknown kid", mutate: func(header map[string]any, claims map[string]any) { header["kid"] = "id-unknown" }},
		{name: "alg none", mutate: func(header map[string]any, claims map[string]any) { header["alg"] = "none" }},
	}
	for _, c := range cases {
		fixture, issuer := newTlsEdgeLoginFixture(t, memberId, nil)
		client := fixture.httpClient(tlsAlpnHttp11)
		query, preCookie := tlsEdgeTestStart(t, client, "/")
		issuer.nextToken(c.mutate, c.signKey)
		issuer.tamper = c.tamper
		response := tlsEdgeTestCallback(t, client, issuer.grant(query, memberId, fixture.networkId), query.Get("state"), preCookie)
		if response.StatusCode != http.StatusForbidden || tlsEdgeTestCookie(response, tlsSessionCookieName) != nil {
			t.Errorf("%s: %d", c.name, response.StatusCode)
		}
		if dials, _ := fixture.backend.counts(); dials != 0 {
			t.Errorf("%s: %d dials", c.name, dials)
		}
	}
}

// §2.8 EX8 stands: the issuer's word that someone signed in is checked against this config, so a member of another
// network, or one this config does not hold, gets no session.
func TestTlsEdgeLoginRefusesANonMember(t *testing.T) {
	memberId := NewId()
	fixture, issuer := newTlsEdgeLoginFixture(t, memberId, nil)
	client := fixture.httpClient(tlsAlpnHttp11)
	for _, signedIn := range []struct {
		memberId  Id
		networkId Id
	}{
		{memberId: NewId(), networkId: fixture.networkId},
		{memberId: memberId, networkId: NewId()},
	} {
		query, preCookie := tlsEdgeTestStart(t, client, "/")
		response := tlsEdgeTestCallback(t, client, issuer.grant(query, signedIn.memberId, signedIn.networkId), query.Get("state"), preCookie)
		if response.StatusCode != http.StatusForbidden || tlsEdgeTestCookie(response, tlsSessionCookieName) != nil {
			t.Errorf("%+v: %d", signedIn, response.StatusCode)
		}
	}
}

// A pending login's state is single use: the same callback twice, or a copied pre-cookie with a fresh code, fails
// the second time, before any redemption.
func TestTlsEdgeLoginStateIsSingleUse(t *testing.T) {
	memberId := NewId()
	fixture, issuer := newTlsEdgeLoginFixture(t, memberId, nil)
	client := fixture.httpClient(tlsAlpnHttp11)
	query, preCookie := tlsEdgeTestStart(t, client, "/")
	code := issuer.grant(query, memberId, fixture.networkId)
	if response := tlsEdgeTestCallback(t, client, code, query.Get("state"), preCookie); response.StatusCode != http.StatusFound {
		t.Fatalf("first: %d", response.StatusCode)
	}
	tokenCalls := issuer.calls()
	for _, replayCode := range []string{code, issuer.grant(query, memberId, fixture.networkId)} {
		if response := tlsEdgeTestCallback(t, client, replayCode, query.Get("state"), preCookie); response.StatusCode != http.StatusBadRequest ||
			tlsEdgeTestCookie(response, tlsSessionCookieName) != nil {
			t.Errorf("a replay: %d", response.StatusCode)
		}
	}
	if issuer.calls() != tokenCalls {
		t.Errorf("a replay reached the issuer")
	}
}

// One read of the issuer's key set that failed refuses the visitor it was for and no other: the next visitor's code is
// spent as its sign-in ends, so the set is read again at once, and is then kept for every visitor after.
func TestTlsEdgeLoginReadsTheKeySetAgainAfterAFailedRead(t *testing.T) {
	memberId := NewId()
	fixture, issuer := newTlsEdgeLoginFixture(t, memberId, nil)
	issuer.onJwks = func(call int) bool { return call != 1 }
	client := fixture.httpClient(tlsAlpnHttp11)
	for index, want := range []int{http.StatusForbidden, http.StatusFound, http.StatusFound} {
		query, preCookie := tlsEdgeTestStart(t, client, "/")
		response := tlsEdgeTestCallback(t, client, issuer.grant(query, memberId, fixture.networkId), query.Get("state"), preCookie)
		if response.StatusCode != want {
			t.Errorf("visitor %d: %d, want %d", index+1, response.StatusCode, want)
		}
	}
	if reads := issuer.keySetReads(); reads != 2 {
		t.Errorf("%d reads of the key set, want 2", reads)
	}

	// a token under a kid the set lacks reads it again at most once an interval
	for range 2 {
		query, preCookie := tlsEdgeTestStart(t, client, "/")
		issuer.nextToken(func(header map[string]any, claims map[string]any) { header["kid"] = "id-unknown" }, nil)
		response := tlsEdgeTestCallback(t, client, issuer.grant(query, memberId, fixture.networkId), query.Get("state"), preCookie)
		if response.StatusCode != http.StatusForbidden {
			t.Errorf("an unknown kid: %d", response.StatusCode)
		}
	}
	if reads := issuer.keySetReads(); reads != 2 {
		t.Errorf("%d reads of the key set within an interval of the last, want 2", reads)
	}
}

// Answers each request with what it returns.
type tlsEdgeTestRoundTrip func(request *http.Request) (*http.Response, error)

// See http.RoundTripper.
func (self tlsEdgeTestRoundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// While the issuer gives no key set, a visitor whose key the front holds signs in with it, and one read an interval asks
// for the set: each visitor's own would keep every one of them waiting for an issuer that does not answer.
func TestTlsEdgeLoginSignsInWithTheKeyHeldWhileTheIssuerGivesNoSet(t *testing.T) {
	memberId := NewId()
	fixture, issuer := newTlsEdgeLoginFixture(t, memberId, nil)
	client := fixture.httpClient(tlsAlpnHttp11)
	answers := func(answers bool) {
		issuer.stateLock.Lock()
		defer issuer.stateLock.Unlock()
		issuer.onJwks = func(int) bool { return answers }
	}
	signIn := func(step string, wantReads int) {
		t.Helper()
		query, preCookie := tlsEdgeTestStart(t, client, "/")
		response := tlsEdgeTestCallback(t, client, issuer.grant(query, memberId, fixture.networkId), query.Get("state"), preCookie)
		if response.StatusCode != http.StatusFound {
			t.Errorf("%s: %d", step, response.StatusCode)
		}
		if reads := issuer.keySetReads(); reads != wantReads {
			t.Errorf("%s: %d reads of the key set, want %d", step, reads, wantReads)
		}
	}
	signIn("the first visitor", 1)
	answers(false)
	fixture.clock.advance(fixture.settings.JwksLifetime + time.Second)
	for range 3 {
		signIn("past the set's lifetime", 2)
	}
	fixture.clock.advance(fixture.settings.JwksRefetchMinInterval)
	for range 2 {
		signIn("an interval later", 3)
	}
	answers(true)
	fixture.clock.advance(fixture.settings.JwksRefetchMinInterval)
	for range 2 {
		signIn("once the issuer answers", 4)
	}
}

// A read of the key set that ends after one begun later leaves the later one's set: the key the issuer signs with since
// stands in that one alone.
func TestTlsEdgeLoginKeepsTheSetReadLast(t *testing.T) {
	fixture, _ := newTlsEdgeLoginFixture(t, NewId(), nil)
	kids, sets := []string{}, [][]byte{}
	for range 2 {
		key := newTestTokenPairKey(t)
		thumbprint, err := TokenPairThumbprint(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		kid := tlsEdgeLoginKidPrefix + thumbprint
		jwk, err := NewTokenPairJwk(kid, key.Public())
		if err != nil {
			t.Fatal(err)
		}
		set, err := json.Marshal(map[string]any{"keys": []any{jwk}})
		if err != nil {
			t.Fatal(err)
		}
		kids, sets = append(kids, kid), append(sets, set)
	}
	first := fixture.clock.Now()
	later := first.Add(time.Second)
	reads := 0
	var login *tlsEdgeLogin
	login = newTlsEdgeLogin(fixture.front, tlsFrontTestIssuer, &http.Client{Transport: tlsEdgeTestRoundTrip(func(request *http.Request) (*http.Response, error) {
		reads += 1
		if reads != 1 {
			return tlsEdgeTestAnswer(http.StatusOK, sets[1]), nil
		}
		// before the first read's answer comes, a visitor that waited once reads the set itself
		held, reading, lead := login.jwksStep(kids[1], later, true)
		if held != nil || !lead {
			t.Errorf("the second read: %t held, %t its own", held != nil, lead)
		}
		if login.readJwks(request.Context(), kids[1], later, held, reading) == nil {
			t.Error("the second read gave no key")
		}
		return tlsEdgeTestAnswer(http.StatusOK, sets[0]), nil
	})})
	if login.key(t.Context(), kids[0], first) == nil {
		t.Error("the first read gave its visitor no key")
	}
	if login.key(t.Context(), kids[1], later) == nil || reads != 2 {
		t.Errorf("the key read last is not held after %d reads", reads)
	}
}

// The callback needs its own counted pre-cookie: none, another login's, or one a cross-site subresource carries all
// fail before any redemption.
func TestTlsEdgeLoginNeedsItsPreCookie(t *testing.T) {
	memberId := NewId()
	fixture, issuer := newTlsEdgeLoginFixture(t, memberId, nil)
	client := fixture.httpClient(tlsAlpnHttp11)
	query, preCookie := tlsEdgeTestStart(t, client, "/")
	_, otherCookie := tlsEdgeTestStart(t, client, "/")
	code := issuer.grant(query, memberId, fixture.networkId)
	if response := tlsEdgeTestCallback(t, client, code, query.Get("state"), nil); response.StatusCode != http.StatusBadRequest {
		t.Errorf("no pre-cookie: %d", response.StatusCode)
	}
	if response := tlsEdgeTestCallback(t, client, code, query.Get("state"), otherCookie); response.StatusCode != http.StatusBadRequest {
		t.Errorf("another login's pre-cookie: %d", response.StatusCode)
	}
	request := tlsFrontTestNavigation(t, http.MethodGet, tlsEdgeLoginCallbackPath+"?"+url.Values{"code": {code}, "state": {query.Get("state")}}.Encode())
	request.Header.Set(tlsHttpHeaderFetchSite, "cross-site")
	request.Header.Set(tlsHttpHeaderFetchMode, "no-cors")
	request.Header.Set(tlsHttpHeaderFetchDest, "image")
	request.AddCookie(&http.Cookie{Name: preCookie.Name, Value: preCookie.Value})
	if response, _ := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusBadRequest {
		t.Errorf("a cross-site subresource: %d", response.StatusCode)
	}
	if calls := issuer.calls(); calls != 0 {
		t.Errorf("%d redemptions", calls)
	}
	// the right pair as a navigation still completes, so none of the refusals spent the state
	if response := tlsEdgeTestCallback(t, client, code, query.Get("state"), preCookie); response.StatusCode != http.StatusFound {
		t.Errorf("the right pair afterwards: %d", response.StatusCode)
	}
}

// With no issuer set a login answers 503 and reaches nothing, on any port.
func TestTlsEdgeLoginWithoutAnIssuerIsUnavailable(t *testing.T) {
	memberId := NewId()
	for _, name := range []string{"tls/443/app", "tls/8443/app"} {
		fixture, _ := newTlsEdgeLoginFixture(t, memberId, func(fixture *tlsFrontFixture) {
			fixture.issuerUrl = ""
			fixture.target.Name = name
		})
		response, _ := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), tlsFrontTestNavigation(t, http.MethodGet, "/"))
		if response.StatusCode != http.StatusServiceUnavailable || tlsEdgeTestCookie(response, tlsPreLoginCookieName) != nil {
			t.Errorf("%s: %d", name, response.StatusCode)
		}
	}
}

// QD-723: a members endpoint on each of tlsedge's other ports signs its visitors in as its own origin, the port
// written in client_id and redirect_uri, and its session then reaches the service; 443's origin stays bare.
func TestTlsEdgeLoginOnEveryPort(t *testing.T) {
	for _, c := range []struct {
		name   string
		origin string
	}{
		{name: "tls/443/app", origin: "https://" + tlsFrontTestServerName},
		{name: "tls/8443/app", origin: "https://" + tlsFrontTestServerName + ":8443"},
		{name: "tls/8883/app", origin: "https://" + tlsFrontTestServerName + ":8883"},
		{name: "tls/5671/app", origin: "https://" + tlsFrontTestServerName + ":5671"},
	} {
		memberId := NewId()
		fixture, issuer := newTlsEdgeLoginFixture(t, memberId, func(fixture *tlsFrontFixture) { fixture.target.Name = c.name })
		client := fixture.httpClient(tlsAlpnHttp11)
		query, preCookie := tlsEdgeTestStart(t, client, "/private?x=1")
		if query.Get("client_id") != c.origin || query.Get("redirect_uri") != c.origin+tlsEdgeLoginCallbackPath {
			t.Fatalf("%s: client_id %q, redirect_uri %q", c.name, query.Get("client_id"), query.Get("redirect_uri"))
		}
		response := tlsEdgeTestCallback(t, client, issuer.grant(query, memberId, fixture.networkId), query.Get("state"), preCookie)
		session := tlsEdgeTestCookie(response, tlsSessionCookieName)
		if response.StatusCode != http.StatusFound || response.Header.Get("Location") != "/private?x=1" || session == nil {
			t.Fatalf("%s: callback %d to %q", c.name, response.StatusCode, response.Header.Get("Location"))
		}
		if dials, _ := fixture.backend.counts(); dials != 0 {
			t.Fatalf("%s: %d dials during the login", c.name, dials)
		}
		request := tlsFrontTestNavigation(t, http.MethodGet, "/private?x=1")
		request.AddCookie(&http.Cookie{Name: session.Name, Value: session.Value})
		if response, body := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusOK || body != "backend" {
			t.Fatalf("%s: signed in: %d %q", c.name, response.StatusCode, body)
		}
	}
}

// Two fronts of one device, network and host, on 443 and on 8443, with one keychain and clock between them, as a
// device publishing both runs them.
func newTlsEdgeLoginPortFixtures(t *testing.T, memberId Id) (bare *tlsFrontFixture, bareIssuer *tlsEdgeTestIssuer, ported *tlsFrontFixture, portedIssuer *tlsEdgeTestIssuer) {
	t.Helper()
	bare, bareIssuer = newTlsEdgeLoginFixture(t, memberId, nil)
	ported, portedIssuer = newTlsEdgeLoginFixture(t, memberId, func(fixture *tlsFrontFixture) {
		fixture.target.Name = "tls/8443/app"
		fixture.secrets = bare.secrets
		fixture.networkId = bare.networkId
		fixture.sidecarId = bare.sidecarId
	})
	return bare, bareIssuer, ported, portedIssuer
}

// D-TEAM-15's one origin across ports (QD-723): with both endpoints sealing under one keychain, a session either
// front set counts on its own and not on the other, in both directions, though the browser sends it to both.
func TestTlsEdgeLoginSessionStaysOnItsPort(t *testing.T) {
	memberId := NewId()
	bare, bareIssuer, ported, portedIssuer := newTlsEdgeLoginPortFixtures(t, memberId)
	login := func(fixture *tlsFrontFixture, issuer *tlsEdgeTestIssuer) *http.Cookie {
		client := fixture.httpClient(tlsAlpnHttp11)
		query, preCookie := tlsEdgeTestStart(t, client, "/")
		response := tlsEdgeTestCallback(t, client, issuer.grant(query, memberId, fixture.networkId), query.Get("state"), preCookie)
		session := tlsEdgeTestCookie(response, tlsSessionCookieName)
		if response.StatusCode != http.StatusFound || session == nil {
			t.Fatalf("%s: login %d", fixture.target.Name, response.StatusCode)
		}
		return session
	}
	fetch := func(fixture *tlsFrontFixture, session *http.Cookie) int {
		request := tlsFrontTestNavigation(t, http.MethodGet, "/api")
		request.Header.Set(tlsHttpHeaderFetchSite, tlsFetchSiteSameOrigin)
		request.Header.Set(tlsHttpHeaderFetchMode, "cors")
		request.Header.Set(tlsHttpHeaderFetchDest, "empty")
		request.AddCookie(&http.Cookie{Name: session.Name, Value: session.Value})
		response, _ := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), request)
		return response.StatusCode
	}
	bareSession, portedSession := login(bare, bareIssuer), login(ported, portedIssuer)
	if status := fetch(bare, bareSession); status != http.StatusOK {
		t.Errorf("443's session on 443: %d", status)
	}
	if status := fetch(ported, portedSession); status != http.StatusOK {
		t.Errorf("8443's session on 8443: %d", status)
	}
	bareDials, _ := bare.backend.counts()
	portedDials, _ := ported.backend.counts()
	if status := fetch(ported, bareSession); status != http.StatusUnauthorized {
		t.Errorf("443's session on 8443: %d", status)
	}
	if status := fetch(bare, portedSession); status != http.StatusUnauthorized {
		t.Errorf("8443's session on 443: %d", status)
	}
	if dials, _ := bare.backend.counts(); dials != bareDials {
		t.Errorf("443 dialed for 8443's session")
	}
	if dials, _ := ported.backend.counts(); dials != portedDials {
		t.Errorf("8443 dialed for 443's session")
	}
}

// A login begun on one port completes on no other (QD-723): its pre-cookie does not open there, before any
// redemption, and an ID token whose aud is the host's other endpoint sets no session, in both directions.
func TestTlsEdgeLoginTokenStaysOnItsPort(t *testing.T) {
	memberId := NewId()
	bare, bareIssuer, ported, portedIssuer := newTlsEdgeLoginPortFixtures(t, memberId)
	bareOrigin, portedOrigin := "https://"+tlsFrontTestServerName, "https://"+tlsFrontTestServerName+":8443"
	for _, c := range []struct {
		name        string
		fixture     *tlsFrontFixture
		issuer      *tlsEdgeTestIssuer
		other       *tlsFrontFixture
		otherIssuer *tlsEdgeTestIssuer
		otherOrigin string
	}{
		{name: "443's on 8443", fixture: bare, issuer: bareIssuer, other: ported, otherIssuer: portedIssuer, otherOrigin: bareOrigin},
		{name: "8443's on 443", fixture: ported, issuer: portedIssuer, other: bare, otherIssuer: bareIssuer, otherOrigin: portedOrigin},
	} {
		// this port's pending login, carried whole to the other port's callback
		query, preCookie := tlsEdgeTestStart(t, c.fixture.httpClient(tlsAlpnHttp11), "/")
		otherClient := c.other.httpClient(tlsAlpnHttp11)
		response := tlsEdgeTestCallback(t, otherClient, c.otherIssuer.grant(query, memberId, c.other.networkId), query.Get("state"), preCookie)
		if response.StatusCode != http.StatusBadRequest || tlsEdgeTestCookie(response, tlsSessionCookieName) != nil {
			t.Errorf("%s: a pending login: %d", c.name, response.StatusCode)
		}
		if calls := c.otherIssuer.calls(); calls != 0 {
			t.Errorf("%s: %d redemptions", c.name, calls)
		}
		// the other port's own login, answered with a token for this port's origin
		otherQuery, otherPreCookie := tlsEdgeTestStart(t, otherClient, "/")
		c.otherIssuer.nextToken(func(header map[string]any, claims map[string]any) {
			claims["aud"] = []string{c.otherOrigin}
		}, nil)
		response = tlsEdgeTestCallback(t, otherClient, c.otherIssuer.grant(otherQuery, memberId, c.other.networkId), otherQuery.Get("state"), otherPreCookie)
		if response.StatusCode != http.StatusForbidden || tlsEdgeTestCookie(response, tlsSessionCookieName) != nil {
			t.Errorf("%s: an ID token: %d", c.name, response.StatusCode)
		}
		if dials, _ := c.other.backend.counts(); dials != 0 {
			t.Errorf("%s: %d dials", c.name, dials)
		}
	}
}

// Where a login returns: the request's own path and query, unless it is too long, not a plain path or the front's.
func TestTlsEdgeLoginReturnPath(t *testing.T) {
	for _, c := range []struct {
		target string
		want   string
	}{
		{target: "/private?x=1", want: "/private?x=1"},
		{target: "/a%20b", want: "/a%20b"},
		{target: "//evil.example/", want: "/"},
		{target: "/.well-known/ur/callback?code=c", want: "/"},
		{target: "/" + strings.Repeat("a", 3000), want: "/"},
	} {
		request, err := http.NewRequest(http.MethodGet, "https://"+tlsFrontTestServerName+c.target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := tlsEdgeLoginReturnPath(request, DefaultTlsFrontSettings().ReturnPathMaxByteCount); got != c.want {
			t.Errorf("%.40q: %q", c.target, got)
		}
	}
}

// A Logger that keeps every line, for a test that reads them.
type tlsFrontTestLogger struct {
	stateLock sync.Mutex
	lines     []string
}

var _ Logger = (*tlsFrontTestLogger)(nil)

// Keeps one line.
func (self *tlsFrontTestLogger) keep(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, line)
}

// See Logger.
func (self *tlsFrontTestLogger) Info(args ...any) { self.keep(fmt.Sprint(args...)) }

// See Logger.
func (self *tlsFrontTestLogger) Infof(format string, args ...any) {
	self.keep(fmt.Sprintf(format, args...))
}

// See Logger.
func (self *tlsFrontTestLogger) Warningf(format string, args ...any) {
	self.keep(fmt.Sprintf(format, args...))
}

// See Logger.
func (self *tlsFrontTestLogger) Errorf(format string, args ...any) {
	self.keep(fmt.Sprintf(format, args...))
}

// See Logger: every level is on, so nothing hides behind one.
func (self *tlsFrontTestLogger) V(level int32) Verbose { return tlsFrontTestVerbose{logger: self} }

// Every level of a tlsFrontTestLogger.
type tlsFrontTestVerbose struct {
	logger *tlsFrontTestLogger
}

// See Verbose.
func (self tlsFrontTestVerbose) Enabled() bool { return true }

// See Verbose.
func (self tlsFrontTestVerbose) Info(args ...any) { self.logger.keep(fmt.Sprint(args...)) }

// See Verbose.
func (self tlsFrontTestVerbose) Infof(format string, args ...any) {
	self.logger.keep(fmt.Sprintf(format, args...))
}

// I-7, I-13: through a whole login and a refused one, no log line carries a code, a state, a nonce, a cookie, a
// token, the visitor's address or a host.
func TestTlsEdgeLoginLogsNoSecret(t *testing.T) {
	memberId := NewId()
	logger := &tlsFrontTestLogger{}
	fixture, issuer := newTlsEdgeLoginFixture(t, memberId, func(fixture *tlsFrontFixture) {
		fixture.log = logger
	})
	client := fixture.httpClient(tlsAlpnHttp11)
	query, preCookie := tlsEdgeTestStart(t, client, "/secret-path")
	code := issuer.grant(query, memberId, fixture.networkId)
	response := tlsEdgeTestCallback(t, client, code, query.Get("state"), preCookie)
	session := tlsEdgeTestCookie(response, tlsSessionCookieName)
	if session == nil {
		t.Fatal("no session")
	}
	tlsEdgeTestCallback(t, client, code, query.Get("state"), preCookie)
	secrets := []string{code, query.Get("state"), query.Get("nonce"), preCookie.Value, session.Value, "secret-path",
		tlsFrontTestServerName, "2001:db8::7"}
	logger.stateLock.Lock()
	defer logger.stateLock.Unlock()
	for _, line := range logger.lines {
		for _, secret := range secrets {
			if strings.Contains(line, secret) {
				t.Errorf("a log line carries %.12q", secret)
			}
		}
	}
}

// An accounts or invited fixture whose issuer is the fake, configure changing it before the front starts.
func newTlsEdgeLoginAccountFixture(t *testing.T, audience protocol.AclAudience, configure func(fixture *tlsFrontFixture)) (*tlsFrontFixture, *tlsEdgeTestIssuer) {
	t.Helper()
	var issuer *tlsEdgeTestIssuer
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		issuer = newTlsEdgeTestIssuer(t, fixture.clock)
		fixture.issuerClient = &http.Client{Transport: issuer}
		fixture.policy.setGrant(audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		if configure != nil {
			configure(fixture)
		}
	})
	return fixture, issuer
}

// The session a callback's answer set, opened as the front opens it.
func (self *tlsFrontFixture) openedSession(t *testing.T, response *http.Response) *tlsSession {
	t.Helper()
	cookie := tlsEdgeTestCookie(response, tlsSessionCookieName)
	if response.StatusCode != http.StatusFound || cookie == nil {
		t.Fatalf("the callback answered %d with no session", response.StatusCode)
	}
	session := self.front.sessions.openSession(cookie.Value, tlsFrontTestOrigin, self.clock.Now())
	if session == nil {
		t.Fatal("the session did not open")
	}
	return session
}

// An account's claims as tls-signin-issuer writes them: the visitor's network's name and, where set, the client.
func tlsEdgeTestAccountClaims(networkName string, clientId *Id) map[string]any {
	claims := map[string]any{"network_name": networkName}
	if clientId != nil {
		claims["ur_client_id"] = clientId.String()
	}
	return claims
}

// owner decision 811's accounts audience end to end: a visitor of another network signs in through the issuer, which
// names their own network, user, network name and client; the session is an account's, sends no ur_invite, and the
// service then gets a token naming them, the client among its claims.
func TestTlsEdgeLoginAccountsSignsInAnOutsideAccount(t *testing.T) {
	fixture, issuer := newTlsEdgeLoginAccountFixture(t, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, nil)
	client := fixture.httpClient(tlsAlpnHttp11)
	query, preCookie := tlsEdgeTestStart(t, client, "/app?x=1")
	if _, sent := query[tlsEdgeLoginInviteParameter]; sent {
		t.Errorf("an accounts login sent %q", query[tlsEdgeLoginInviteParameter])
	}
	userId, visitorNetworkId, clientId := NewId(), NewId(), NewId()
	response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, userId, visitorNetworkId, tlsEdgeTestAccountClaims("visitor-network", &clientId), nil),
		query.Get("state"), preCookie)
	if response.Header.Get("Location") != "/app?x=1" {
		t.Errorf("the callback returned to %q", response.Header.Get("Location"))
	}
	session := fixture.openedSession(t, response)
	if session.kind != tlsSessionKindAccount || session.userId != userId || session.networkId != visitorNetworkId || session.clientId != clientId ||
		session.networkName != "visitor-network" || session.audience != protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS || session.memberId != (Id{}) {
		t.Fatalf("the session %+v", session)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Fatalf("%d dials during the login", dials)
	}
	cookie := tlsEdgeTestCookie(response, tlsSessionCookieName)
	claims := tlsAudienceTestTokenClaims(t, fixture.serviceHeader(t, client, "/app?x=1", cookie.Value).Get("Authorization"))
	if claims["sub"] != userId.String() || claims["network_id"] != visitorNetworkId.String() || claims["client_id"] != clientId.String() ||
		claims["network_name"] != "visitor-network" {
		t.Errorf("the service got %v", claims)
	}
}

// An endpoint whose paths have no audience of their own, every one but a program share host, states no ur_audience, and
// a token that carries one signs in exactly as it does without: neither a members site nor an accounts one is opened
// wider or narrower by it.
func TestTlsEdgeLoginReadsNoAudienceOfAnOrdinaryEndpoint(t *testing.T) {
	memberId := NewId()
	for _, said := range []string{"accounts", "members", "anything"} {
		fixture, issuer := newTlsEdgeLoginFixture(t, memberId, nil)
		client := fixture.httpClient(tlsAlpnHttp11)
		query, preCookie := tlsEdgeTestStart(t, client, "/?ur_audience=accounts")
		if _, sent := query[tlsEdgeLoginAudienceParameter]; sent {
			t.Errorf("a members endpoint asked for %q", query[tlsEdgeLoginAudienceParameter])
		}
		response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, memberId, fixture.networkId,
			map[string]any{"ur_user_id": NewId().String(), "ur_audience": said}, nil), query.Get("state"), preCookie)
		if session := fixture.openedSession(t, response); session.kind != tlsSessionKindMembers || session.memberId != memberId {
			t.Errorf("%s: a member's session %+v", said, session)
		}
		// another network's account stays out of a members endpoint
		query, preCookie = tlsEdgeTestStart(t, client, "/")
		claims := tlsEdgeTestAccountClaims("visitor-network", nil)
		claims["ur_audience"] = said
		response = tlsEdgeTestCallback(t, client, issuer.grantWith(query, NewId(), NewId(), claims, nil), query.Get("state"), preCookie)
		if response.StatusCode != http.StatusForbidden || tlsEdgeTestCookie(response, tlsSessionCookieName) != nil {
			t.Errorf("%s: another network's account at a members endpoint: %d", said, response.StatusCode)
		}

		accounts, accountsIssuer := newTlsEdgeLoginAccountFixture(t, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, nil)
		client = accounts.httpClient(tlsAlpnHttp11)
		query, preCookie = tlsEdgeTestStart(t, client, "/")
		if _, sent := query[tlsEdgeLoginAudienceParameter]; sent {
			t.Errorf("an accounts endpoint asked for %q", query[tlsEdgeLoginAudienceParameter])
		}
		response = tlsEdgeTestCallback(t, client, accountsIssuer.grantWith(query, NewId(), NewId(), claims, nil), query.Get("state"), preCookie)
		if session := accounts.openedSession(t, response); session.kind != tlsSessionKindAccount {
			t.Errorf("%s: an account's session %+v", said, session)
		}
	}
}

// The headers of the service's request for a same-origin fetch of path carrying session.
func (self *tlsFrontFixture) serviceHeader(t *testing.T, client *http.Client, path string, session string) http.Header {
	t.Helper()
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, path, session, false)); response.StatusCode != http.StatusOK {
		t.Fatalf("%s with a session: %d", path, response.StatusCode)
	}
	return self.backend.nextRequest(t).header
}

// The network_id rule: an ID token naming another network than this one signs its visitor in under accounts and
// invited, and under members and members-device signs no one in; one naming this network signs in under both.
func TestTlsEdgeLoginNetworkIdRule(t *testing.T) {
	for _, c := range []struct {
		audience     protocol.AclAudience
		otherNetwork bool
		signsIn      bool
	}{
		{audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, otherNetwork: true, signsIn: true},
		{audience: protocol.AclAudience_ACL_AUDIENCE_INVITED, otherNetwork: true, signsIn: true},
		{audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, signsIn: true},
		{audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS, otherNetwork: true},
		{audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE, otherNetwork: true},
		{audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS, signsIn: true},
	} {
		subjectId := NewId()
		fixture, issuer := newTlsEdgeLoginAccountFixture(t, c.audience, func(fixture *tlsFrontFixture) {
			fixture.policy.members[subjectId] = true
			fixture.policy.setRules(nil, []string{"ana@example.com"})
		})
		client := fixture.httpClient(tlsAlpnHttp11)
		query, preCookie := tlsEdgeTestStart(t, client, "/")
		networkId := fixture.networkId
		if c.otherNetwork {
			networkId = NewId()
		}
		extra := tlsEdgeTestAccountClaims("some-network", nil)
		if c.audience == protocol.AclAudience_ACL_AUDIENCE_MEMBERS || c.audience == protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE {
			extra["ur_user_id"] = NewId().String()
		}
		response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, subjectId, networkId, extra, nil),
			query.Get("state"), preCookie)
		signedIn := response.StatusCode == http.StatusFound && tlsEdgeTestCookie(response, tlsSessionCookieName) != nil
		if c.audience == protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE {
			// a members-device login signs in at its device step, which its callback begins
			signedIn = response.StatusCode == http.StatusFound && tlsEdgeTestCookie(response, tlsDevicePendingCookieName) != nil
		}
		if signedIn != c.signsIn {
			t.Errorf("%s, another network %t: %d", c.audience, c.otherNetwork, response.StatusCode)
		}
	}
}

// Under invited the login sends each of the endpoint's invites as a ur_invite, TlsInviteHash's of the origin and the
// email, sorted, and no email; the session it sets counts; and a login begun before the list changed completes nothing,
// before any redemption.
func TestTlsEdgeLoginInvitedSendsItsInviteHashes(t *testing.T) {
	fixture, issuer := newTlsEdgeLoginAccountFixture(t, protocol.AclAudience_ACL_AUDIENCE_INVITED, func(fixture *tlsFrontFixture) {
		fixture.policy.setRules(nil, []string{"bo@example.com", "ana@example.com"})
	})
	client := fixture.httpClient(tlsAlpnHttp11)
	query, preCookie := tlsEdgeTestStart(t, client, "/")
	want := []string{TlsInviteHash(tlsFrontTestOrigin, "ana@example.com"), TlsInviteHash(tlsFrontTestOrigin, "bo@example.com")}
	slices.Sort(want)
	if got := query[tlsEdgeLoginInviteParameter]; !slices.Equal(got, want) {
		t.Errorf("ur_invite %q, not %q", got, want)
	}
	if encoded := query.Encode(); strings.Contains(encoded, "example.com") {
		t.Error("the authorize request names an email")
	}
	userId := NewId()
	response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, userId, NewId(), tlsEdgeTestAccountClaims("visitor-network", nil), nil),
		query.Get("state"), preCookie)
	session := fixture.openedSession(t, response)
	if session.audience != protocol.AclAudience_ACL_AUDIENCE_INVITED || session.inviteDigest != tlsInviteListDigest(tlsFrontTestOrigin, []string{"ana@example.com", "bo@example.com"}) {
		t.Fatalf("the session %+v", session)
	}
	fixture.serviceHeader(t, client, "/", tlsEdgeTestCookie(response, tlsSessionCookieName).Value)

	// a login begun under one list completes under no other
	query, preCookie = tlsEdgeTestStart(t, client, "/")
	calls := issuer.calls()
	fixture.policy.setRules(nil, []string{"ana@example.com"})
	response = tlsEdgeTestCallback(t, client, issuer.grantWith(query, userId, NewId(), tlsEdgeTestAccountClaims("visitor-network", nil), nil),
		query.Get("state"), preCookie)
	if response.StatusCode != http.StatusBadRequest || tlsEdgeTestCookie(response, tlsSessionCookieName) != nil || issuer.calls() != calls {
		t.Errorf("a login whose list changed: %d", response.StatusCode)
	}
}

// An invited endpoint holding more invites than the issuer takes signs no one in: the navigation answers 503, with no
// pending login, rather than sending part of the list.
func TestTlsEdgeLoginInvitedRefusesPastItsInviteBound(t *testing.T) {
	fixture, _ := newTlsEdgeLoginAccountFixture(t, protocol.AclAudience_ACL_AUDIENCE_INVITED, func(fixture *tlsFrontFixture) {
		fixture.settings.InviteMaxCount = 1
		fixture.policy.setRules(nil, []string{"ana@example.com", "bo@example.com"})
	})
	response, _ := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), tlsFrontTestNavigation(t, http.MethodGet, "/"))
	if response.StatusCode != http.StatusServiceUnavailable || tlsEdgeTestCookie(response, tlsPreLoginCookieName) != nil {
		t.Errorf("%d", response.StatusCode)
	}
}

// An account's ID token that does not name what the audience reads signs no one in: no network name, a name past
// NetworkNameMaxByteCount or holding a control character, a client, network or user that is no id.
func TestTlsEdgeLoginRefusesBadAccountClaims(t *testing.T) {
	cases := map[string]func(claims map[string]any){
		"no network name":        func(claims map[string]any) { delete(claims, "network_name") },
		"a long network name":    func(claims map[string]any) { claims["network_name"] = strings.Repeat("n", 129) },
		"a control character":    func(claims map[string]any) { claims["network_name"] = "visitor\nnetwork" },
		"a client that is no id": func(claims map[string]any) { claims["ur_client_id"] = "device" },
		"a network that is none": func(claims map[string]any) { claims["network_id"] = "network" },
		"a zero user":            func(claims map[string]any) { claims["sub"] = Id{}.String() },
		"a zero client":          func(claims map[string]any) { claims["ur_client_id"] = Id{}.String() },
		"a zero network":         func(claims map[string]any) { claims["network_id"] = Id{}.String() },
		"a user that is no id":   func(claims map[string]any) { claims["sub"] = "visitor" },
	}
	for name, mutate := range cases {
		fixture, issuer := newTlsEdgeLoginAccountFixture(t, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, nil)
		client := fixture.httpClient(tlsAlpnHttp11)
		query, preCookie := tlsEdgeTestStart(t, client, "/")
		issuer.nextToken(func(header map[string]any, claims map[string]any) { mutate(claims) }, nil)
		response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, NewId(), NewId(), tlsEdgeTestAccountClaims("visitor-network", nil), nil),
			query.Get("state"), preCookie)
		if response.StatusCode != http.StatusForbidden || tlsEdgeTestCookie(response, tlsSessionCookieName) != nil {
			t.Errorf("%s: %d", name, response.StatusCode)
		}
	}
}

// A members ID token's ur_user_id and network_name, which tls-signin-issuer adds, reach the session, so its token
// names the user; a ur_user_id that is no id signs no one in.
func TestTlsEdgeLoginMembersKeepTheirUser(t *testing.T) {
	memberId, userId := NewId(), NewId()
	fixture, issuer := newTlsEdgeLoginFixture(t, memberId, nil)
	client := fixture.httpClient(tlsAlpnHttp11)
	query, preCookie := tlsEdgeTestStart(t, client, "/")
	response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, memberId, fixture.networkId,
		map[string]any{"ur_user_id": userId.String(), "network_name": "home-network"}, nil), query.Get("state"), preCookie)
	session := fixture.openedSession(t, response)
	if session.kind != tlsSessionKindMembers || session.memberId != memberId || session.userId != userId || session.networkName != "home-network" ||
		session.networkId != fixture.networkId {
		t.Fatalf("the session %+v", session)
	}
	query, preCookie = tlsEdgeTestStart(t, client, "/")
	response = tlsEdgeTestCallback(t, client, issuer.grantWith(query, memberId, fixture.networkId, map[string]any{"ur_user_id": "user"}, nil),
		query.Get("state"), preCookie)
	if response.StatusCode != http.StatusForbidden {
		t.Errorf("a ur_user_id that is no id: %d", response.StatusCode)
	}
}

// The token response's charge_grant (owner decision 812) is kept in the session for tls-signin-front-charge within
// ChargeGrantMaxByteCount; one past it, one that is no compact JWS and one that is no string are each dropped and
// counted, and the visitor is signed in without one.
func TestTlsEdgeLoginKeepsTheChargeGrant(t *testing.T) {
	fixture, issuer := newTlsEdgeLoginAccountFixture(t, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, func(fixture *tlsFrontFixture) {
		fixture.settings.ChargeGrantMaxByteCount = 64
	})
	client := fixture.httpClient(tlsAlpnHttp11)
	fitting := "eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJ4In0.c2lnbmF0dXJl"
	for _, c := range []struct {
		name    string
		grant   any
		kept    string
		dropped uint64
	}{
		{name: "a grant within the bound", grant: fitting, kept: fitting},
		{name: "a grant past the bound", grant: fitting + strings.Repeat("A", 64), dropped: 1},
		{name: "no compact JWS", grant: "not a grant", dropped: 2},
		{name: "no string", grant: 42, dropped: 3},
		{name: "none", dropped: 3},
	} {
		query, preCookie := tlsEdgeTestStart(t, client, "/")
		responseExtra := map[string]any{}
		if c.grant != nil {
			responseExtra["charge_grant"] = c.grant
		}
		response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, NewId(), NewId(), tlsEdgeTestAccountClaims("visitor-network", nil), responseExtra),
			query.Get("state"), preCookie)
		if session := fixture.openedSession(t, response); session.chargeGrant != c.kept {
			t.Errorf("%s: kept %.20q", c.name, session.chargeGrant)
		}
		if dropped := fixture.front.login.chargeGrantDropCount.Load(); dropped != c.dropped {
			t.Errorf("%s: %d dropped", c.name, dropped)
		}
	}
}

// A charge grant as api signs it, under a PS256+ML-DSA-65 pair, about 5.7 KB (owner decision 821), takes the session
// past one cookie a browser keeps, so the callback sets it in parts: each a __Host- session cookie whose whole
// Set-Cookie line, name, value and attributes, stays within RFC 6265's 4 KiB. A navigation carrying the parts back
// opens the session with the grant whole and reaches the service, which sees no part.
func TestTlsEdgeLoginKeepsAPairGrantInPartsABrowserKeeps(t *testing.T) {
	fixture, issuer := newTlsEdgeLoginAccountFixture(t, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, nil)
	grant := newTestChargeGrantSigner(t).sign(t, testChargeGrantClaims(fixture.clock.Now()))
	client := fixture.httpClient(tlsAlpnHttp11)
	query, preCookie := tlsEdgeTestStart(t, client, "/app")
	response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, NewId(), NewId(), tlsEdgeTestAccountClaims("visitor-network", nil),
		map[string]any{"charge_grant": grant}), query.Get("state"), preCookie)
	if response.StatusCode != http.StatusFound {
		t.Fatalf("the callback: %d", response.StatusCode)
	}
	parts := []*http.Cookie{}
	for _, line := range response.Header.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(line)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(cookie.Name, tlsSessionCookieName) {
			continue
		}
		if 4096 < len(line) {
			t.Errorf("%s's Set-Cookie takes %d bytes", cookie.Name, len(line))
		}
		if cookie.Name != fixture.settings.sessionCookies().partName(len(parts)) || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" ||
			cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != int(fixture.settings.SessionLifetime/time.Second) {
			t.Errorf("part %d: %s", len(parts), cookie.Name)
		}
		parts = append(parts, cookie)
	}
	if len(parts) < 2 {
		t.Fatalf("a %d-byte grant's session took %d cookies", len(grant), len(parts))
	}

	request := tlsFrontTestNavigation(t, http.MethodGet, "/app")
	for _, part := range parts {
		request.AddCookie(&http.Cookie{Name: part.Name, Value: part.Value})
	}
	session := fixture.front.sessions.openSession(newTlsHttpSessionView(request, tlsFrontTestServerName, fixture.settings).session, tlsFrontTestOrigin,
		fixture.clock.Now())
	if session == nil || session.chargeGrant != grant {
		t.Fatal("the parts did not open the session with its grant")
	}
	if response, body := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusOK || body != "backend" {
		t.Fatalf("signed in: %d %q", response.StatusCode, body)
	}
	if backendRequest := fixture.backend.nextRequest(t); 0 < len(backendRequest.header.Values("Cookie")) {
		t.Errorf("the backend saw cookies %q", backendRequest.header.Values("Cookie"))
	}
}

// A login completes under the audience it began under alone: one begun under accounts, the endpoint then publishing
// to members, completes nothing, before any redemption.
func TestTlsEdgeLoginPreCookieKeepsItsAudience(t *testing.T) {
	memberId := NewId()
	fixture, issuer := newTlsEdgeLoginAccountFixture(t, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, func(fixture *tlsFrontFixture) {
		fixture.policy.members[memberId] = true
	})
	client := fixture.httpClient(tlsAlpnHttp11)
	query, preCookie := tlsEdgeTestStart(t, client, "/")
	fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	response := tlsEdgeTestCallback(t, client, issuer.grant(query, memberId, fixture.networkId), query.Get("state"), preCookie)
	if response.StatusCode != http.StatusBadRequest || issuer.calls() != 0 {
		t.Errorf("%d, %d redemptions", response.StatusCode, issuer.calls())
	}
}

// members-device's device step completes a session naming what the ID token did, the member's user and network name,
// and the charge grant the token response carried.
func TestTlsEdgeLoginMembersDeviceCarriesTheUserAndGrant(t *testing.T) {
	memberId, userId := NewId(), NewId()
	fixture, issuer := newTlsMembersDeviceFixture(t, memberId)
	device := newTlsMembersDeviceTestDevice(t, fixture.policy, memberId, true)
	client := fixture.httpClient(tlsAlpnHttp11)
	query, preCookie := tlsEdgeTestStart(t, client, "/")
	response := tlsEdgeTestCallback(t, client, issuer.grantWith(query, memberId, fixture.networkId,
		map[string]any{"ur_user_id": userId.String(), "network_name": "home-network"}, map[string]any{"charge_grant": "a.b.c"}),
		query.Get("state"), preCookie)
	pending := tlsEdgeTestCookie(response, tlsDevicePendingCookieName)
	if response.StatusCode != http.StatusFound || pending == nil {
		t.Fatalf("the callback: %d", response.StatusCode)
	}
	_, challenge := tlsMembersDeviceTestChallenge(t, client, pending)
	nonce, err := base64.RawURLEncoding.DecodeString(challenge.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	completed, _ := tlsFrontTestDo(t, client, tlsMembersDeviceTestPostRequest(t, pending, device.statement(t, tlsFrontTestOrigin, nonce)))
	cookie := tlsEdgeTestCookie(completed, tlsSessionCookieName)
	if completed.StatusCode != http.StatusSeeOther || cookie == nil {
		t.Fatalf("the device step: %d", completed.StatusCode)
	}
	session := fixture.front.sessions.openSession(cookie.Value, tlsFrontTestOrigin, fixture.clock.Now())
	if session == nil || session.kind != tlsSessionKindMembersDevice || session.memberId != memberId || session.userId != userId ||
		session.networkName != "home-network" || session.chargeGrant != "a.b.c" || session.deviceSidecarId != device.sidecarId {
		t.Fatalf("the session %+v", session)
	}
}
