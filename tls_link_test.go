//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A publishing device: its sidecar id and identity key, signing as Sidecar.Sign does.
type tlsLinkTestPublisher struct {
	sidecarId  Id
	privateKey *bridge.SigningSeamKey
}

// A publisher with a fresh key.
func newTlsLinkTestPublisher(t *testing.T) *tlsLinkTestPublisher {
	t.Helper()
	privateKey := testRandomSigningKey()
	return &tlsLinkTestPublisher{sidecarId: NewId(), privateKey: privateKey}
}

// Sidecar.Sign's shape over this publisher's key.
func (self *tlsLinkTestPublisher) sign(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
	return &bridge.Signed{
		Type:      uint32(signedType),
		Body:      body,
		SignerId:  self.sidecarId.Bytes(),
		Signature: self.privateKey.Sign(purpose, signedType, body),
	}, nil
}

// A link fixture: the endpoint published to link, the publisher admitted and holding the same grant.
func newTlsLinkFixture(t *testing.T) (*tlsFrontFixture, *tlsLinkTestPublisher, *TlsPublishGrant) {
	t.Helper()
	publisher := newTlsLinkTestPublisher(t)
	var grant *TlsPublishGrant
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		grant = fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_LINK, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.Expires = fixture.clock.Now().Add(48 * time.Hour)
		fixture.policy.signerGrants[publisher.sidecarId] = grant
		fixture.policy.identityKeys[publisher.sidecarId] = publisher.privateKey.PublicKey()
	})
	return fixture, publisher, grant
}

// A signed token for the endpoint under grantId until expireTime, its encoded Signed.
func (self *tlsLinkTestPublisher) token(t *testing.T, grantId []byte, host string, expireTime time.Time) []byte {
	t.Helper()
	token, err := NewTlsLinkToken(grantId, host, expireTime)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignTlsLinkToken(token, self.sign)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// GET of a link's URL as a guest's browser opens it from a chat, and the front's answer.
func tlsLinkTestOpen(t *testing.T, client *http.Client, link string) *http.Response {
	t.Helper()
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	request := tlsFrontTestNavigation(t, http.MethodGet, parsed.RequestURI())
	request.Header.Set(tlsHttpHeaderFetchSite, "cross-site")
	response, _ := tlsFrontTestDo(t, client, request)
	return response
}

// The guest link a publish answers opens its endpoint (§13.10), under the 32-byte id of a grant an approval activated
// as under a policy rule's 16: it names the rule that ends last and ends with it, or the settings' lifetime from now
// where none ends, and carries the port where that is not 443. Under any other audience, and once the grant ended,
// there is none to sign.
func TestTlsGuestLinkOpensThePublishItWasSignedFor(t *testing.T) {
	fixture, publisher, grant := newTlsLinkFixture(t)
	policy, target := fixture.policy, fixture.front.target
	now := fixture.clock.Now()
	lifetime := 7 * 24 * time.Hour
	guestLink := func(port int, at time.Time) (string, error) {
		return newTlsGuestLink(policy, publisher.sidecarId, target.Name, target.host(), tlsFrontTestServerName, port, lifetime, at, publisher.sign)
	}
	expireTimeOf := func(link string) (string, time.Time) {
		t.Helper()
		parsed, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := base64.RawURLEncoding.DecodeString(parsed.Query().Get(tlsLinkQueryParameter))
		if err != nil {
			t.Fatal(err)
		}
		signed, token := &bridge.Signed{}, &protocol.TlsLinkToken{}
		if err := errors.Join(proto.Unmarshal(encoded, signed), proto.Unmarshal(signed.GetBody(), token)); err != nil {
			t.Fatal(err)
		}
		return parsed.Host, time.UnixMilli(int64(token.GetExpireTimeMillis()))
	}
	activated := sha256.Sum256([]byte("a grant an approval activated"))
	for _, c := range []struct {
		grantId []byte
		expires time.Time
		want    time.Time
	}{
		{grantId: NewId().Bytes(), expires: now.Add(48 * time.Hour), want: now.Add(48 * time.Hour)},
		{grantId: activated[:], expires: now.Add(48 * time.Hour), want: now.Add(48 * time.Hour)},
		{grantId: activated[:], want: now.Add(lifetime)},
	} {
		func() {
			policy.stateLock.Lock()
			defer policy.stateLock.Unlock()
			grant.GrantIds, grant.Expires = [][]byte{c.grantId}, c.expires
		}()
		link, err := guestLink(443, now)
		if err != nil {
			t.Fatalf("a grant id of %d bytes: %v", len(c.grantId), err)
		}
		if host, expireTime := expireTimeOf(link); host != tlsFrontTestServerName || expireTime.UnixMilli() != c.want.UnixMilli() {
			t.Errorf("a grant id of %d bytes: the link is at %q until %s", len(c.grantId), host, expireTime)
		}
		if response := tlsLinkTestOpen(t, fixture.httpClient(tlsAlpnHttp11), link); response.StatusCode != http.StatusFound {
			t.Errorf("a grant id of %d bytes: the front answered its link %d", len(c.grantId), response.StatusCode)
		}
	}
	link, err := guestLink(8443, now)
	if err != nil {
		t.Fatal(err)
	}
	if host, _ := expireTimeOf(link); host != tlsFrontTestServerName+":8443" {
		t.Errorf("on 8443 the link is at %q", host)
	}
	func() {
		policy.stateLock.Lock()
		defer policy.stateLock.Unlock()
		grant.Expires = now.Add(time.Hour)
	}()
	if link, err := guestLink(443, now.Add(time.Hour)); !errors.Is(err, ErrTlsLinkToken) || link != "" {
		t.Errorf("a grant that ended signed %q (%v)", link, err)
	}
	policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	if link, err := guestLink(443, now); !errors.Is(err, ErrTlsLinkToken) || link != "" {
		t.Errorf("a members publish signed %q (%v)", link, err)
	}
}

// Navigates with the exact set of cookies supplied by the caller.
func tlsLinkTestVisitParts(t *testing.T, client *http.Client, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	request := tlsFrontTestNavigation(t, http.MethodGet, "/shared")
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response, _ := tlsFrontTestDo(t, client, request)
	return response
}

// Sends even malformed tokens in the same parts as a browser, so each refusal checks the token.
func tlsLinkTestVisit(t *testing.T, client *http.Client, value string) *http.Response {
	t.Helper()
	parts := DefaultTlsFrontSettings().linkCookies()
	var cookies []*http.Cookie
	for len(value) != 0 {
		size := min(len(value), parts.partByteCount)
		cookies = append(cookies, parts.cookie(len(cookies), value[:size], 0))
		value = value[size:]
	}
	return tlsLinkTestVisitParts(t, client, cookies...)
}

// QD-134's trade: the link's token becomes __Host-ur-link holding the same token, 12 h or the token's expiry, then a
// 302 to / with no referrer; the cookie then reaches the service, which never sees the cookie or the token.
func TestTlsLinkTradesATokenForACookie(t *testing.T) {
	fixture, publisher, grant := newTlsLinkFixture(t)
	client := fixture.httpClient(tlsAlpnHttp11)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	signed := publisher.token(t, grant.GrantIds[0], tlsFrontTestServerName, fixture.clock.Now().Add(24*time.Hour))
	link := TlsLinkUrl(tlsFrontTestServerName, signed)
	if want := "https://" + tlsFrontTestServerName + "/.well-known/ur/link?t=" + base64.RawURLEncoding.EncodeToString(signed); link != want {
		t.Fatalf("url %q", link)
	}
	response := tlsLinkTestOpen(t, client, link)
	if response.StatusCode != http.StatusFound || response.Header.Get("Location") != "/" || response.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("trade: %d to %q", response.StatusCode, response.Header.Get("Location"))
	}
	parts := response.Cookies()
	if len(parts) != 2 {
		t.Fatalf("guest token in %d cookies", len(parts))
	}
	for index, line := range response.Header.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(line)
		if err != nil {
			t.Fatal(err)
		}
		if len(line) > 4096 || cookie.Name != []string{"__Host-ur-link", "__Host-ur-link-1"}[index] ||
			!cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != "/" ||
			cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != int((12*time.Hour)/time.Second) {
			t.Fatalf("cookie part %d, %d bytes, wrong size or attributes", index, len(line))
		}
	}
	if parts[0].Value+parts[1].Value != base64.RawURLEncoding.EncodeToString(signed) {
		t.Fatal("the cookies did not keep the exact signed token")
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Fatalf("%d dials during the trade", dials)
	}
	// The jar alone carries the response's cookies into the redirected request.
	if response, _ := tlsFrontTestDo(t, client, tlsFrontTestNavigation(t, http.MethodGet, "/")); response.StatusCode != http.StatusOK {
		t.Fatalf("with the cookie: %d", response.StatusCode)
	}
	if request := fixture.backend.nextRequest(t); 0 < len(request.header.Values("Cookie")) {
		t.Errorf("the backend saw %q", request.header.Values("Cookie"))
	}

	// a token ending within 12 h caps the cookie
	shortLived := publisher.token(t, grant.GrantIds[0], tlsFrontTestServerName, fixture.clock.Now().Add(90*time.Minute))
	short := tlsLinkTestOpen(t, client, TlsLinkUrl(tlsFrontTestServerName, shortLived)).Cookies()
	if len(short) != len(parts) {
		t.Fatalf("short token in %d cookies", len(short))
	}
	for index, part := range short {
		if part.MaxAge != int((90*time.Minute)/time.Second) {
			t.Errorf("short token cookie %d lasts %d seconds", index, part.MaxAge)
		}
	}
}

// Only the verified token passes, independent of cookie header order. Mixing two valid
// links, omitting either part or duplicating one cannot reach the backend.
func TestTlsLinkChecksTheJoinedCookieOnEveryRequest(t *testing.T) {
	fixture, publisher, grant := newTlsLinkFixture(t)
	client := fixture.httpClient(tlsAlpnHttp11)
	open := func() []*http.Cookie {
		signed := publisher.token(t, grant.GrantIds[0], tlsFrontTestServerName, fixture.clock.Now().Add(time.Hour))
		cookies := tlsLinkTestOpen(t, client, TlsLinkUrl(tlsFrontTestServerName, signed)).Cookies()
		if len(cookies) != 2 {
			t.Fatalf("guest token in %d cookies", len(cookies))
		}
		return cookies
	}
	first, second := open(), open()
	for name, cookies := range map[string][]*http.Cookie{
		"first alone": first[:1],
		"last alone":  first[1:],
		"mixed":       {first[0], second[1]},
		"duplicate":   {first[0], first[1], second[1]},
	} {
		if response := tlsLinkTestVisitParts(t, client, cookies...); response.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d", name, response.StatusCode)
		}
	}
	request := tlsFrontTestNavigation(t, http.MethodGet, "/shared")
	request.Header.Set(tlsHttpHeaderFetchSite, "cross-site")
	request.Header.Set(tlsHttpHeaderFetchMode, "cors")
	for _, cookie := range first {
		request.AddCookie(cookie)
	}
	if response, _ := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site fetch: status %d", response.StatusCode)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Fatalf("backend dialed %d times before a valid request", dials)
	}
	if response := tlsLinkTestVisitParts(t, client, first[1], first[0]); response.StatusCode != http.StatusOK {
		t.Fatalf("reversed cookies: status %d", response.StatusCode)
	}
	fixture.backend.nextRequest(t)
}

// QD-134: a link is reusable until its grant ends, so it trades again and again; a revoked grant, the grant's own
// expiry or the token's ends every link of it at the next request, the cookie with it.
func TestTlsLinkTokenLastsAsLongAsItsGrant(t *testing.T) {
	fixture, publisher, grant := newTlsLinkFixture(t)
	client := fixture.httpClient(tlsAlpnHttp11)
	signed := publisher.token(t, grant.GrantIds[0], tlsFrontTestServerName, fixture.clock.Now().Add(24*time.Hour))
	link := TlsLinkUrl(tlsFrontTestServerName, signed)
	for i := 0; i < 3; i += 1 {
		if response := tlsLinkTestOpen(t, client, link); response.StatusCode != http.StatusFound {
			t.Fatalf("use %d: %d", i, response.StatusCode)
		}
	}
	value := base64.RawURLEncoding.EncodeToString(signed)
	fixture.clock.advance(24 * time.Hour)
	if response := tlsLinkTestVisit(t, client, value); response.StatusCode != http.StatusForbidden {
		t.Errorf("past the token's expiry: %d", response.StatusCode)
	}
	if response := tlsLinkTestOpen(t, client, link); response.StatusCode != http.StatusForbidden {
		t.Errorf("an expired link traded: %d", response.StatusCode)
	}
	fresh := publisher.token(t, grant.GrantIds[0], tlsFrontTestServerName, fixture.clock.Now().Add(12*time.Hour))
	if response := tlsLinkTestVisit(t, client, base64.RawURLEncoding.EncodeToString(fresh)); response.StatusCode != http.StatusOK {
		t.Fatalf("a fresh link: %d", response.StatusCode)
	}
	fixture.backend.nextRequest(t)
	// GrantRevoke: the endpoint's evaluation no longer holds the grant
	fixture.policy.stateLock.Lock()
	fixture.policy.grant = nil
	fixture.policy.stateLock.Unlock()
	if response := tlsLinkTestVisit(t, client, base64.RawURLEncoding.EncodeToString(fresh)); response.StatusCode != http.StatusForbidden {
		t.Errorf("after the grant went: %d", response.StatusCode)
	}
	if dials, _ := fixture.backend.counts(); dials != 1 {
		t.Errorf("%d dials", dials)
	}
}

// A token verifies only when every one of QD-134's checks holds: signer, signature, grant, host and expiry.
func TestTlsLinkRefusesBadTokens(t *testing.T) {
	fixture, publisher, grant := newTlsLinkFixture(t)
	client := fixture.httpClient(tlsAlpnHttp11)
	now := fixture.clock.Now()
	stranger := newTlsLinkTestPublisher(t)
	fixture.policy.identityKeys[stranger.sidecarId] = stranger.privateKey.PublicKey()
	unknown := newTlsLinkTestPublisher(t)
	tampered := publisher.token(t, grant.GrantIds[0], tlsFrontTestServerName, now.Add(time.Hour))
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(tampered, signed); err != nil {
		t.Fatal(err)
	}
	signed.Body[len(signed.Body)-1] ^= 1
	tamperedBytes, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	attestationType := &bridge.Signed{}
	proto.Unmarshal(publisher.token(t, grant.GrantIds[0], tlsFrontTestServerName, now.Add(time.Hour)), attestationType)
	attestationType.Type = uint32(bridge.SignedType_SIGNED_TLS_KEY_ATTESTATION)
	attestationTypeBytes, _ := proto.Marshal(attestationType)
	for _, c := range []struct {
		name   string
		signed []byte
	}{
		{name: "another host", signed: publisher.token(t, grant.GrantIds[0], tlsFrontTestOtherName, now.Add(time.Hour))},
		{name: "another grant", signed: publisher.token(t, NewId().Bytes(), tlsFrontTestServerName, now.Add(time.Hour))},
		{name: "past the grant's expiry", signed: publisher.token(t, grant.GrantIds[0], tlsFrontTestServerName, now.Add(72*time.Hour))},
		{name: "a signer holding no grant", signed: stranger.token(t, grant.GrantIds[0], tlsFrontTestServerName, now.Add(time.Hour))},
		{name: "a signer this config does not hold", signed: unknown.token(t, grant.GrantIds[0], tlsFrontTestServerName, now.Add(time.Hour))},
		{name: "a changed body", signed: tamperedBytes},
		{name: "another statement's type", signed: attestationTypeBytes},
		{name: "not a Signed", signed: []byte("synthetic")},
	} {
		if response := tlsLinkTestOpen(t, client, TlsLinkUrl(tlsFrontTestServerName, c.signed)); response.StatusCode != http.StatusForbidden ||
			tlsEdgeTestCookie(response, tlsLinkCookieName) != nil {
			t.Errorf("%s: %d", c.name, response.StatusCode)
		}
		if response := tlsLinkTestVisit(t, client, base64.RawURLEncoding.EncodeToString(c.signed)); response.StatusCode != http.StatusForbidden {
			t.Errorf("%s as a cookie: %d", c.name, response.StatusCode)
		}
	}
	if response := tlsLinkTestOpen(t, client, "https://"+tlsFrontTestServerName+tlsLinkPath); response.StatusCode != http.StatusForbidden {
		t.Errorf("no token: %d", response.StatusCode)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Errorf("%d dials", dials)
	}
}

// The link path is the front's under a link grant alone: elsewhere it is 404, and it takes GET and HEAD only.
func TestTlsLinkPathOnlyUnderLink(t *testing.T) {
	fixture := newTlsFrontFixture(t, nil)
	client := fixture.httpClient(tlsAlpnHttp11)
	if response := tlsLinkTestOpen(t, client, "https://"+tlsFrontTestServerName+tlsLinkPath+"?t=x"); response.StatusCode != http.StatusNotFound {
		t.Errorf("under public: %d", response.StatusCode)
	}
	linkFixture, _, _ := newTlsLinkFixture(t)
	request, err := http.NewRequest(http.MethodPost, "https://"+tlsFrontTestServerName+tlsLinkPath+"?t=x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if response, _ := tlsFrontTestDo(t, linkFixture.httpClient(tlsAlpnHttp11), request); response.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("a POST: %d", response.StatusCode)
	}
}

// The identity key signs a link token under tls-link alone, and a token's fields are checked before it is made.
func TestTlsLinkTokenSigning(t *testing.T) {
	if purpose, ok := sidecarIdentitySignedPurpose(bridge.SignedType_SIGNED_TLS_LINK); !ok || purpose != TlsLinkPurpose {
		t.Errorf("Sign's table: %q %t", purpose, ok)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		grantId []byte
		host    string
	}{
		{grantId: []byte{1}, host: tlsFrontTestServerName},
		{grantId: NewId().Bytes(), host: "Not A Host"},
	} {
		if _, err := NewTlsLinkToken(c.grantId, c.host, now); err == nil {
			t.Errorf("%x %q made a token", c.grantId, c.host)
		}
	}
	first, err := NewTlsLinkToken(NewId().Bytes(), tlsFrontTestServerName, now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewTlsLinkToken(first.GetGrantId(), tlsFrontTestServerName, now)
	if err != nil {
		t.Fatal(err)
	}
	if string(first.GetNonce()) == string(second.GetNonce()) || len(first.GetNonce()) != tlsLinkNonceByteCount {
		t.Error("two links of one grant alike")
	}
	publisher := newTlsLinkTestPublisher(t)
	wrongType := func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
		signed, err := publisher.sign(purpose, signedType, body, agentId)
		signed.Type = uint32(bridge.SignedType_SIGNED_TLS_KEY_ATTESTATION)
		return signed, err
	}
	if _, err := SignTlsLinkToken(first, wrongType); err == nil {
		t.Error("a sign answering another statement passed")
	}
}

// The token limit applies to the entire encoded value, independently of the width of each cookie.
func TestTlsLinkCookiePartsRespectBothSettings(t *testing.T) {
	settings := DefaultTlsFrontSettings()
	for _, size := range []int{settings.CookiePartByteCount + 1, settings.CookiePartByteCount - 1, 1, 0, -1} {
		settings.CookiePartByteCount = size
		if settings.validate() == nil {
			t.Errorf("accepted a %d-byte part", size)
		}
	}
	settings = DefaultTlsFrontSettings()
	settings.LinkTokenMaxByteCount = 3000
	if err := settings.validate(); err != nil {
		t.Fatal(err)
	}
	parts := settings.linkCookies()
	value := base64.RawURLEncoding.EncodeToString(make([]byte, settings.LinkTokenMaxByteCount))
	recorder := httptest.NewRecorder()
	parts.set(recorder, httptest.NewRequest(http.MethodGet, "/", nil), value, 60)
	cookies := recorder.Result().Cookies()
	if len(cookies) != 2 {
		t.Fatalf("token in %d cookies", len(cookies))
	}
	read := func() string {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		return parts.value(request)
	}
	if read() != value {
		t.Fatal("lost a token at its setting")
	}
	cookies[1].Value += "x"
	if read() != "" {
		t.Error("accepted a joined value past its setting")
	}
	cookies[1].Value = cookies[1].Value[:len(cookies[1].Value)-1]
	cookies[0].Value += "x"
	if read() != "" {
		t.Error("accepted an oversized first part")
	}
}
