//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One raw HTTP/1.1 request over a fresh visitor connection, and the front's answer.
func (self *tlsFrontFixture) rawRequest(request string) *http.Response {
	self.t.Helper()
	conn, err := self.dialTls(tlsFrontTestClientConfig(tlsAlpnHttp11), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := io.WriteString(conn, request); err != nil {
		self.t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	io.ReadAll(response.Body)
	response.Body.Close()
	return response
}

// §22.5's 421 (RFC 9113 §9.1.1): a Host, an :authority or an absolute-form target for another host is answered 421 and
// reaches nothing, the network's other hosts included; the SNI's own, port and case aside, passes.
func TestTlsHttpAnswers421ForAnotherHost(t *testing.T) {
	fixture := newTlsFrontFixture(t, nil)
	misdirected := []string{
		"GET / HTTP/1.1\r\nHost: " + tlsFrontTestOtherName + "\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: " + tlsFrontTestOtherName + ":443\r\n\r\n",
		"GET https://" + tlsFrontTestOtherName + "/ HTTP/1.1\r\nHost: " + tlsFrontTestServerName + "\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n",
	}
	for _, request := range misdirected {
		if response := fixture.rawRequest(request); response.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("%q: %d", request, response.StatusCode)
		}
	}
	// h2's :authority
	client := fixture.httpClient(tlsAlpnH2)
	request := tlsFrontTestNavigation(t, http.MethodGet, "/")
	request.Host = tlsFrontTestOtherName
	if response, _ := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusMisdirectedRequest || response.ProtoMajor != 2 {
		t.Errorf(":authority: %d over HTTP/%d", response.StatusCode, response.ProtoMajor)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Fatalf("%d dials for misdirected requests", dials)
	}
	matching := []string{
		"GET / HTTP/1.1\r\nHost: " + tlsFrontTestServerName + "\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: " + tlsFrontTestServerName + ":443\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: " + tlsFrontTestServerName + ":8443\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: " + strings.ToUpper(tlsFrontTestServerName) + "\r\n\r\n",
		"GET https://" + tlsFrontTestServerName + "/ HTTP/1.1\r\nHost: " + tlsFrontTestServerName + "\r\n\r\n",
	}
	for _, request := range matching {
		if response := fixture.rawRequest(request); response.StatusCode != http.StatusOK {
			t.Errorf("%q: %d", request, response.StatusCode)
		}
		fixture.backend.nextRequest(t)
	}
}

// §13.7's HTTP/3 row: the service's Alt-Svc loses its h3 entries, drafts included, and keeps the rest in order.
func TestTlsHttpStripsAltSvcH3(t *testing.T) {
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.backend.answerHeader.Add("Alt-Svc", `h3=":443"; ma=86400, h3-29=":443"; ma=86400, h2="alt.example:443"; ma=60`)
		fixture.backend.answerHeader.Add("Alt-Svc", `h3=":8443"`)
	})
	response, _ := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), tlsFrontTestNavigation(t, http.MethodGet, "/"))
	if values := response.Header.Values("Alt-Svc"); !slices.Equal(values, []string{`h2="alt.example:443"; ma=60`}) {
		t.Errorf("Alt-Svc %q", values)
	}
	header := http.Header{}
	header.Add("Alt-Svc", `h3=":443", H3-34=":443"`)
	tlsHttpStripAltSvcH3(header)
	if _, ok := header["Alt-Svc"]; ok {
		t.Errorf("an all-h3 Alt-Svc kept %q", header.Values("Alt-Svc"))
	}
	header.Set("Alt-Svc", "clear")
	tlsHttpStripAltSvcH3(header)
	if header.Get("Alt-Svc") != "clear" {
		t.Errorf("clear became %q", header.Get("Alt-Svc"))
	}
	if got := tlsHttpSplitAltSvc(`h2="a,b:443"; ma=1, h3=":443"`); !slices.Equal(got, []string{`h2="a,b:443"; ma=1`, `h3=":443"`}) {
		t.Errorf("split %q", got)
	}
}

// The front's own cookies never reach the service, every other cookie does, and the service can neither set nor
// clear one of the front's.
func TestTlsHttpFrontCookiesNeverReachTheBackend(t *testing.T) {
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.backend.answerHeader.Add("Set-Cookie", "__Host-ur-session=forged; Path=/; Secure")
		fixture.backend.answerHeader.Add("Set-Cookie", "__HOST-UR-link=forged; Path=/; Secure")
		fixture.backend.answerHeader.Add("Set-Cookie", "theme=dark; Path=/")
	})
	request := tlsFrontTestNavigation(t, http.MethodGet, "/")
	request.Header.Add("Cookie", "__Host-ur-session=sealed; theme=light; __Host-ur-pre=pending")
	request.Header.Add("Cookie", "__Host-ur-link=token; __host-ur-notice=1")
	response, _ := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), request)
	backendRequest := fixture.backend.nextRequest(t)
	if cookies := backendRequest.header.Values("Cookie"); !slices.Equal(cookies, []string{"theme=light"}) {
		t.Errorf("the backend saw cookies %q", cookies)
	}
	if setCookies := response.Header.Values("Set-Cookie"); !slices.Equal(setCookies, []string{"theme=dark; Path=/"}) {
		t.Errorf("the visitor got %q", setCookies)
	}
	header := http.Header{}
	header.Set("Cookie", "__Host-ur-session=x")
	tlsHttpStripFrontCookies(header)
	if _, ok := header["Cookie"]; ok {
		t.Error("an empty Cookie header was kept")
	}
}

// §13.7's visitor address and identity rows: no visitor address by default and no client-sent Forwarded or
// X-Forwarded- header either way, X-Forwarded-Proto https and X-Forwarded-Host the SNI the front's own (owner decision
// 811); with the option on, Forwarded carries the edge's visitor address.
func TestTlsHttpForwardedOnlyOnRequest(t *testing.T) {
	for _, forwarded := range []bool{false, true} {
		fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
			fixture.target.Forwarded = forwarded
		})
		request := tlsFrontTestNavigation(t, http.MethodGet, "/")
		request.Header.Set("Forwarded", `for="198.51.100.66"`)
		request.Header.Set("X-Forwarded-For", "198.51.100.66")
		request.Header.Set("X-Forwarded-Host", "spoofed.example")
		request.Header.Set("X-Forwarded-Proto", "http")
		request.Header.Set("X-Forwarded-Port", "80")
		request.Header.Set("X-Forwarded-Prefix", "/spoofed")
		// the same names to a service behind CGI or WSGI, HTTP_X_FORWARDED_HOST and the rest
		request.Header["X_Forwarded_Host"] = []string{"spoofed.example"}
		request.Header["x_forwarded-proto"] = []string{"http"}
		request.Header["X-Forwarded_For"] = []string{"198.51.100.66"}
		request.Header["X_Forwarder_Name"] = []string{"kept"}
		tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), request)
		header := fixture.backend.nextRequest(t).header
		underscored := []string{}
		for name := range header {
			if strings.Contains(name, "_") {
				underscored = append(underscored, strings.ToLower(name))
			}
		}
		if !slices.Equal(underscored, []string{"x_forwarder_name"}) {
			t.Errorf("forwarded %t: headers with an underscore %q, want the visitor's own alone", forwarded, underscored)
		}
		for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Port", "X-Forwarded-Prefix"} {
			if values := header.Values(name); 0 < len(values) {
				t.Errorf("forwarded %t: %s %q", forwarded, name, values)
			}
		}
		if values := header.Values("X-Forwarded-Proto"); !slices.Equal(values, []string{"https"}) {
			t.Errorf("forwarded %t: X-Forwarded-Proto %q", forwarded, values)
		}
		if values := header.Values("X-Forwarded-Host"); !slices.Equal(values, []string{tlsFrontTestServerName}) {
			t.Errorf("forwarded %t: X-Forwarded-Host %q", forwarded, values)
		}
		want := []string{}
		if forwarded {
			want = []string{`for="[2001:db8::7]:40000";proto=https;host=` + tlsFrontTestServerName}
		}
		if values := header.Values("Forwarded"); !slices.Equal(values, want) && !(len(values) == 0 && len(want) == 0) {
			t.Errorf("forwarded %t: Forwarded %q", forwarded, values)
		}
	}
}

// --proxy-protocol's PROXY v2 option on http: each target connection begins with the visitor's header.
func TestTlsHttpSendsProxyV2OnRequest(t *testing.T) {
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.target.ProxyProtocol = true
		fixture.backend = newTlsFrontTestBackend(false)
	})
	conn, err := fixture.dialTls(tlsFrontTestClientConfig(tlsAlpnHttp11), nil)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+tlsFrontTestServerName+"\r\n\r\n")
	first := <-fixture.backend.firstReads
	// the header goes in a write of its own, ahead of the request's first byte
	if header := tlsProxyV2Header(tlsFrontTestVisitor(), 443); string(first) != string(header) {
		t.Errorf("the backend read %q first", first)
	}
}

// /.well-known/ur/ is the front's in every spelling the service could take for it, and no request under it reaches
// the service.
func TestTlsHttpWellKnownNeverReachesTheService(t *testing.T) {
	fixture := newTlsFrontFixture(t, nil)
	for _, path := range []string{"/.well-known/ur", "/.well-known/ur/", "/.well-known/ur/other", "/x/../.well-known/ur/callback",
		"/./.well-known/ur/link", "/.well-known/ur/callback?code=c&state=s"} {
		response := fixture.rawRequest("GET " + path + " HTTP/1.1\r\nHost: " + tlsFrontTestServerName + "\r\n\r\n")
		if response.StatusCode == http.StatusOK {
			t.Errorf("%s: %d", path, response.StatusCode)
		}
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Errorf("%d dials", dials)
	}
	for _, path := range []string{"/.well-known/urx", "/.well-known/acme-challenge/x", "/well-known/ur/"} {
		if tlsHttpFrontPath(path) {
			t.Errorf("%s read as the front's", path)
		}
	}
}

// A WebSocket upgrade passes once its request passes the audience check, and the hijacked stream then carries bytes
// both ways.
func TestTlsHttpWebSocketPassesAfterTheCheck(t *testing.T) {
	fixture := newTlsFrontFixture(t, nil)
	conn, err := fixture.dialTls(tlsFrontTestClientConfig(tlsAlpnHttp11), nil)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "GET /socket HTTP/1.1\r\nHost: "+tlsFrontTestServerName+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-Fetch-Site: same-origin\r\n"+
		"Sec-Fetch-Mode: websocket\r\nSec-Fetch-Dest: websocket\r\n\r\n")
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v", err)
	}
	if fixture.backend.nextRequest(t).header.Get("Upgrade") != "websocket" {
		t.Error("the backend saw no upgrade")
	}
	io.WriteString(conn, "frame")
	echo := make([]byte, len("frame"))
	if _, err := io.ReadFull(reader, echo); err != nil || string(echo) != "frame" {
		t.Errorf("echo %q: %v", echo, err)
	}
}

// Under link, with no link cookie, a request is refused with 403 and reaches nothing.
func TestTlsHttpLinkWithoutItsCookieIsRefused(t *testing.T) {
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_LINK, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	})
	response, _ := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), tlsFrontTestNavigation(t, http.MethodGet, "/"))
	if response.StatusCode != http.StatusForbidden {
		t.Errorf("%d", response.StatusCode)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Errorf("%d dials", dials)
	}
}

// A request reaching the target transport without a pass is refused there, whatever else it carries (FI-11).
func TestTlsHttpTargetTransportNeedsAPass(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (tlsHttpTargetTransport{}).RoundTrip(request); err != errTlsFrontNoPass {
		t.Errorf("no pass: %v", err)
	}
	conn := &TlsFrontConn{}
	if _, err := conn.openTarget(request.Context(), nil); err != errTlsFrontNoPass {
		t.Errorf("open without a pass: %v", err)
	}
	if _, err := conn.openTarget(request.Context(), &tlsAudiencePass{conn: &TlsFrontConn{}}); err != errTlsFrontNoPass {
		t.Errorf("another connection's pass: %v", err)
	}
}

// §13.7's identity row (owner decision 811): on a sign-in audience's required and optional routes the visitor's own
// Authorization and every Ur- header, in any case and with underscores for dashes, are stripped, a session's token going
// in Authorization's place, and an optional route without a session carries neither; on a public route, and on a public or link endpoint, they pass as
// sent; the front's cookies go on every route.
func TestTlsHttpStripsTheVisitorsCredentialsPerMode(t *testing.T) {
	userId := NewId()
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		grant := fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.OpenRoutes = true
		fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}, {Prefix: "/maybe", Mode: AclTlsRouteModeOptional},
			{Prefix: "/open", Mode: AclTlsRouteModePublic}}, nil)
	})
	session := fixture.sealAccountSession(t, userId, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)
	client := fixture.httpClient(tlsAlpnHttp11)
	send := func(path string, withSession bool) http.Header {
		request := tlsAudienceTestRequest(t, path, "", false)
		if withSession {
			request.Header.Add("Cookie", tlsSessionCookieName+"="+session+"; theme=dark")
		}
		request.Header.Set("Authorization", "Bearer visitor-own")
		request.Header["ur-x"] = []string{"1"}
		request.Header["UR-Y"] = []string{"2"}
		request.Header["Ur_Network"] = []string{"spoofed"}
		request.Header.Set("Ur-Network", "spoofed")
		request.Header.Set("Urgent", "kept")
		if response, _ := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusOK {
			t.Fatalf("%s, session %t: %d", path, withSession, response.StatusCode)
		}
		return fixture.backend.nextRequest(t).header
	}
	urHeaders := func(header http.Header) []string {
		names := []string{}
		for name := range header {
			if strings.HasPrefix(strings.ReplaceAll(strings.ToLower(name), "_", "-"), "ur-") {
				names = append(names, name)
			}
		}
		return names
	}
	for _, c := range []struct {
		path        string
		withSession bool
		token       bool
	}{{path: "/x", withSession: true, token: true}, {path: "/maybe", withSession: true, token: true}, {path: "/maybe", withSession: false}} {
		header := send(c.path, c.withSession)
		authorization := header.Values("Authorization")
		if c.token && (len(authorization) != 1 || tlsAudienceTestTokenClaims(t, authorization[0])["sub"] != userId.String()) {
			t.Errorf("%s, session %t: Authorization %q", c.path, c.withSession, authorization)
		}
		if !c.token && len(authorization) != 0 {
			t.Errorf("%s, session %t: Authorization %q", c.path, c.withSession, authorization)
		}
		if names := urHeaders(header); len(names) != 0 {
			t.Errorf("%s, session %t: Ur- headers %q", c.path, c.withSession, names)
		}
		if header.Get("Urgent") != "kept" || strings.Contains(strings.Join(header.Values("Cookie"), ";"), tlsFrontCookiePrefix) {
			t.Errorf("%s, session %t: Urgent %q, Cookie %q", c.path, c.withSession, header.Get("Urgent"), header.Values("Cookie"))
		}
	}
	header := send("/open/x", true)
	if header.Get("Authorization") != "Bearer visitor-own" || len(urHeaders(header)) != 4 {
		t.Errorf("a public route: Authorization %q, Ur- headers %q", header.Get("Authorization"), urHeaders(header))
	}
	if cookies := header.Values("Cookie"); !slices.Equal(cookies, []string{"theme=dark"}) {
		t.Errorf("a public route: Cookie %q", cookies)
	}

	// a public endpoint keeps its one rule: the visitor's headers as sent
	public := newTlsFrontFixture(t, nil)
	request := tlsAudienceTestRequest(t, "/", "", false)
	request.Header.Set("Authorization", "Bearer visitor-own")
	request.Header["ur-x"] = []string{"1"}
	tlsFrontTestDo(t, public.httpClient(tlsAlpnHttp11), request)
	if header := public.backend.nextRequest(t).header; header.Get("Authorization") != "Bearer visitor-own" || header.Get("Ur-X") != "1" {
		t.Errorf("a public endpoint: %q", header)
	}
}

// A service reads more than an underscore as the dash: PHP turns a dot in a header's name into an underscore, and an
// older CGI server every character but a letter or a digit, so a visitor's X.Forwarded.Host is HTTP_X_FORWARDED_HOST
// too, beside the front's own. No such spelling of an X-Forwarded- name reaches the service on any route, nor one of an
// Ur- name on a sign-in audience's optional route; a name that only resembles them does.
func TestTlsHttpStripsEverySpellingAServiceReadsAsOneName(t *testing.T) {
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		grant := fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.OpenRoutes = true
		fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}, {Prefix: "/maybe", Mode: AclTlsRouteModeOptional},
			{Prefix: "/open", Mode: AclTlsRouteModePublic}}, nil)
	})
	client := fixture.httpClient(tlsAlpnHttp11)
	for _, c := range []struct {
		path string
		want []string
	}{
		{path: "/maybe", want: []string{"urgent.note", "x.forwarder.name"}},
		{path: "/open/x", want: []string{"ur.network", "urgent.note", "ur~user", "x.forwarder.name"}},
	} {
		request := tlsAudienceTestRequest(t, c.path, "", false)
		for _, name := range []string{"X.Forwarded.Host", "x.forwarded-proto", "X-Forwarded.Port", "X~Forwarded!For", "Ur.Network", "ur~user",
			"Urgent.Note", "X.Forwarder.Name"} {
			request.Header[name] = []string{"visitor"}
		}
		if response, _ := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", c.path, response.StatusCode)
		}
		header := fixture.backend.nextRequest(t).header
		marked := []string{}
		for name := range header {
			if strings.ContainsAny(name, ".~!") {
				marked = append(marked, strings.ToLower(name))
			}
		}
		slices.Sort(marked)
		if !slices.Equal(marked, c.want) {
			t.Errorf("%s: the service got %q, want %q", c.path, marked, c.want)
		}
		if values := header.Values("X-Forwarded-Host"); !slices.Equal(values, []string{tlsFrontTestServerName}) {
			t.Errorf("%s: X-Forwarded-Host %q", c.path, values)
		}
	}
}

// §13.9's system publish with built-in routes (the seam for DESIGN-COMPUTE §29.11's share page): its component handler
// reads the signed-in visitor from the request's context, with no token and no Authorization header, on a required
// route; on a public route it reads none, though the visitor is signed in; and the visitor's own Authorization never
// reaches it on the required route.
func TestTlsHttpComponentHandlerSeesTheVisitor(t *testing.T) {
	userId, clientId := NewId(), NewId()
	type seen struct {
		visitor       *TlsVisitor
		authorization string
	}
	seenRequests := make(chan seen, 8)
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		grant := fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.OpenRoutes = true
		fixture.target = &TlsFrontTarget{
			Name:          tlsSystemPublishName,
			ServerNames:   []string{tlsFrontTestServerName},
			SystemPublish: true,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seenRequests <- seen{visitor: TlsVisitorOf(r.Context()), authorization: r.Header.Get("Authorization")}
				io.WriteString(w, "component")
			}),
			Routes: []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}, {Prefix: "/about", Mode: AclTlsRouteModePublic}},
		}
	})
	now := fixture.clock.Now()
	visitorNetworkId := NewId()
	session := fixture.sealSessionOf(t, &tlsSession{kind: tlsSessionKindAccount, userId: userId, networkId: visitorNetworkId, clientId: clientId,
		networkName: "visitor-network", audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, issueTime: now, expireTime: now.Add(time.Hour)})
	client := fixture.httpClient(tlsAlpnHttp11)
	request := tlsAudienceTestRequest(t, "/graph", session, false)
	request.Header.Set("Authorization", "Bearer visitor-own")
	if response, body := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusOK || body != "component" {
		t.Fatalf("/graph: %d %q", response.StatusCode, body)
	}
	got := <-seenRequests
	want := &TlsVisitor{UserId: userId, NetworkId: visitorNetworkId, NetworkName: "visitor-network", ClientId: clientId,
		Audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, Route: AclTlsRouteModeRequired}
	if got.visitor == nil || *got.visitor != *want || got.authorization != "" {
		t.Errorf("/graph: the handler saw %+v and Authorization %q", got.visitor, got.authorization)
	}
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/about", session, false)); response.StatusCode != http.StatusOK {
		t.Fatalf("/about: %d", response.StatusCode)
	}
	if got := <-seenRequests; got.visitor != nil {
		t.Errorf("/about: the handler saw %+v", got.visitor)
	}
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/graph", "", false)); response.StatusCode != http.StatusUnauthorized {
		t.Errorf("/graph with no session: %d", response.StatusCode)
	}
	if TlsVisitorOf(context.Background()) != nil {
		t.Error("a context with no pass carried a visitor")
	}
}
