//go:build !sidecar_http && !ios_extension

// §13.7's HTTP front (R-TLS-5, D-TLS-5, D-TLS-14, I-13, FS-34): one http.Server per endpoint over the front's
// handshaken tls.Conns, h2 or HTTP/1.1 as ALPN chose, and net/http/httputil's ReverseProxy to the local service. Each
// request, in order:
//
//	1  421 unless its Host, :authority and target are the SNI (tls_http_origin.go)
//	2  /.well-known/ur/ is the front's: the callback, members-device's device step, the link, the notice, the
//	   retired visitor JWKS (always 404) and the top-up page (tls_charge_bind.go), the last two reserved on
//	   every route and audience; anything else under it is 404, and none of it reaches the service
//	3  the audience check on the request's counted cookies (tls_audience.go): under a sign-in audience a required
//	   route without a session reaches edge login or 401 and nothing else, an optional route passes either way and a
//	   public one passes reading no session; a link without its cookie is refused; public passes
//	4  the one-time notice on a Community public endpoint, never on the system publish (tls_http_notice.go)
//	5  where the endpoint's visitors pay, the connection's charge bind at tlsedge for a request counted under a
//	   session (tls_charge_bind.go; owner decisions 812, 813): a request waits for its connection's bind; one of a
//	   session other than the one that bound the connection, or may have, answers 421; under required a bind that did
//	   not bind answers the top-up page, a sign-in again, 401 or 503 and reaches nothing; a protocol error resets the
//	   stream; a publish that changed during the wait has the request checked again from 3 on, once
//	6  a signed-in visitor's TlsVisitorToken, minted or reused, for a session on a required or optional route, its
//	   charge visitor on a connection its session bound; a token that cannot be minted answers 503 and reaches nothing
//	7  the proxy, under the check's pass: on every route the front's own __Host-ur- cookies are stripped, as are
//	   every client-sent Forwarded and X-Forwarded- header, and X-Forwarded-Proto: https and X-Forwarded-Host: <SNI>
//	   are set; on a sign-in audience's required and optional routes the visitor's own Authorization and every Ur-
//	   header, in any case, are stripped too, and a session's token goes as Authorization: Bearer, while a public
//	   route's and a link or public endpoint's requests keep those as sent (owner decision 811); a stripped prefix
//	   goes with an underscore, a dot or another mark in place of its dashes as well, since a CGI, WSGI or PHP
//	   service reads them as one name (HTTP_X_FORWARDED_HOST); the visitor's address goes only as the service asked,
//	   a Forwarded header or a PROXY v2 header on each target connection; the answer loses its Alt-Svc h3 entries,
//	   since the edge carries no QUIC (D-TLS-10), and any Set-Cookie for the front's cookies. On a system publish the
//	   target's component handler answers in place of the proxy, under the same pass, the request stripped alike and
//	   carrying no visitor address and no token: the handler reads the visitor from the request's context
//	   (TlsVisitorOf; TLS-M8-02)
//
// A WebSocket upgrade is a request like any other, so it passes only after the check, and the hijacked stream
// carries bytes only after the target answered it. A request that goes on, a WebSocket or a long answer, is checked
// again every AudienceRecheckInterval: once the same request would be refused, an invitation taken back, a route no
// longer public, a member removed, a link or sign-in ended, its connection resets. Each visitor connection has its own target transport, so target
// connections, their PROXY headers and passes never cross visitors. The first request must arrive within
// FirstRequestTimeout of the handshake; later ones within net/http's own RequestHeaderTimeout.
//
// net/http's logs go nowhere, and the front logs no URL, address, cookie or token (I-7, I-13). Safe for concurrent
// use.

package sidecar

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// PROXY protocol version 2 (https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt §2.2): its signature, the
// PROXY command at version 2, and the TCP families.
const (
	tlsProxyV2Signature           = "\r\n\r\n\x00\r\nQUIT\n"
	tlsProxyV2VersionCommandProxy = 0x21
	tlsProxyV2FamilyTcp4          = 0x11
	tlsProxyV2FamilyTcp6          = 0x21
)

// Everything under it is the front's (§13.7): the callback, the device step, the link, the notice, the JWKS, the
// top-up page.
const tlsHttpFrontPathRoot = "/.well-known/ur"

// The headers the front strips or sets on a request's way to the target (§13.7's identity and visitor address rows).
const (
	tlsHttpHeaderForwarded       = "Forwarded"
	tlsHttpHeaderForwardedPrefix = "X-Forwarded-"
	tlsHttpHeaderForwardedProto  = "X-Forwarded-Proto"
	tlsHttpHeaderForwardedHost   = "X-Forwarded-Host"
	tlsHttpHeaderAuthorization   = "Authorization"
	tlsHttpHeaderUrPrefix        = "Ur-"
	tlsHttpForwardedProtoHttps   = "https"
	tlsHttpBearerPrefix          = "Bearer "
)

// The ALPN-negotiated HTTP front of one endpoint.
type tlsHttpFront struct {
	front    *TlsFront
	server   *http.Server
	listener *tlsHttpListener
	proxy    *httputil.ReverseProxy
	notice   *tlsHttpNotice
	// each tls.Conn the server holds, to its TlsFrontConn
	tlsConns sync.Map
}

// The HTTP front, serving at once on its own listener. limits reads the network's tier for the notice.
func newTlsHttpFront(front *TlsFront, limits func(ctx context.Context) (*QuotaLimits, error)) *tlsHttpFront {
	self := &tlsHttpFront{
		front:    front,
		listener: newTlsHttpListener(),
		notice:   newTlsHttpNotice(front, limits),
	}
	self.proxy = &httputil.ReverseProxy{
		Rewrite:        self.rewrite,
		Transport:      tlsHttpTargetTransport{},
		ModifyResponse: self.modifyResponse,
		ErrorHandler:   self.proxyError,
		ErrorLog:       log.New(io.Discard, "", 0),
		// what the service sends goes on at once, streams and server-sent events among it
		FlushInterval: -1,
	}
	self.server = &http.Server{
		Handler:                      self,
		ReadHeaderTimeout:            front.settings.RequestHeaderTimeout,
		IdleTimeout:                  front.settings.IdleTimeout,
		MaxHeaderBytes:               front.settings.MaxHeaderByteCount,
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if conn, ok := self.tlsConns.Load(c); ok {
				return context.WithValue(ctx, tlsHttpConnKey{}, conn)
			}
			return ctx
		},
	}
	go self.server.Serve(self.listener)
	return self
}

// Carries a request's TlsFrontConn on its context.
type tlsHttpConnKey struct{}

// The connection a request came on, nil for none.
func tlsHttpConnOf(ctx context.Context) *TlsFrontConn {
	conn, _ := ctx.Value(tlsHttpConnKey{}).(*TlsFrontConn)
	return conn
}

// Hands conn to the server and waits for its stream to end, which bounds its visitor's slot. The first request must
// come within FirstRequestTimeout, or the stream resets with RST_PEER_TIMEOUT.
func (self *tlsHttpFront) serve(conn *TlsFrontConn) {
	stop := self.front.clock.AfterFunc(self.front.settings.FirstRequestTimeout, func() {
		if !conn.requestSeen.Load() {
			conn.reset(protocol.StreamResetCode_RST_PEER_TIMEOUT)
		}
	})
	defer stop()
	self.tlsConns.Store(conn.tlsConn, conn)
	defer self.tlsConns.Delete(conn.tlsConn)
	select {
	case self.listener.conns <- conn.tlsConn:
	case <-self.listener.closed:
		return
	case <-conn.done():
		return
	}
	<-conn.done()
}

// Closes the server and every connection it holds.
func (self *tlsHttpFront) close() {
	self.listener.Close()
	self.server.Close()
}

// One request: see the file header.
func (self *tlsHttpFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn := tlsHttpConnOf(r.Context())
	if conn == nil {
		tlsHttpAnswer(w, http.StatusInternalServerError)
		return
	}
	conn.requestSeen.Store(true)
	if !tlsHttpHostMatches(r, conn.ServerName()) {
		tlsHttpAnswer(w, http.StatusMisdirectedRequest)
		return
	}
	view := newTlsHttpSessionView(r, conn.ServerName(), self.front.settings)
	if tlsHttpFrontPath(r.URL.Path) {
		self.serveFrontPath(w, r, conn, view)
		return
	}
	self.serveChecked(w, r, conn, view, true)
}

// A request for the target, past the front's own paths. mayRecheck is whether a publish that changed while the request
// waited on its connection's bind has the request checked once more.
func (self *tlsHttpFront) serveChecked(w http.ResponseWriter, r *http.Request, conn *TlsFrontConn, view *tlsHttpSessionView, mayRecheck bool) {
	verdict := self.front.audience.checkHttp(r, conn, view)
	authority := tlsVisitorGrant(verdict.grant, self.front.clock.Now())
	self.front.tokens.reconcile(authority, nil, false)
	switch verdict.outcome {
	case tlsAudiencePassed:
	case tlsAudienceLogin:
		self.front.login.start(w, r, conn, verdict.grant, false)
		return
	case tlsAudienceUnauthorized:
		tlsHttpAnswer(w, http.StatusUnauthorized)
		return
	default:
		tlsHttpAnswer(w, http.StatusForbidden)
		return
	}
	if self.notice.required(r, verdict.grant, view) {
		self.notice.serve(w, r)
		return
	}
	charge := self.front.charges.decide(r.Context(), conn, verdict.pass, verdict.grant, view)
	if mayRecheck && charge.outcome != tlsChargeProtocolError && r.Context().Err() == nil && self.refiled(verdict, authority) {
		// its publisher changed who enters or who pays meanwhile, so it is answered as the publish stands now: once
		// visitors pay nothing it passes with the site paying (tls_charge_bind.go's Off cutover, QD-1868)
		self.serveChecked(w, r, conn, view, false)
		return
	}
	switch charge.outcome {
	case tlsChargePass:
	case tlsChargeVisitor:
		verdict.pass.charged = true
	case tlsChargeMisdirected:
		// another session pays for this connection, or may, so the browser takes a new one: Connection: close ends
		// HTTP/1.1's keep-alive, whose browsers do not retry a 421, and net/http's h2 server sends GOAWAY for it once
		// the streams in flight are answered
		w.Header().Set("Connection", "close")
		tlsHttpAnswer(w, http.StatusMisdirectedRequest)
		return
	case tlsChargeSignIn:
		self.front.login.start(w, r, conn, verdict.grant, false)
		return
	case tlsChargeSignInConsent:
		self.front.login.start(w, r, conn, verdict.grant, true)
		return
	case tlsChargeUnauthorized:
		tlsHttpAnswer(w, http.StatusUnauthorized)
		return
	case tlsChargeTopUp:
		self.front.charges.serveTopUp(w, r, http.StatusPaymentRequired, tlsEdgeLoginReturnPath(r, self.front.settings.ReturnPathMaxByteCount))
		return
	case tlsChargeProtocolError:
		// §6.11: an edge's result no sender sets resets the stream it concerns, and nothing is answered on it
		conn.reset(protocol.StreamResetCode_RST_PROTOCOL)
		return
	default:
		self.front.charges.answerUnavailable(w, charge.retryAfter)
		return
	}
	handler := self.front.target.Handler
	if handler == nil && verdict.pass.session != nil {
		now := self.front.clock.Now()
		origin := tlsEdgeLoginOrigin(conn)
		if authority == (tlsVisitorAuthority{}) || self.front.visitorAuthority(origin, now) != authority {
			tlsHttpAnswer(w, http.StatusServiceUnavailable)
			return
		}
		token, err := self.front.tokens.token(origin, verdict.pass.session, verdict.pass.route, verdict.pass.charged, now, authority)
		if err != nil {
			tlsHttpAnswer(w, http.StatusServiceUnavailable)
			return
		}
		verdict.pass.token = token
	}
	// what goes on, a WebSocket or a long answer, ends once the rules no longer let its visitor in
	defer conn.recheck(func() bool {
		return self.front.audience.stillPasses(r, conn, view, verdict.pass)
	})()
	passed := r.WithContext(context.WithValue(r.Context(), tlsAudiencePassKey{}, verdict.pass))
	if handler != nil {
		self.serveHandler(w, passed, handler)
		return
	}
	self.proxy.ServeHTTP(w, passed)
}

// Whether the publish a signed-in visitor's request was checked under, authority, has another in its place. One that
// ended has none, and the request is refused as it stands.
func (self *tlsHttpFront) refiled(verdict *tlsAudienceVerdict, authority tlsVisitorAuthority) bool {
	if verdict.pass == nil || verdict.pass.session == nil || authority == (tlsVisitorAuthority{}) {
		return false
	}
	now := self.front.clock.Now()
	current := tlsVisitorGrant(self.front.audience.grant(protocol.AclAppMode_ACL_APP_MODE_HTTP, now), now)
	return current != (tlsVisitorAuthority{}) && current != authority
}

// What a request takes on its way to the target, the proxy's or a component handler's (the file header's step 7):
// the front's cookies and every client-sent Forwarded and X-Forwarded- header go, the front's own X-Forwarded-Proto and
// X-Forwarded-Host are set, and on a sign-in audience's required or optional route the visitor's Authorization and Ur-
// headers go too, a session's token going in Authorization's place.
func tlsHttpPrepareOutgoing(header http.Header, pass *tlsAudiencePass) {
	tlsHttpStripFrontCookies(header)
	stripCredentials := pass != nil && (pass.route == AclTlsRouteModeRequired || pass.route == AclTlsRouteModeOptional)
	for name := range header {
		switch {
		case strings.EqualFold(name, tlsHttpHeaderForwarded), tlsHttpHeaderPrefixed(name, tlsHttpHeaderForwardedPrefix):
			delete(header, name)
		case stripCredentials && (strings.EqualFold(name, tlsHttpHeaderAuthorization) || tlsHttpHeaderPrefixed(name, tlsHttpHeaderUrPrefix)):
			delete(header, name)
		}
	}
	header.Set(tlsHttpHeaderForwardedProto, tlsHttpForwardedProtoHttps)
	if pass != nil && pass.conn != nil {
		header.Set(tlsHttpHeaderForwardedHost, pass.conn.ServerName())
	}
	if stripCredentials && pass.token != "" {
		header.Set(tlsHttpHeaderAuthorization, tlsHttpBearerPrefix+pass.token)
	}
}

// Whether a header's name starts with prefix, in any case, as net/http leaves a name it did not canonicalize, and with
// any character but a letter or a digit for a dash: a service behind CGI or WSGI reads X_Forwarded_Host and
// X-Forwarded-Host as one variable, PHP reads X.Forwarded.Host as it too, and an older CGI server every such character,
// so the visitor's would stand beside or in place of the front's.
func tlsHttpHeaderPrefixed(name string, prefix string) bool {
	if len(name) < len(prefix) {
		return false
	}
	dashed := strings.Map(func(char rune) rune {
		if 'a' <= char && char <= 'z' || 'A' <= char && char <= 'Z' || '0' <= char && char <= '9' {
			return char
		}
		return '-'
	}, name[:len(prefix)])
	return strings.EqualFold(dashed, prefix)
}

// §13.9's system publish: the component answers the request the check passed, as the proxy would have forwarded it
// (tlsHttpPrepareOutgoing, with no token, since the handler reads the visitor from the context), and its answer loses
// Alt-Svc h3 and the front's cookies.
func (self *tlsHttpFront) serveHandler(w http.ResponseWriter, r *http.Request, handler http.Handler) {
	pass := tlsAudiencePassOf(r.Context())
	if pass == nil {
		// no request reaches a target without its pass (FI-11)
		tlsHttpAnswer(w, http.StatusForbidden)
		return
	}
	inner := r.Clone(r.Context())
	tlsHttpPrepareOutgoing(inner.Header, pass)
	handler.ServeHTTP(&tlsHttpHandlerWriter{ResponseWriter: w}, inner)
}

// What a component's answer goes through: its headers lose Alt-Svc h3 and the front's cookies as they are written.
type tlsHttpHandlerWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

// For http.ResponseController: a component whose answer goes on, as the assistants' tools' does, sends it as it comes.
func (self *tlsHttpHandlerWriter) Unwrap() http.ResponseWriter {
	return self.ResponseWriter
}

// See http.ResponseWriter.
func (self *tlsHttpHandlerWriter) WriteHeader(status int) {
	if !self.wroteHeader {
		self.wroteHeader = true
		tlsHttpStripAltSvcH3(self.Header())
		tlsHttpStripFrontSetCookies(self.Header())
	}
	self.ResponseWriter.WriteHeader(status)
}

// See http.ResponseWriter.
func (self *tlsHttpHandlerWriter) Write(b []byte) (int, error) {
	if !self.wroteHeader {
		self.WriteHeader(http.StatusOK)
	}
	return self.ResponseWriter.Write(b)
}

// The front's own paths.
func (self *tlsHttpFront) serveFrontPath(w http.ResponseWriter, r *http.Request, conn *TlsFrontConn, view *tlsHttpSessionView) {
	switch r.URL.Path {
	case tlsEdgeLoginCallbackPath:
		self.front.login.callback(w, r, conn, view)
	case tlsMembersDevicePath:
		self.front.device.serve(w, r, conn, view)
	case tlsLinkPath:
		self.serveLink(w, r, conn)
	case tlsNoticePath:
		self.notice.accept(w, r, view)
	case tlsVisitorTokenJwksPath:
		tlsHttpAnswer(w, http.StatusNotFound)
	case tlsTopUpPath:
		self.front.charges.topUp(w, r)
	default:
		tlsHttpAnswer(w, http.StatusNotFound)
	}
}

// What reaches the service: the request to the local address, its Host the visitor's, its headers as
// tlsHttpPrepareOutgoing leaves them, and the visitor's address only as Forwarded asks. Rewrite has already dropped
// the client-sent Forwarded, X-Forwarded-For, -Host and -Proto, and tlsHttpPrepareOutgoing drops every other
// X-Forwarded- header.
func (self *tlsHttpFront) rewrite(proxyRequest *httputil.ProxyRequest) {
	outgoing := proxyRequest.Out
	outgoing.URL.Scheme = "http"
	outgoing.URL.Host = self.front.target.LocalAddress
	outgoing.Host = proxyRequest.In.Host
	outgoing.Header.Del("Host")
	pass := tlsAudiencePassOf(proxyRequest.In.Context())
	tlsHttpPrepareOutgoing(outgoing.Header, pass)
	if self.front.target.Forwarded && pass != nil {
		outgoing.Header.Set(tlsHttpHeaderForwarded, tlsHttpForwarded(pass.conn.VisitorAddr(), pass.conn.ServerName()))
	}
}

// What reaches the visitor: no Alt-Svc h3 entry and none of the front's cookies.
func (self *tlsHttpFront) modifyResponse(response *http.Response) error {
	tlsHttpStripAltSvcH3(response.Header)
	tlsHttpStripFrontSetCookies(response.Header)
	return nil
}

// A target that failed or refused: 502, naming nothing, and the probe runs early.
func (self *tlsHttpFront) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	self.front.targetRefused()
	tlsHttpAnswer(w, http.StatusBadGateway)
}

// Every request's way to the target: refused without a pass, else the pass's connection's own transport, whose
// dials go through openTarget with the same pass (FI-11).
type tlsHttpTargetTransport struct{}

// See http.RoundTripper.
func (self tlsHttpTargetTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	pass := tlsAudiencePassOf(request.Context())
	if pass == nil || pass.conn == nil {
		return nil, errTlsFrontNoPass
	}
	return pass.conn.targetTransport().RoundTrip(request)
}

// RFC 7239's Forwarded for the visitor, by https, to serverName.
func tlsHttpForwarded(visitor netip.AddrPort, serverName string) string {
	return fmt.Sprintf("for=%q;proto=https;host=%s", visitor.String(), serverName)
}

// PROXY v2's header for a connection from source to the endpoint's port: the destination address is unspecified, as
// the front knows no lb address, in source's family.
func tlsProxyV2Header(source netip.AddrPort, destinationPort uint16) []byte {
	sourceAddr := source.Addr().Unmap()
	family := byte(tlsProxyV2FamilyTcp6)
	destinationAddr := netip.IPv6Unspecified()
	if sourceAddr.Is4() {
		family = tlsProxyV2FamilyTcp4
		destinationAddr = netip.IPv4Unspecified()
	}
	sourceBytes := sourceAddr.AsSlice()
	header := []byte(tlsProxyV2Signature)
	header = append(header, tlsProxyV2VersionCommandProxy, family)
	// both addresses, then both ports
	header = binary.BigEndian.AppendUint16(header, uint16(2*len(sourceBytes)+2*2))
	header = append(header, sourceBytes...)
	header = append(header, destinationAddr.AsSlice()...)
	header = binary.BigEndian.AppendUint16(header, source.Port())
	return binary.BigEndian.AppendUint16(header, destinationPort)
}

// Drops Alt-Svc's h3 entries, h3 and its drafts h3-<n>, from every Alt-Svc header, keeping the rest in order.
func tlsHttpStripAltSvcH3(header http.Header) {
	values := header.Values("Alt-Svc")
	if len(values) == 0 {
		return
	}
	keptAlternatives := []string{}
	for _, value := range values {
		for _, alternative := range tlsHttpSplitAltSvc(value) {
			protocolId, _, _ := strings.Cut(alternative, "=")
			protocolId = strings.ToLower(strings.TrimSpace(protocolId))
			if unescaped, err := url.PathUnescape(protocolId); err == nil {
				protocolId = unescaped
			}
			if protocolId == "h3" || strings.HasPrefix(protocolId, "h3-") {
				continue
			}
			keptAlternatives = append(keptAlternatives, alternative)
		}
	}
	header.Del("Alt-Svc")
	if 0 < len(keptAlternatives) {
		header.Set("Alt-Svc", strings.Join(keptAlternatives, ", "))
	}
}

// One Alt-Svc value's alternatives, split at commas outside quoted strings, each trimmed.
func tlsHttpSplitAltSvc(value string) []string {
	alternatives := []string{}
	quoted := false
	escaped := false
	start := 0
	for i := 0; i < len(value); i += 1 {
		switch {
		case escaped:
			escaped = false
		case quoted && value[i] == '\\':
			escaped = true
		case value[i] == '"':
			quoted = !quoted
		case !quoted && value[i] == ',':
			if alternative := strings.TrimSpace(value[start:i]); alternative != "" {
				alternatives = append(alternatives, alternative)
			}
			start = i + 1
		}
	}
	if alternative := strings.TrimSpace(value[start:]); alternative != "" {
		alternatives = append(alternatives, alternative)
	}
	return alternatives
}

// Whether a path is the front's own, under /.well-known/ur/, cleaned or not, so no spelling of it reaches the
// service.
func tlsHttpFrontPath(requestPath string) bool {
	for _, candidate := range []string{requestPath, path.Clean("/" + requestPath)} {
		if candidate == tlsHttpFrontPathRoot || strings.HasPrefix(candidate, tlsHttpFrontPathRoot+"/") {
			return true
		}
	}
	return false
}

// An answer from the front itself, its text the status's, naming nothing it read.
func tlsHttpAnswer(w http.ResponseWriter, status int) {
	header := w.Header()
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	fmt.Fprintln(w, http.StatusText(status))
}

// The server's listener: the front hands it each handshaken connection.
type tlsHttpListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

var _ net.Listener = (*tlsHttpListener)(nil)

// An open listener.
func newTlsHttpListener() *tlsHttpListener {
	return &tlsHttpListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

// See net.Listener.
func (self *tlsHttpListener) Accept() (net.Conn, error) {
	select {
	case conn := <-self.conns:
		return conn, nil
	case <-self.closed:
		return nil, net.ErrClosed
	}
}

// See net.Listener. A second Close does nothing.
func (self *tlsHttpListener) Close() error {
	self.closeOnce.Do(func() {
		close(self.closed)
	})
	return nil
}

// See net.Listener: ids alone (I-13).
func (self *tlsHttpListener) Addr() net.Addr {
	return &SocketAddr{}
}
