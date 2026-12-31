//go:build !ios_extension && !sidecar_http

// One HTTP/1.1 request as ur bash's curl writes it, sent by the fetcher's way out (DESIGN-COMPUTE §22.4, §22.14, §61.4;
// CO-291). Where a page's fetch gives what the extractor reads, this gives the bytes of the site:
//
//	way       a session of the Sidecar's egress as the policy's fetch object has it, the name looked up there, public
//	          addresses alone, the port held to the fetch's rule, the connection pinned to what was checked. Curl asks
//	          again for each redirect, so each is checked anew
//	request   the line and the headers as they are given, none added and none changed, one connection for each
//	robots    a site's robots.txt is asked where the caller says so, as it is for whatever an agent reads by itself
//	answer    the bytes of the connection from the status line on, as they come. Who reads them bounds them
//	refusals  the fetcher's codes, with certificate and tls beside them. FetchSent tells whether the request may have left
//
// Requests and answers are never logged (I-13).

package sidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// The site's certificate doesn't hold, the message saying why.
	FetchCodeCertificate = "certificate"
	// No TLS came about for another reason.
	FetchCodeTls = "tls"
	// Somebody's rule or word doesn't let the request go, the message saying which and what works.
	FetchCodeDenied = "denied"
)

// See the file header. The address is held in its parts, of which what a person is shown, what is judged and what is sent
// are each made.
type WebRequest struct {
	Method   string `json:"method"`
	IsSecure bool   `json:"secure,omitempty"`
	// A name in ASCII, or an address without brackets.
	Host string `json:"host"`
	Port uint16 `json:"port"`
	// What stands after the method: the path and the query, as they are written.
	Target string `json:"target"`
	// 1.1, or 1.0.
	Version string `json:"version"`
	// The lines after the first, without their ends.
	Headers []string `json:"headers"`
	// How many bytes follow the headers, 0 for none, -1 where they are chunks and only their end tells.
	BodyByteCount int64 `json:"body_bytes,omitempty"`
	// The site that was asked before sent the caller here.
	IsRedirect bool `json:"redirect,omitempty"`
	// The oldest and newest TLS that the caller takes, 0 for any.
	TlsVersion     uint16 `json:"tls,omitempty"`
	TlsMostVersion uint16 `json:"tls_most,omitempty"`
	// The bytes after the headers, as they go on the wire. Nil for none.
	Body io.Reader `json:"-"`
}

// Whether host, by how it is written, is this computer or the network that it stands in: localhost, a private address, a
// name without a dot or one that ends in .local. What another name leads to is for whoever looks it up.
func WebIsLocalHost(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return webIsLocalAddress(address)
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	return name != "" && !strings.Contains(name, ".") || strings.HasSuffix(name, ".localhost") || strings.HasSuffix(name, ".local")
}

func webIsLocalAddress(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast() || address.IsUnspecified()
}

// Where such a host leads, by this computer alone: localhost is this computer whatever a resolver says, and any other
// name is asked of lookUp, whose public addresses don't count.
func WebLocalAddresses(ctx context.Context, host string, lookUp func(ctx context.Context, host string) ([]netip.Addr, error)) ([]netip.Addr, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{address}, nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback()}, nil
	}
	found, err := lookUp(ctx, name)
	if err != nil {
		return nil, err
	}
	addresses := slices.DeleteFunc(slices.Clone(found), func(address netip.Addr) bool { return !webIsLocalAddress(address) })
	if len(addresses) == 0 && len(found) != 0 {
		return nil, fetchRefusal(FetchCodeDenied, nil, "%s leads to a public address here. Write the site's whole name", host)
	}
	return addresses, nil
}

// The whole address, without a port that its scheme has by itself.
func (self *WebRequest) Address() string {
	scheme, port := "http", uint16(80)
	if self.IsSecure {
		scheme, port = "https", 443
	}
	host := self.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if self.Port != port {
		host += ":" + strconv.Itoa(int(self.Port))
	}
	return scheme + "://" + host + self.Target
}

// The first line and the headers, with the empty line that ends them.
func (self *WebRequest) Head() []byte {
	head := []byte(self.Method + " " + self.Target + " HTTP/" + self.Version + "\r\n")
	for _, line := range self.Headers {
		head = append(append(head, line...), "\r\n"...)
	}
	return append(head, "\r\n"...)
}

// The methods that ask and change nothing, by RFC 9110's 9.2.1.
var webReadMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}

// Headers that make a site take a request for one of another method, or for one with more behind it.
var webSendHeaders = map[string]bool{
	"content-length": true, "transfer-encoding": true, "upgrade": true,
	"x-http-method": true, "x-http-method-override": true, "x-method-override": true,
}

// Whether the request does more than ask: it brings something, or its method may change something.
func (self *WebRequest) Sends() bool {
	if !webReadMethods[self.Method] || self.Body != nil || self.BodyByteCount != 0 {
		return true
	}
	for _, line := range self.Headers {
		if name, _ := webHeader(line); webSendHeaders[name] {
			return true
		}
	}
	return false
}

// A header line's name in small letters, and its value.
func webHeader(line string) (name string, value string) {
	name, value, _ = strings.Cut(line, ":")
	return strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
}

// Whether text is one line that holds no byte a server or a card could read as something else.
func webLine(text string) bool {
	return !strings.ContainsFunc(text, func(c rune) bool { return c < ' ' && c != '\t' || c == 0x7f })
}

// Whether text is a token, as a method and a header's name are.
func webToken(text string) bool {
	return text != "" && !strings.ContainsFunc(text, func(c rune) bool {
		return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c))
	})
}

// Holds each part to its place in the request, so that none can bring a line, a header or a request of its own.
func (self *WebRequest) check(settings *FetchSettings) error {
	refuse := func(format string, args ...any) error { return fetchRefusal(FetchCodeUrlRefused, nil, format, args...) }
	switch {
	case self == nil:
		return refuse("no request")
	case !webToken(self.Method):
		return refuse("a method that is no word")
	case self.Version != "1.0" && self.Version != "1.1":
		return refuse("only HTTP/1.0 and HTTP/1.1 are spoken")
	case self.Host == "" || !fetchAscii(self.Host) || !webLine(self.Host) || strings.ContainsAny(self.Host, " \t/\\?#@[]%"):
		return refuse("a host that is no name")
	case self.Port == 0:
		return refuse("no port")
	case self.Target == "" || !webLine(self.Target) || strings.ContainsAny(self.Target, " \t"):
		return refuse("a path with a space or a control character in it. Write it as %%20")
	case self.BodyByteCount < -1:
		return refuse("a body of no size")
	}
	for _, line := range self.Headers {
		if name, _, isHeader := strings.Cut(line, ":"); !isHeader || !webToken(name) || !webLine(line) {
			return refuse("a header that isn't one line of name: value")
		}
	}
	if count := len(self.Head()); settings.WebHeadMaxByteCount < count {
		return refuse("an address and headers of %d bytes together, past %d", count, settings.WebHeadMaxByteCount)
	}
	return nil
}

// What came back.
type WebAnswer struct {
	// The connection's bytes from the status line on. Close ends it.
	Stream io.ReadCloser
	// The address that answered, the zero value where the way out doesn't say.
	Remote netip.AddrPort
	// How long after the start the name was known, the connection stood and its TLS did, 0 for what wasn't.
	ResolvedAfter  time.Duration
	ConnectedAfter time.Duration
	SecuredAfter   time.Duration
}

type WebExchangeArgs struct {
	// Opens the session that the request leaves by, which ends with the answer's stream.
	Open FetchSessionOpener
	// Whether the site's robots.txt has a say.
	Robots bool
	// Ends the stream, which the context of the call leaves alone once it has answered. Nil for that context.
	Life context.Context
}

// Sends the request, and answers once it is on its way.
func (self *FetchClient) Exchange(ctx context.Context, request *WebRequest, args *WebExchangeArgs) (*WebAnswer, error) {
	if err := request.check(self.settings); err != nil {
		return nil, err
	}
	if !EgressPortAllowed(request.Port, self.settings) {
		return nil, sidecarEgressRefusal(SidecarEgressCodePortRefused, nil, "a port the egress does not dial")
	}
	start := self.clock.Now()
	session, err := args.Open(ctx)
	if err != nil {
		if _, limited := deviceLimitErrorOf(err); limited {
			return nil, self.limitRefusal(string(SidecarEgressCodeBusy), err)
		}
		return nil, err
	}
	if session == nil {
		return nil, fetchRefusal(FetchCodeUnreachable, nil, "no session to fetch through")
	}
	state := &fetchState{session: session, owned: true, language: self.AcceptLanguage(), timedOut: func() bool { return false }}
	release := state.holdSession()
	answer, err := self.exchange(ctx, request, args, state, start, release)
	if err != nil {
		release()
		return nil, err
	}
	return answer, nil
}

// Exchange over an open session, which release lets go.
func (self *FetchClient) exchange(ctx context.Context, request *WebRequest, args *WebExchangeArgs, state *fetchState, start time.Time, release func()) (*WebAnswer, error) {
	answer := &WebAnswer{}
	addrs, err := state.session.Resolve(ctx, request.Host)
	if err != nil {
		return nil, err
	}
	answer.ResolvedAfter = self.clock.Now().Sub(start)
	if args.Robots {
		target, err := self.checkUrl(request.Address())
		if err != nil {
			return nil, err
		}
		if err := self.robots.Check(ctx, target, func(robotsCtx context.Context, robotsUrl *url.URL) (int, []byte, error) {
			return self.readRobots(robotsCtx, robotsUrl, addrs, state)
		}, state.holdSession()); err != nil {
			return nil, err
		}
	}
	conn, err := state.session.DialPinned(ctx, request.Host, request.Port, addrs)
	if err != nil {
		if SidecarEgressCodeOf(err) != "" {
			return nil, err
		}
		return nil, fetchRefusal(FetchCodeUnreachable, err, "the site did not answer through the session")
	}
	answer.ConnectedAfter = self.clock.Now().Sub(start)
	if remote, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
		answer.Remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	}
	if request.IsSecure {
		secured := tls.Client(conn, &tls.Config{
			ServerName: request.Host,
			RootCAs:    self.rootCAs,
			MinVersion: max(request.TlsVersion, tls.VersionTLS12),
			MaxVersion: request.TlsMostVersion,
			NextProtos: []string{"http/1.1"},
		})
		if err := secured.HandshakeContext(ctx); err != nil {
			conn.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, webTlsRefusal(request.Host, err)
		}
		conn = secured
		answer.SecuredAfter = self.clock.Now().Sub(start)
	}
	life := args.Life
	if life == nil {
		life = ctx
	}
	stream := &webStream{conn: conn, life: life}
	stream.end = sync.OnceFunc(func() {
		conn.Close()
		release()
	})
	stream.stop = context.AfterFunc(life, stream.end)
	go func() {
		// a site may answer before it has the whole request, and what fails here shows as the answer's end
		if err := request.write(conn); err != nil {
			conn.Close()
		}
	}()
	answer.Stream = stream
	return answer, nil
}

// The most bytes of a body that go in one write with the headers, as curl sends them: a site that answers before it has
// read the body and closes would else reset the connection, and the answer be lost.
const webTogetherByteCount = 64 * 1024

// Writes the request. An error is the body's own, or what a body that goes by itself met on the way.
func (self *WebRequest) write(conn io.Writer) error {
	head := self.Head()
	if self.Body != nil && 0 <= self.BodyByteCount && self.BodyByteCount <= webTogetherByteCount {
		body, err := io.ReadAll(self.Body)
		if err != nil {
			return err
		}
		_, _ = conn.Write(append(head, body...))
		return nil
	}
	if _, err := conn.Write(head); err != nil || self.Body == nil {
		return nil
	}
	_, err := io.Copy(conn, self.Body)
	return err
}

// An answer's bytes, with the session that they come through.
type webStream struct {
	conn net.Conn
	life context.Context
	stop func() bool
	end  func()
}

// A connection that its life ended says goodbye first, and a site that answers it in time would make the cut look like the
// answer's own end.
func (self *webStream) Read(buffer []byte) (int, error) {
	count, err := self.conn.Read(buffer)
	if err == io.EOF && self.life.Err() != nil {
		err = self.life.Err()
	}
	return count, err
}

func (self *webStream) Close() error {
	self.stop()
	self.end()
	return nil
}

// Why no TLS came about, in the words that curl has for it.
func webTlsRefusal(host string, err error) *FetchError {
	unknown, name, invalid := x509.UnknownAuthorityError{}, x509.HostnameError{}, x509.CertificateInvalidError{}
	refuse := func(code string, format string, args ...any) *FetchError {
		return fetchRefusal(code, err, format, args...)
	}
	switch {
	case errors.As(err, &name):
		return refuse(FetchCodeCertificate, "SSL: no alternative certificate subject name matches target hostname '%s'", host)
	case errors.As(err, &unknown):
		if unknown.Cert != nil && unknown.Cert.Subject.String() == unknown.Cert.Issuer.String() {
			return refuse(FetchCodeCertificate, "SSL certificate problem: self-signed certificate")
		}
		return refuse(FetchCodeCertificate, "SSL certificate problem: unable to get local issuer certificate")
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		if strings.Contains(invalid.Detail, "is before") {
			return refuse(FetchCodeCertificate, "SSL certificate problem: certificate is not yet valid")
		}
		return refuse(FetchCodeCertificate, "SSL certificate problem: certificate has expired")
	case errors.As(err, &invalid):
		return refuse(FetchCodeCertificate, "SSL certificate problem: %s", strings.TrimPrefix(invalid.Error(), "x509: "))
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return refuse(FetchCodeTls, "TLS connect error: unexpected eof while reading")
	}
	return refuse(FetchCodeTls, "TLS connect error: %s", strings.TrimPrefix(err.Error(), "tls: "))
}

// Sends one request of the person's, or of a program of theirs, as the network's policy has fetches go. keep names whom
// the window out stays open for between requests, the zero Id for nobody.
func (self *Sidecar) WebExchange(ctx context.Context, request *WebRequest, keep Id, robots bool) (*WebAnswer, error) {
	route, err := self.FetchRoute()
	if err != nil {
		return nil, err
	}
	client, err := self.FetchClient()
	if err != nil {
		return nil, fetchRefusal(FetchCodeUnreachable, err, "no fetcher on this device")
	}
	call := newDeviceCall(&DeviceCallArgs{RunId: keep, Timeout: client.settings.FetchTimeout, Settings: client.settings.DeviceLimit, Clock: client.clock})
	defer call.end()
	return client.Exchange(call.context(ctx), request, &WebExchangeArgs{Open: self.fetchSessionOpener(route), Robots: robots})
}
