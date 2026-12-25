//go:build !sidecar_http && !ios_extension

// How a sender in ur.io's page gets another domain's MTA-STS policy (RFC 8461 §3.3; §14.6; owner decision 1214, which
// lets a page send). A page can't read https://mta-sts.<domain>/.well-known/mta-sts.txt with the browser's fetch: the
// answer needs a CORS header that policy hosts don't send, and every domain mailed would have to stand in the page's
// Content-Security-Policy. So the request leaves as a page's web fetches do, through SidecarEgress, over a provider of
// URnetwork's, and never by the browser:
//
//	open     a window of the egress under auto, whatever the network's policy says of web fetch: this is the mail
//	         sender's own lookup, as its DoH is, and no page a person or an agent asked for
//	address  the policy host resolved through the window and dialed pinned, both under §22.4's checks, so a domain
//	         can't point the request into anybody's private network
//	TLS      ended in the page, by the policy host's own certificate under the web's roots, so the provider can neither
//	         read the policy nor change it: it sees that someone asked this host, and not who, nor of what mail
//	request  what SmtpMtaSts builds: one GET with no cookie, credential, Origin or Referer; no redirect followed
//
// A computer and a phone fetch the policy from their own address over their own HTTPS (mail_component_smtp.go), which
// this file leaves as it is. A provider can still refuse the request or cut it, so a fetch that failed on the way goes
// once more by another exit. Past that a failure is SmtpMtaSts's to weigh, as any other failed fetch: a cached policy
// stands, and without one the mail goes on under TL3's checks, and waits where those refuse it
// (SmtpTlsRefusal.PolicyUnfetched). A person who allowed a domain's mail without authenticated TLS allowed it here too.
//
// Nothing here logs. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

const (
	smtpMtaStsPort = 443
	// The longest header of a policy host's answer.
	smtpMtaStsHeaderMaxByteCount = 32 * 1024
)

// Fetches MTA-STS policies through sessions of its opener's, one for each request, open until its answer is closed.
type smtpMtaStsEgress struct {
	open    FetchSessionOpener
	rootCAs *x509.CertPool
}

// A transport for NewSmtpMtaSts whose every request leaves by a session open opens. rootCAs is what a policy host's
// certificate chains to; nil is the program's own roots, and a page's program has those alone that its main embeds.
func NewSmtpMtaStsEgress(open FetchSessionOpener, rootCAs *x509.CertPool) http.RoundTripper {
	return &smtpMtaStsEgress{open: open, rootCAs: rootCAs}
}

// This Sidecar's: its own egress, under auto.
func (self *Sidecar) smtpMtaStsEgress() http.RoundTripper {
	return NewSmtpMtaStsEgress(self.fetchSessionOpener(&ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto}), nil)
}

// See smtpMtaStsWays: a session that leaves by another exit than the last one did.
func (self *smtpMtaStsEgress) anotherWay(ctx context.Context) context.Context {
	return withFetchAnotherExit(ctx)
}

// See http.RoundTripper: the one GET a policy is, and nothing else.
func (self *smtpMtaStsEgress) RoundTrip(request *http.Request) (*http.Response, error) {
	host := request.URL.Hostname()
	if request.Method != http.MethodGet || request.Body != nil || request.URL.Scheme != "https" || request.URL.Port() != "" ||
		!strings.HasPrefix(host, smtpMtaStsHostPrefix) || request.URL.Path != smtpMtaStsPath {
		if request.Body != nil {
			request.Body.Close()
		}
		return nil, errSmtpMtaStsFetch
	}
	ctx := request.Context()
	session, err := self.open(ctx)
	if err != nil {
		return nil, err
	}
	taken := false
	defer func() {
		if !taken {
			session.Close()
		}
	}()
	addrs, err := session.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dialCtx context.Context, network string, address string) (net.Conn, error) {
			return session.DialPinned(dialCtx, host, smtpMtaStsPort, addrs)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    self.rootCAs,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			// no client certificate, whatever the host asks
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{}, nil
			},
		},
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: smtpMtaStsHeaderMaxByteCount,
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	taken = true
	response.Body = &smtpMtaStsEgressBody{ReadCloser: response.Body, session: session}
	return response, nil
}

// An answer's body, whose close ends the window it came through.
type smtpMtaStsEgressBody struct {
	io.ReadCloser
	session   FetchSession
	closeOnce sync.Once
}

// Closes the answer, and once the session that it came through.
func (self *smtpMtaStsEgressBody) Close() error {
	err := self.ReadCloser.Close()
	self.closeOnce.Do(func() { self.session.Close() })
	return err
}
