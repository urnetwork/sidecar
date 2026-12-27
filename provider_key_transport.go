//go:build !ios_extension && !sidecar_http

// One request of a person's own provider key (DESIGN-THIRD-PASS §56.3, §56.8; R-OWN-7): to the key's one host, over a
// connection of its own through the exit the person chose, and nowhere else.
//
//   - The URL is built here from the definition, or from the address the key's source holds, never from a caller's text.
//   - The name is looked up through the window of the call, every answer is checked again here (checkProviderKeyAddrs)
//     whatever the window checked, and the dial takes only the addresses checked. Nothing of it is kept for the next
//     request, so a name that turns private between two calls stops the second.
//   - TLS is to that name under the platform's authorities (providerKeySystemRoots), 1.2 or later.
//   - No redirect is followed: a 3xx is the answer, and the caller's error. No proxy setting of the device is read, no
//     cookie is kept, and no connection is used twice.
//   - The key is on the request's header alone. An error says which step failed, and holds no text of the provider's, no
//     address and no header.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strconv"
)

// The provider or the exit couldn't be reached, so nothing is known about the key.
var ErrProviderKeyUnreachable = errors.New("key_unreachable: the provider could not be reached")

// What sends one key's requests.
type providerKeyClient struct {
	settings *ProviderKeySettings
	endpoint *providerKeyEndpoint
	// Opens the window a request leaves by, which the client closes: the person's choice for the key's slug.
	open func(ctx context.Context) (ServiceEgressDialSession, error)
	// Nil for the platform's authorities.
	roots *x509.CertPool
}

// A client of endpoint over open.
func newProviderKeyClient(settings *ProviderKeySettings, endpoint *providerKeyEndpoint, open func(ctx context.Context) (ServiceEgressDialSession, error)) *providerKeyClient {
	return &providerKeyClient{settings: settings, endpoint: endpoint, open: open, roots: providerKeySystemRoots()}
}

// One request.
type providerKeyRequest struct {
	method string
	// after the endpoint's base path, with a query only where the definition's list has pages
	path  string
	query string
	auth  providerKeyAuth
	// nil sends none
	key  []byte
	body []byte
	// whether the answer is a stream of events
	stream bool
	// Runs once the exit is open and the addresses are checked, right before the connection is made: an error is the
	// request's, and nothing was sent. Nil runs nothing.
	ready func(ctx context.Context) error
	// Runs once the connection stands, after which the provider may have the request. Nil runs nothing.
	leaving func()
}

// Sends request and answers with the response, whose body the caller closes, which closes its connection and its
// window. Any status is an answer. An error is ErrProviderKeyUnreachable, a ProviderKeyAddressError or the context's.
func (self *providerKeyClient) send(ctx context.Context, request *providerKeyRequest) (*http.Response, error) {
	target := self.endpoint.url(request.path)
	if request.query != "" {
		target += "?" + request.query
	}
	out, err := http.NewRequestWithContext(ctx, request.method, target, bytes.NewReader(request.body))
	if err != nil {
		return nil, fmt.Errorf("%w: the request could not be made", ErrProviderKeyUnreachable)
	}
	if out.URL.Scheme != "https" || out.URL.Hostname() != self.endpoint.host {
		return nil, fmt.Errorf("%w: the request would have gone elsewhere", ErrProviderKeyUnreachable)
	}
	self.endpoint.authorize(out, request.auth, request.key)
	if 0 < len(request.body) {
		out.Header.Set("Content-Type", "application/json")
	}
	out.Header.Set("Accept", "application/json")
	if request.stream {
		out.Header.Set("Accept", "text/event-stream")
	}

	window, err := self.open(ctx)
	if err != nil {
		return nil, self.failure(ctx, err, "the exit is not available")
	}
	addrs, err := window.Resolve(ctx, self.endpoint.host)
	if err == nil {
		addrs, err = checkProviderKeyAddrs(addrs, nil)
	}
	if err != nil {
		window.Close()
		if refusal := (*ProviderKeyAddressError)(nil); errors.As(err, &refusal) {
			return nil, refusal
		}
		if SidecarEgressCodeOf(err) == SidecarEgressCodeAddressRefused {
			return nil, providerKeyAddressRefusal(ProviderKeyAddressCodePrivate, "the name answers an address that isn't public")
		}
		return nil, self.failure(ctx, err, "the name has no address through this exit")
	}
	if request.ready != nil {
		if err := request.ready(ctx); err != nil {
			window.Close()
			return nil, err
		}
	}
	if request.leaving != nil {
		out = out.WithContext(httptrace.WithClientTrace(out.Context(), &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { request.leaving() }}))
	}
	response, err := self.transport(window, addrs).RoundTrip(out)
	if err != nil {
		window.Close()
		return nil, self.failure(ctx, err, "no secure connection to it")
	}
	response.Body = &planEgressBody{ReadCloser: response.Body, window: window}
	return response, nil
}

// One connection's transport through window to the endpoint at addrs, which were checked.
func (self *providerKeyClient) transport(window ServiceEgressDialSession, addrs []netip.Addr) *http.Transport {
	authority := net.JoinHostPort(self.endpoint.host, strconv.Itoa(int(self.endpoint.port)))
	return &http.Transport{
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: int64(max(1, self.settings.HeaderMaxByteCount)),
		TLSClientConfig: &tls.Config{
			ServerName: self.endpoint.host,
			RootCAs:    self.roots,
			NextProtos: []string{"http/1.1"},
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			if address != authority {
				return nil, ErrProviderKeyUnreachable
			}
			return window.DialPinned(ctx, self.endpoint.host, self.endpoint.port, addrs)
		},
	}
}

// The context's end where it ended, else ErrProviderKeyUnreachable with what failed. err itself is left out, since a
// dialer's words name addresses; the exit's own refusal, which names the person's choice, is kept.
func (self *providerKeyClient) failure(ctx context.Context, err error, what string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if unavailable := (*ModelEgressUnavailable)(nil); errors.As(err, &unavailable) {
		return fmt.Errorf("%w: %w", ErrProviderKeyUnreachable, unavailable)
	}
	return fmt.Errorf("%w: %s", ErrProviderKeyUnreachable, what)
}

// A whole answer's bytes, at most maxByteCount; ErrProviderKeyUnreachable for a longer one or one cut short.
func readProviderKeyBody(ctx context.Context, response *http.Response, maxByteCount int) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(response.Body, int64(max(0, maxByteCount))+1))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("%w: its answer was cut short", ErrProviderKeyUnreachable)
	}
	if maxByteCount < len(content) {
		return nil, fmt.Errorf("%w: its answer is too long", ErrProviderKeyUnreachable)
	}
	return content, nil
}
