// What stands between a SidecarApi request and the network, on every leg (§5.4). In the page Worker
// net/http hands a request's url to fetch as it stands (net/http/roundtrip_js.go), and fetch resolves
// a relative url against the Worker's own origin, so a service url left empty would carry the bearer
// token to the page's host. Only the native transport refuses such a url itself, so the refusal
// cannot be left to the dial. settings_validate.go refuses a bad service url first, with a clearer
// error; this stays the last check, since a route builds its url by joining strings.
//
// There too an answer ends with its request. net/http's js transport watches a request's context until
// its answer's headers have come and never after, so a service that fell silent in the middle of a body
// would hold its reader for good, past the request's deadline and its caller's cancel.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"slices"
)

// A request's url that a token must not follow. The error never repeats the url, which may hold
// anything (I-13).
var errServiceUrl = errors.New("service url refused")

// Whether parsed is the least a token may follow: one of schemes, a host, and no credentials of its
// own. An empty, relative or scheme-relative url names no scheme, so it never passes.
func isAbsoluteServiceUrl(parsed *url.URL, schemes ...string) bool {
	return slices.Contains(schemes, parsed.Scheme) && parsed.Hostname() != "" && parsed.User == nil
}

// Refuses a request with no absolute http or https url before transport sees it. Safe for concurrent
// use, as http.RoundTripper requires.
type absoluteUrlTransport struct {
	transport http.RoundTripper
	// transport leaves an answer's body to its reader once its headers came. On js that is so whatever this says.
	fetches bool
}

// Closes a refused request's body, as http.RoundTripper requires.
func (self *absoluteUrlTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL == nil || !isAbsoluteServiceUrl(request.URL, "http", "https") {
		if request.Body != nil {
			request.Body.Close()
		}
		return nil, fmt.Errorf("%w: a request with no absolute url", errServiceUrl)
	}
	response, err := self.transport.RoundTrip(request)
	if err != nil || !self.fetches && runtime.GOOS != "js" || response.Body == nil || response.Body == http.NoBody {
		return response, err
	}
	response.Body = newFetchedBody(request.Context(), response.Body)
	return response, nil
}

// An answer's body that is closed as ctx, its request's, ends, and says so to a reader still at it.
type fetchedBody struct {
	io.ReadCloser
	ctx  context.Context
	stop func() bool
}

// Watches ctx from here on, until the reader closes what it returns.
func newFetchedBody(ctx context.Context, body io.ReadCloser) *fetchedBody {
	return &fetchedBody{ReadCloser: body, ctx: ctx, stop: context.AfterFunc(ctx, func() { body.Close() })}
}

// A read that fails or finds the end once ctx has ended answers ctx's error, so a cut answer never passes for a whole one.
func (self *fetchedBody) Read(p []byte) (int, error) {
	count, err := self.ReadCloser.Read(p)
	if err != nil && self.ctx.Err() != nil {
		// a stream closed under its read ends as a whole one does
		err = self.ctx.Err()
	}
	return count, err
}

// Stops watching ctx as well.
func (self *fetchedBody) Close() error {
	self.stop()
	return self.ReadCloser.Close()
}

// Drops the idle connections of the transport below, where it keeps any, as http.Client's own
// CloseIdleConnections asks of a transport.
func (self *absoluteUrlTransport) CloseIdleConnections() {
	if closer, ok := self.transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
