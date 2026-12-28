//go:build !ios_extension && !sidecar_http

// A desktop sign-in's loopback (DESIGN-COMPUTE §25.5's Desktops and redirect rows; RFC 8252 sections 7.3 and 8.3;
// R-CONN-2, R-CONN-3; CONN-M13-05): the daemon, or a desktop app's sdk, binds 127.0.0.1 on a random port, never
// localhost, which a resolver may send elsewhere, and never [::1], which Microsoft refuses (§25.3), so the redirect
// is http://127.0.0.1:<port>/cb/<service> and lands on this device alone, never on a URnetwork host.
//
//   - It takes one request: the first GET on /cb/<service>, whatever its query holds, which the flow then judges. The
//     listener closes as that request is taken, before its answer is written, so no later connection reaches the port;
//     the request's own connection closes once the page is sent. A request on a connection that a browser had opened
//     already is answered 410 by a page that says the sign-in was used, and changes nothing.
//   - The page is static, the same bytes whatever came, with no script, under a content policy that loads nothing, no
//     referrer and no cache, so nothing of the redirect is reflected and nothing on it runs.
//   - ReturnTo, a phone's: that page goes on to the app's own address, fixed before the browser opened, by a refresh and
//     a link, so nothing of the redirect goes with it.
//   - Any other path answers 404 and any other method on the path 405, neither taken, so a favicon's request or a
//     stray probe leaves the flow waiting for its redirect.
//   - Headers past LoopbackHeaderMaxByteCount, or slower than LoopbackReadTimeout, are refused by the server.
//
// Close ends it: the listener and every connection. Safe for concurrent use.

package sidecar

import (
	"errors"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
)

// The loopback's address and the page it answers: identifiers.
const (
	connectLoopbackNetwork = "tcp4"
	connectLoopbackAddress = "127.0.0.1:0"
	connectLoopbackScheme  = "http"
	// The page: static, no script.
	connectLoopbackPage = "<!doctype html><meta charset=\"utf-8\"><title>URnetwork</title>" +
		"<p>The sign-in has returned to URnetwork. You can close this tab and go back to the app or the terminal.</p>"
	// what a second request on it is answered, no less static
	connectLoopbackUsedPage = "<!doctype html><meta charset=\"utf-8\"><title>URnetwork</title>" +
		"<p>This sign-in was already used. You can close this tab.</p>"
	// the page's second half on a phone, around the app's address twice
	connectLoopbackReturnStart           = "<meta name=\"viewport\" content=\"width=device-width\"><meta http-equiv=\"refresh\" content=\"0;url="
	connectLoopbackReturnMiddle          = "\"><p><a href=\""
	connectLoopbackReturnEnd             = "\">Go back to URnetwork</a></p>"
	connectLoopbackContentSecurityPolicy = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

// See the file header.
type ConnectLoopback struct {
	path        string
	listener    net.Listener
	server      *http.Server
	redirectUri string
	address     netip.AddrPort
	// takes the one request's URL; buffered, so the handler never waits
	taken chan *url.URL

	stateLock sync.Mutex
	// what the one request is answered
	page   string
	took   bool
	closed bool
}

// A loopback for service's redirect, listening at once; Close ends it. Refused in ur.io's page, which no redirect reaches so.
func NewConnectLoopback(service string, settings *OauthSettings) (*ConnectLoopback, error) {
	if sidecarEnrolledPageLeg {
		return nil, errors.New("connect loopback: a page has none")
	}
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	if service == "" || len(service) > settings.ServiceIdMaxByteCount || !serviceIdPattern.MatchString(service) {
		return nil, errors.New("connect loopback: a service id")
	}
	listener, err := net.Listen(connectLoopbackNetwork, connectLoopbackAddress)
	if err != nil {
		return nil, err
	}
	address, err := netip.ParseAddrPort(listener.Addr().String())
	if err != nil || !address.Addr().Is4() || !address.Addr().IsLoopback() {
		listener.Close()
		return nil, errors.New("connect loopback: the listener is not on 127.0.0.1")
	}
	loopback := &ConnectLoopback{
		path:     serviceRedirectPathPrefix + service,
		listener: listener,
		address:  address,
		taken:    make(chan *url.URL, 1),
		page:     connectLoopbackPage,
	}
	redirect := &url.URL{Scheme: connectLoopbackScheme, Host: net.JoinHostPort(address.Addr().String(), strconv.Itoa(int(address.Port()))), Path: loopback.path}
	loopback.redirectUri = redirect.String()
	loopback.server = &http.Server{
		Handler:           http.HandlerFunc(loopback.serve),
		ReadHeaderTimeout: settings.LoopbackReadTimeout,
		ReadTimeout:       settings.LoopbackReadTimeout,
		WriteTimeout:      settings.LoopbackReadTimeout,
		MaxHeaderBytes:    settings.LoopbackHeaderMaxByteCount,
		// the server's own complaints would name the client's address: they go nowhere
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go loopback.server.Serve(listener)
	return loopback, nil
}

// http://127.0.0.1:<port>/cb/<service>.
func (self *ConnectLoopback) RedirectUri() string {
	return self.redirectUri
}

// Sends the browser on to address, the app's own, once the redirect has landed; call it before the browser opens.
func (self *ConnectLoopback) ReturnTo(address *url.URL) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	target := html.EscapeString(address.String())
	self.page = connectLoopbackPage + connectLoopbackReturnStart + target + connectLoopbackReturnMiddle + target + connectLoopbackReturnEnd
}

// Where it listens: 127.0.0.1 and the port.
func (self *ConnectLoopback) Address() netip.AddrPort {
	return self.address
}

// Takes the one request's URL, once.
func (self *ConnectLoopback) Taken() <-chan *url.URL {
	return self.taken
}

// The one request, or a refusal that leaves the flow waiting (see the file header).
func (self *ConnectLoopback) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != self.path {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	page := ""
	took := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.took || self.closed {
			return false
		}
		self.took = true
		page = self.page
		return true
	}()
	if !took {
		connectLoopbackAnswer(w, http.StatusGone, connectLoopbackUsedPage)
		return
	}
	// no later request reaches the port; this one's connection ends with its page
	self.listener.Close()
	redirect := &url.URL{Scheme: connectLoopbackScheme, Host: self.address.String(), Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	connectLoopbackAnswer(w, http.StatusOK, page)
	self.taken <- redirect
}

// Answers page, whole: its length named and flushed before the flow hears of it, so a Close that follows cuts nothing
// short.
func connectLoopbackAnswer(w http.ResponseWriter, status int, page string) {
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Content-Security-Policy", connectLoopbackContentSecurityPolicy)
	header.Set("Cache-Control", "no-store")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Connection", "close")
	header.Set("Content-Length", strconv.Itoa(len(page)))
	w.WriteHeader(status)
	io.WriteString(w, page)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Ends the loopback: the listener and every connection.
func (self *ConnectLoopback) Close() error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
	}()
	self.listener.Close()
	return self.server.Close()
}
