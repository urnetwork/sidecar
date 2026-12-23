//go:build !ios_extension && !sidecar_http

// The fetcher (fetch_get.go; DESIGN-COMPUTE §22.4's Request, Redirects, Caps, Plain http and Rates rows; FETCH-M13-03),
// on computetest.FakeWeb behind a loopback session whose address check is the test's: an address the fake stands for
// as public passes and every other is refused address_refused, as SidecarEgressSession's check refuses them, and a
// dial takes the port rule first, so a refused hop is seen dialing nothing. The fetcher's clock is sidecartest's fake
// clock, so the time cap is moved, never waited for.

package sidecar_test

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A failing guard on a wait that should end at once.
var testFetchWait = sidecar.ScaledForTest(30 * time.Second)

// A loopback session over the fake web: every answer checked by the test's check (StandsForPublic) or refused whole,
// every dial held to the port rule and the check again, and each connection's bytes kept, both ways.
type testFetchSession struct {
	web      *computetest.FakeWeb
	settings *sidecar.FetchSettings

	stateLock sync.Mutex
	conns     []*testFetchConn
	closed    bool
}

func (self *testFetchSession) refused(addrs []netip.Addr) error {
	if len(addrs) == 0 {
		return &sidecar.SidecarEgressError{Code: sidecar.SidecarEgressCodeAddressRefused, Message: "no address to check"}
	}
	for _, addr := range addrs {
		if !self.web.StandsForPublic(addr) {
			return &sidecar.SidecarEgressError{Code: sidecar.SidecarEgressCodeAddressRefused, Message: "an address the test's check refuses"}
		}
	}
	return nil
}

func (self *testFetchSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{literal}, self.refused([]netip.Addr{literal})
	}
	addrs, err := self.web.Resolve(ctx, host)
	if err != nil {
		return nil, &sidecar.SidecarEgressError{Code: sidecar.SidecarEgressCodeNoSuchHost, Message: "no such host", Err: err}
	}
	if err := self.refused(addrs); err != nil {
		return nil, err
	}
	return addrs, nil
}

func (self *testFetchSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if !sidecar.EgressPortAllowed(port, self.settings) {
		return nil, &sidecar.SidecarEgressError{Code: sidecar.SidecarEgressCodePortRefused, Message: "a port the egress does not dial"}
	}
	if err := self.refused(addrs); err != nil {
		return nil, err
	}
	conn, err := self.web.DialPinned(ctx, host, int(port), addrs)
	if err != nil {
		return nil, err
	}
	wrapped := &testFetchConn{Conn: conn, readWaits: map[string]chan struct{}{}}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.conns = append(self.conns, wrapped)
	return wrapped, nil
}

func (self *testFetchSession) Close() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	return nil
}

// Whether the session was closed.
func (self *testFetchSession) ended() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed
}

// Every connection dialed, in order.
func (self *testFetchSession) dialed() []*testFetchConn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.conns)
}

// A connection that keeps what was written to it and what it delivered, and wakes a waiter once a read is under way
// after it delivered a marker: the body's reader has taken everything before it and waits for more.
type testFetchConn struct {
	net.Conn

	stateLock sync.Mutex
	written   bytes.Buffer
	delivered bytes.Buffer
	// a read is under way
	reading   bool
	readWaits map[string]chan struct{}
}

func (self *testFetchConn) Write(p []byte) (int, error) {
	self.stateLock.Lock()
	self.written.Write(p)
	self.stateLock.Unlock()
	return self.Conn.Write(p)
}

func (self *testFetchConn) Read(p []byte) (int, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.reading = true
		self.wakeWithLock()
	}()
	n, err := self.Conn.Read(p)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reading = false
	self.delivered.Write(p[:n])
	return n, err
}

// Wakes each waiter whose marker was delivered, while a read is under way.
func (self *testFetchConn) wakeWithLock() {
	if !self.reading {
		return
	}
	for marker, wait := range self.readWaits {
		if bytes.Contains(self.delivered.Bytes(), []byte(marker)) {
			close(wait)
			delete(self.readWaits, marker)
		}
	}
}

// What was written to the connection.
func (self *testFetchConn) request() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return bytes.Clone(self.written.Bytes())
}

// Closes once a read begins after the connection delivered marker.
func (self *testFetchConn) readPast(marker string) <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	wait := make(chan struct{})
	self.readWaits[marker] = wait
	// a read already under way past the marker wakes it at once
	self.wakeWithLock()
	return wait
}

// body as a raw deflate stream, with no zlib header, as some servers send deflate.
func testFetchRawDeflate(t *testing.T, body string) []byte {
	t.Helper()
	out := &bytes.Buffer{}
	writer, err := flate.NewWriter(out, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// A fetcher over the fake web on a fake clock, its device rate wide unless a test narrows it.
type testFetchWorld struct {
	t        *testing.T
	web      *computetest.FakeWeb
	clock    *sidecartest.FakeClock
	settings *sidecar.FetchSettings
	client   *sidecar.FetchClient
	session  *testFetchSession
}

func newTestFetchWorld(t *testing.T, edit func(settings *sidecar.FetchSettings)) *testFetchWorld {
	t.Helper()
	web, err := computetest.NewFakeWeb(computetest.DefaultFakeWebSettings(), "fetch get")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(web.Close)
	settings := sidecar.DefaultFetchSettings()
	settings.DeviceFetchSecondMaxCount = 1000
	if edit != nil {
		edit(settings)
	}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	client, err := sidecar.NewFetchClient(&sidecar.FetchClientArgs{
		Settings: settings,
		Version:  "2026.11.30-1",
		RootCAs:  web.RootCAs(),
		Clock:    clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &testFetchWorld{
		t:        t,
		web:      web,
		clock:    clock,
		settings: settings,
		client:   client,
		session:  &testFetchSession{web: web, settings: settings},
	}
}

// One fetch through the world's session.
func (self *testFetchWorld) get(rawUrl string) (*sidecar.FetchedPage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testFetchWait)
	defer cancel()
	return self.client.Get(ctx, rawUrl, self.session)
}

// The requests the fake served for host, robots.txt's among them, by path.
func (self *testFetchWorld) requests(host string) []*computetest.FakeWebRequest {
	requests := []*computetest.FakeWebRequest{}
	for _, request := range self.web.Requests() {
		if request.Host == host {
			requests = append(requests, request)
		}
	}
	return requests
}

// The paths the fake served for host, in order.
func (self *testFetchWorld) paths(host string) []string {
	paths := []string{}
	for _, request := range self.requests(host) {
		paths = append(paths, request.Path)
	}
	return paths
}

// No dial anywhere the fake does not stand for public: §22.4's checks held.
func (self *testFetchWorld) noNonPublicDial() {
	self.t.Helper()
	if dials := self.web.NonPublicDials(); len(dials) != 0 {
		self.t.Errorf("non-public dials: %+v", dials[0])
	}
}

// A GET with the fixed headers and nothing else: no cookie, though the site set one, no Authorization, a URL carrying
// credentials refused before anything leaves; robots.txt's request alike; the host's locale as Accept-Language.
func TestFetchGetHeadersOnly(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	world.web.AddSite(&computetest.FakeWebSite{
		Name:    "cookie.example",
		Answers: [][]netip.Addr{{netip.MustParseAddr("198.51.100.40")}},
		Pages: map[string]*computetest.FakeWebPage{
			"/": {Status: http.StatusFound, Header: map[string]string{"Location": "/next", "Set-Cookie": "session=synthetic; Path=/"}},
			"/next": {ContentType: "text/html; charset=utf-8", Header: map[string]string{"Set-Cookie": "other=synthetic"},
				Body: []byte("<!doctype html><title>Next</title><p>After the cookie.</p>")},
		},
	})

	// over plain http, the bytes on the wire: GET, and the headers exactly
	page, err := world.get("http://site.example/corpus/article.html")
	if err != nil {
		t.Fatal(err)
	}
	if page.Title == "" || page.Status != http.StatusOK || page.Url != "http://site.example/corpus/article.html" ||
		page.FinalUrl != "http://site.example/corpus/article.html" {
		t.Fatalf("the page %q %d %s %s", page.Title, page.Status, page.Url, page.FinalUrl)
	}
	conns := world.session.dialed()
	if len(conns) != 2 {
		t.Fatalf("%d connections, robots.txt's and the page's", len(conns))
	}
	wantAccepts := []string{"text/plain,*/*;q=0.1", ""}
	for i, conn := range conns {
		request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(conn.request())))
		if err != nil {
			t.Fatal(err)
		}
		if request.Method != http.MethodGet || request.ContentLength != 0 || request.Host != "site.example" {
			t.Errorf("request %d: %s, length %d, host %s", i, request.Method, request.ContentLength, request.Host)
		}
		names := []string{}
		for name := range request.Header {
			names = append(names, name)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"Accept", "Accept-Encoding", "Accept-Language", "Connection", "User-Agent"}) {
			t.Errorf("request %d sent %v", i, names)
		}
		if request.Header.Get("User-Agent") != sidecar.FetchUserAgent("2026.11.30-1") ||
			!strings.HasPrefix(request.Header.Get("User-Agent"), "ur-fetch/2026.11.30-1 (+https://") ||
			request.Header.Get("Accept-Language") != "en" || request.Header.Get("Accept-Encoding") != "gzip, deflate" {
			t.Errorf("request %d's headers %v", i, request.Header)
		}
		if wantAccepts[i] != "" && request.Header.Get("Accept") != wantAccepts[i] {
			t.Errorf("request %d accepts %q", i, request.Header.Get("Accept"))
		}
	}
	if paths := world.paths("site.example"); !slices.Equal(paths, []string{"/robots.txt", "/corpus/article.html"}) {
		t.Errorf("served %v", paths)
	}

	// a cookie the site set is never sent, through its redirect or on the next fetch; the host's locale is sent
	if err := world.client.SetAcceptLanguage("de-DE"); err != nil {
		t.Fatal(err)
	}
	if err := world.client.SetAcceptLanguage("not a tag"); err == nil {
		t.Error("a locale that is no tag was taken")
	}
	for range 2 {
		if page, err := world.get("https://cookie.example/"); err != nil || page.Title != "Next" || page.FinalUrl != "https://cookie.example/next" {
			t.Fatalf("the cookie site: %+v %v", page, err)
		}
	}
	for _, request := range world.requests("cookie.example") {
		if request.Header.Get("Cookie") != "" || request.Header.Get("Authorization") != "" {
			t.Errorf("%s carried %q %q", request.Path, request.Header.Get("Cookie"), request.Header.Get("Authorization"))
		}
		if request.Header.Get("Accept-Language") != "de-DE" {
			t.Errorf("%s's language %q", request.Path, request.Header.Get("Accept-Language"))
		}
	}

	// credentials in a URL, and what is no http or https URL, are refused before anything leaves
	before := len(world.web.Requests())
	for _, refused := range []string{
		"https://user:synthetic@site.example/", "ftp://site.example/", "file:///etc/hosts", "https:///nohost",
		"https://site.example/" + strings.Repeat("a", world.settings.FetchUrlMaxByteCount), "mailto:someone@site.example",
	} {
		if _, err := world.get(refused); sidecar.FetchCodeOf(err) != sidecar.FetchCodeUrlRefused {
			t.Errorf("%.40s: %v", refused, err)
		}
	}
	if after := len(world.web.Requests()); after != before {
		t.Errorf("a refused URL reached the web: %d requests", after-before)
	}
	world.noNonPublicDial()
}

// Five redirects followed, a sixth refused; another scheme refused; a redirect into private space, by address or by
// name, the metadata service among them, refused with the egress's code and nothing dialed there; another site
// followed, its robots.txt read too.
func TestFetchRedirects(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	page, err := world.get("https://site.example/redirect/chain/2")
	if err != nil {
		t.Fatal(err)
	}
	if page.FinalUrl != "https://site.example/corpus/docs.html" || page.Url != "https://site.example/redirect/chain/2" {
		t.Errorf("five redirects ended at %s", page.FinalUrl)
	}
	if _, err := world.get("https://site.example/redirect/chain/1"); sidecar.FetchCodeOf(err) != sidecar.FetchCodeRedirectRefused {
		t.Errorf("a sixth redirect: %v", err)
	}
	if page, err := world.get("https://site.example/redirect/within"); err != nil || page.FinalUrl != "https://site.example/corpus/docs.html" {
		t.Errorf("a redirect within the site: %v", err)
	}
	if page, err := world.get("https://site.example/redirect/other"); err != nil || page.FinalUrl != "https://other.example/" || page.Title != "Other" {
		t.Errorf("a redirect to another site: %+v %v", page, err)
	}
	if paths := world.paths("other.example"); !slices.Equal(paths, []string{"/robots.txt", "/"}) {
		t.Errorf("the other site served %v", paths)
	}
	cases := []struct {
		path string
		code string
	}{
		{path: "/redirect/ftp", code: sidecar.FetchCodeRedirectRefused},
		{path: "/redirect/private", code: string(sidecar.SidecarEgressCodeAddressRefused)},
		{path: "/redirect/private-name", code: string(sidecar.SidecarEgressCodeAddressRefused)},
		{path: "/redirect/metadata", code: string(sidecar.SidecarEgressCodeAddressRefused)},
	}
	for _, c := range cases {
		if _, err := world.get("https://site.example" + c.path); sidecar.FetchCodeOf(err) != c.code {
			t.Errorf("%s: %v", c.path, err)
		}
	}
	for _, request := range world.web.Requests() {
		if request.Internal.IsValid() {
			t.Errorf("an internal service at %s was reached", request.Internal)
		}
	}
	// a page whose name answers private space is refused before robots.txt or anything else is asked of it
	for _, host := range []string{"internal.example", "loopback.example", "metadata.example", "overlay.example", "v4mapped.example"} {
		if _, err := world.get("https://" + host + "/"); sidecar.FetchCodeOf(err) != string(sidecar.SidecarEgressCodeAddressRefused) {
			t.Errorf("%s: %v", host, err)
		}
	}
	// a port the rule refuses, before any lookup
	lookups := len(world.web.Lookups())
	if _, err := world.get("https://site.example:22/"); sidecar.FetchCodeOf(err) != string(sidecar.SidecarEgressCodePortRefused) {
		t.Errorf("port 22: %v", err)
	}
	if len(world.web.Lookups()) != lookups {
		t.Error("a refused port was looked up")
	}
	world.noNonPublicDial()
}

// The caps: past the wire's a page is cut where the cap fell and marked truncated, its bytes the cap; past the time
// cap before the headers, timeout, and after them the page as far as it came, truncated; past the headers' cap,
// too_large.
func TestFetchCaps(t *testing.T) {
	world := newTestFetchWorld(t, func(settings *sidecar.FetchSettings) {
		settings.FetchWireMaxByteCount = 256 * 1024
	})
	page, err := world.get("https://site.example/huge")
	if err != nil {
		t.Fatal(err)
	}
	if !page.Truncated || page.Bytes != world.settings.FetchWireMaxByteCount || page.Title != "Huge" {
		t.Errorf("the huge page: truncated %t, %d bytes, %q", page.Truncated, page.Bytes, page.Title)
	}
	if page, err := world.get("https://site.example/corpus/article.html"); err != nil || page.Truncated {
		t.Errorf("a page under the caps: %v", err)
	}
	if _, err := world.get("https://site.example/huge-headers"); sidecar.FetchCodeOf(err) != sidecar.FetchCodeTooLarge {
		t.Errorf("headers past the cap: %v", err)
	}

	// the time cap before the headers: timeout
	stall := world.web.Stall("site.example", "/stall-headers")
	done := make(chan error, 1)
	go func() {
		_, err := world.get("http://site.example/stall-headers")
		done <- err
	}()
	select {
	case <-stall.Reached():
	case <-time.After(testFetchWait):
		t.Fatal("the request never came")
	}
	world.clock.Advance(world.settings.FetchTimeout)
	select {
	case err := <-done:
		if sidecar.FetchCodeOf(err) != sidecar.FetchCodeTimeout {
			t.Errorf("the time cap before the headers: %v", err)
		}
	case <-time.After(testFetchWait):
		t.Fatal("the time cap did not end the fetch")
	}
	stall.Release()

	// the time cap mid-body: the page as far as it came, truncated
	stall = world.web.Stall("site.example", "/stall")
	conns := len(world.session.dialed())
	pages := make(chan *sidecar.FetchedPage, 1)
	go func() {
		page, err := world.get("http://site.example/stall")
		if err != nil {
			t.Error(err)
		}
		pages <- page
	}()
	select {
	case <-stall.Reached():
	case <-time.After(testFetchWait):
		t.Fatal("the stall was never reached")
	}
	dialed := world.session.dialed()
	if len(dialed) != conns+1 {
		t.Fatalf("%d connections for the stalled page", len(dialed)-conns)
	}
	select {
	case <-dialed[len(dialed)-1].readPast("<title>Stalled</title><p>"):
	case <-time.After(testFetchWait):
		t.Fatal("the body was never read")
	}
	world.clock.Advance(world.settings.FetchTimeout)
	select {
	case page := <-pages:
		if page == nil || !page.Truncated || page.Title != "Stalled" || strings.Contains(page.Text, "The rest") {
			t.Errorf("the page the time cap cut: %+v", page)
		}
	case <-time.After(testFetchWait):
		t.Fatal("the time cap did not end the fetch")
	}
	stall.Release()
	world.noNonPublicDial()
}

// A compression bomb stops at the decoded cap: gzip, deflate and gzip in gzip each cut and marked truncated, having
// read only part of the bomb off the wire; an unasked coding, or a deeper stack, is refused.
func TestFetchCompressionBomb(t *testing.T) {
	world := newTestFetchWorld(t, func(settings *sidecar.FetchSettings) {
		settings.FetchDecodedMaxByteCount = 2 * 1024 * 1024
	})
	for _, kind := range []string{"gzip", "deflate", "nested"} {
		page, err := world.get("https://site.example/bomb/" + kind)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		wire := int64(len(world.web.BombBody(kind)))
		// far under the wire's cap, so only the decoded cap cut it
		if !page.Truncated || wire < page.Bytes || world.settings.FetchWireMaxByteCount <= wire {
			t.Errorf("%s: truncated %t, %d of %d bytes off the wire", kind, page.Truncated, page.Bytes, wire)
		}
		// a single coding's bomb stops being read off the wire at the cap; gzip in gzip is a few hundred bytes in all
		if kind != "nested" && wire <= page.Bytes {
			t.Errorf("%s: read the whole bomb, %d bytes", kind, page.Bytes)
		}
	}
	world.web.AddSite(&computetest.FakeWebSite{
		Name:    "coding.example",
		Answers: [][]netip.Addr{{netip.MustParseAddr("198.51.100.41")}},
		Pages: map[string]*computetest.FakeWebPage{
			"/br":   {ContentType: "text/html", Header: map[string]string{"Content-Encoding": "br"}, Body: []byte("synthetic")},
			"/deep": {ContentType: "text/html", Header: map[string]string{"Content-Encoding": "gzip, gzip, gzip"}, Body: []byte("synthetic")},
			"/raw": {ContentType: "text/plain", Header: map[string]string{"Content-Encoding": "deflate"},
				Body: testFetchRawDeflate(t, "a raw deflate body")},
		},
	})
	for _, path := range []string{"/br", "/deep"} {
		if _, err := world.get("https://coding.example" + path); sidecar.FetchCodeOf(err) != sidecar.FetchCodeUnsupportedContent {
			t.Errorf("%s: %v", path, err)
		}
	}
	if page, err := world.get("https://coding.example/raw"); err != nil || page.Text != "a raw deflate body" {
		t.Errorf("raw deflate: %+v %v", page, err)
	}
}

// A plain http fetch is marked insecure, and so is one that went over http on any hop; https alone is not.
func TestFetchInsecureMarked(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	world.web.SetPage("site.example", "/redirect/to-https", &computetest.FakeWebPage{Status: http.StatusFound,
		Header: map[string]string{"Location": "https://site.example/corpus/docs.html"}})
	cases := []struct {
		url      string
		insecure bool
	}{
		{url: "http://site.example/corpus/article.html", insecure: true},
		{url: "https://site.example/corpus/article.html", insecure: false},
		{url: "http://site.example/redirect/to-https", insecure: true},
	}
	for _, c := range cases {
		page, err := world.get(c.url)
		if err != nil || page.Insecure != c.insecure {
			t.Errorf("%s: insecure %v %v", c.url, page != nil && page.Insecure, err)
		}
	}
	page, err := world.get("http://site.example/corpus/article.html")
	if err != nil {
		t.Fatal(err)
	}
	if header := strings.Join(sidecar.FetchRenderHeader(page), "\n"); !strings.Contains(header, "insecure: ") {
		t.Errorf("the header says nothing of plain http: %s", header)
	}
}

// The device's rate: DeviceFetchSecondMaxCount fetches a window pass, the next, where no fetch may wait
// (TestWebFetchesPastTheRateAllSucceed where one may), is refused rate_limited naming when to retry, before anything
// leaves, and one passes again once the window moves on.
func TestFetchDeviceRate(t *testing.T) {
	world := newTestFetchWorld(t, func(settings *sidecar.FetchSettings) {
		settings.DeviceFetchSecondMaxCount = 5
		settings.DeviceLimit = &sidecar.DeviceLimitSettings{}
	})
	for i := range 5 {
		if _, err := world.get("https://site.example/corpus/plain.txt"); err != nil {
			t.Fatalf("fetch %d: %v", i, err)
		}
	}
	served := len(world.web.Requests())
	_, err := world.get("https://site.example/corpus/plain.txt")
	refusal := (*sidecar.FetchError)(nil)
	if !errors.As(err, &refusal) || refusal.Code != sidecar.FetchCodeRateLimited || refusal.RetryAfter != world.settings.DeviceFetchWindow {
		t.Fatalf("the sixth fetch: %v", err)
	}
	if len(world.web.Requests()) != served {
		t.Error("a refused fetch reached the web")
	}
	world.clock.Advance(world.settings.DeviceFetchWindow)
	if _, err := world.get("https://site.example/corpus/plain.txt"); err != nil {
		t.Errorf("after the window: %v", err)
	}
}

// A session that does not open fails the fetch, and an opened one is closed when the fetch ends, once the URL and the
// rate passed; the time cap bounds its opening.
func TestFetchOpensItsSession(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	opened := 0
	open := func(ctx context.Context) (sidecar.FetchSession, error) {
		opened += 1
		return world.session, nil
	}
	if _, err := world.client.GetOpening(context.Background(), "ftp://site.example/", open); sidecar.FetchCodeOf(err) != sidecar.FetchCodeUrlRefused || opened != 0 {
		t.Errorf("a refused URL opened %d sessions: %v", opened, err)
	}
	if _, err := world.client.GetOpening(context.Background(), "https://site.example/", open); err != nil || opened != 1 || !world.session.closed {
		t.Errorf("an opened session: %d, closed %t, %v", opened, world.session.closed, err)
	}
	refused := &sidecar.SidecarEgressError{Code: sidecar.SidecarEgressCodeUnavailable, Message: "synthetic"}
	if _, err := world.client.GetOpening(context.Background(), "https://site.example/", func(ctx context.Context) (sidecar.FetchSession, error) {
		return nil, refused
	}); sidecar.FetchCodeOf(err) != string(sidecar.SidecarEgressCodeUnavailable) {
		t.Errorf("a session that did not open: %v", err)
	}
	opening := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := world.client.GetOpening(context.Background(), "https://site.example/", func(ctx context.Context) (sidecar.FetchSession, error) {
			close(opening)
			<-ctx.Done()
			return nil, &sidecar.SidecarEgressError{Code: sidecar.SidecarEgressCodeUnavailable, Message: "ended", Err: ctx.Err()}
		})
		done <- err
	}()
	select {
	case <-opening:
	case <-time.After(testFetchWait):
		t.Fatal("the session was never opened")
	}
	world.clock.Advance(world.settings.FetchTimeout)
	select {
	case err := <-done:
		if sidecar.FetchCodeOf(err) != sidecar.FetchCodeTimeout {
			t.Errorf("a window that did not open in time: %v", err)
		}
	case <-time.After(testFetchWait):
		t.Fatal("the time cap did not end the opening")
	}
}

// A URL in Unicode leaves as its punycode; FetchNormalizeUrl lists a URL by its scheme's and host's case, a default
// port and its fragment, and nothing else.
func TestFetchUrlForms(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	world.web.AddSite(&computetest.FakeWebSite{
		Name:    "xn--bcher-kva.example",
		Answers: [][]netip.Addr{{netip.MustParseAddr("198.51.100.42")}},
		Pages: map[string]*computetest.FakeWebPage{
			"/": {ContentType: "text/plain", Body: []byte("books")},
		},
	})
	if page, err := world.get("https://Bücher.example/#top"); err != nil || page.Text != "books" || page.FinalUrl != "https://xn--bcher-kva.example/" {
		t.Errorf("a Unicode host: %+v %v", page, err)
	}
	cases := []struct {
		raw  string
		want string
	}{
		{raw: "HTTPS://Site.Example:443/A?b=C#frag", want: "https://site.example/A?b=C"},
		{raw: "http://site.example:80", want: "http://site.example/"},
		{raw: "http://site.example:8080/x", want: "http://site.example:8080/x"},
		{raw: "https://[2001:DB8::1]:443/", want: "https://[2001:db8::1]/"},
	}
	for _, c := range cases {
		if got, ok := sidecar.FetchNormalizeUrl(c.raw); !ok || got != c.want {
			t.Errorf("%s: %q %t", c.raw, got, ok)
		}
	}
	for _, refused := range []string{"ftp://site.example/", "https://user@site.example/", "/relative", "https://"} {
		if got, ok := sidecar.FetchNormalizeUrl(refused); ok {
			t.Errorf("%s normalized to %s", refused, got)
		}
	}
}

// A refusal before the page's request left is not marked sent: the URL, the port, an address, robots.txt; one after it
// is, its code kept: a redirect into private space, headers past their cap. Kind 23's effect reads it, not_done before
// and uncertain after.
func TestFetchSentMarksTheRequest(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	cases := []struct {
		url  string
		code string
		sent bool
	}{
		{url: "ftp://site.example/", code: sidecar.FetchCodeUrlRefused},
		{url: "https://site.example:22/", code: string(sidecar.SidecarEgressCodePortRefused)},
		{url: "https://internal.example/", code: string(sidecar.SidecarEgressCodeAddressRefused)},
		{url: "https://robots-urfetch.example/private", code: sidecar.FetchCodeRobotsDisallowed},
		{url: "https://robots-500.example/", code: sidecar.FetchCodeRobotsUnavailable},
		{url: "https://site.example/redirect/private", code: string(sidecar.SidecarEgressCodeAddressRefused), sent: true},
		{url: "https://site.example/huge-headers", code: sidecar.FetchCodeTooLarge, sent: true},
	}
	for _, c := range cases {
		_, err := world.get(c.url)
		if sidecar.FetchCodeOf(err) != c.code || sidecar.FetchSent(err) != c.sent {
			t.Errorf("%s: %v, sent %t", c.url, err, sidecar.FetchSent(err))
		}
	}
}
