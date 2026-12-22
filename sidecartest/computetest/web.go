// computetest.FakeWeb (CTEST-M13-01; DESIGN-COMPUTE §18's web fetch row, §22.4, §22.5, §22.6): the web a fetch reaches,
// for FETCH and SRCH: named sites over HTTP and HTTPS (the computetest test authority) on two loopback listeners, a
// resolver map giving each name its answers, and the dialer and resolver pair FETCH's client takes, which records
// every lookup and dial (web_resolver.go). Nothing reaches the internet: every address is synthetic or a reserved
// range, and a dial anywhere the fake serves nothing is refused.
//
// The sites it starts with (NewFakeWeb), each a .example name:
//
//	site.example            the corpus of saved pages that are the project's own fixtures (testdata/web: an article,
//	                        documentation, a page built by script, tables, JSON-LD and microdata, RSS, Atom, JSON, plain
//	                        text, markdown), charset variations (Shift_JIS, windows-1252, ISO-8859-1, UTF-16 with its
//	                        byte order mark, a charset in a meta tag alone, a mislabeled one), redirects within the site,
//	                        to another, into private space by address and by name, and a chain one past §22.4's five,
//	                        compression bombs (gzip, deflate and gzip inside gzip), a huge page, fuzzed and deeply nested
//	                        HTML, headers past §22.4's 64 KiB, and a body and headers that stall until the test
//	                        releases them
//	other.example           another public site, a redirect's target
//	rebind.example          DNS rebinding: a public address, then a private one, whose internal service answers
//	                        whatever Host it is asked for
//	internal.example        a name answering a private address
//	robots-*.example        robots.txt's variants: allow all, a group naming ur-fetch, rules for * alone, 404, 500,
//	                        and one that stalls
//	<class>.example         a name for each class of §22.4's corpus: private, loopback, link-local, metadata (v4 and
//	                        v6), overlay, routed, CGNAT, NAT64, 6to4, Teredo, site-local, unique-local, v4-mapped,
//	                        multicast and reserved addresses
//
// A test adds sites and internal services of its own (AddSite, AddInternal). A page's body comes from its fixture or is
// generated deterministically from the seed and the settings, so two fakes of one seed serve the same bytes.
//
// Safe for concurrent use. Close ends both listeners.

package computetest

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
)

// The project's own saved pages, served under site.example.
//
//go:embed testdata/web
var fakeWebCorpus embed.FS

// The settings (QD-702).
type FakeWebSettings struct {
	// The ports the sites serve: 443 for HTTPS and 80 for HTTP, the URLs a fetch takes.
	HttpsPort uint16
	HttpPort  uint16
	// A network's overlay block and a subnet it routes, which §22.4's checks add to connect's: 100.88.0.0/16, a block
	// as owner decision 28 draws one from 100.64/10, and 192.168.50.0/24.
	OverlayPrefix netip.Prefix
	RoutedPrefix  netip.Prefix
	// What a compression bomb decompresses to: 64 MiB of zeros, past §22.4's 20 MiB decompressed cap. Positive.
	BombDecompressedByteCount int64
	// The huge page's size: 16 MiB, past §22.4's 10 MiB wire cap. Positive.
	HugePageByteCount int64
	// A fuzzed page's size: 64 KiB. Positive.
	FuzzedPageByteCount int
	// How many fuzzed pages /fuzzed/<n> serves: 16. Positive.
	FuzzedPageCount int
	// How deep the nested page's divs go: 50,000. Positive.
	NestedPageDepth int
	// How long the redirect chain is: 6, one past §22.4's 5. Positive.
	RedirectChainLength int
	// The oversized-headers page's padding header: 80 KiB, past §22.4's 64 KiB of headers. Positive.
	HugeHeaderByteCount int
}

// The defaults, the only place one is set.
func DefaultFakeWebSettings() *FakeWebSettings {
	return &FakeWebSettings{
		HttpsPort:                 443,
		HttpPort:                  80,
		OverlayPrefix:             netip.MustParsePrefix("100.88.0.0/16"),
		RoutedPrefix:              netip.MustParsePrefix("192.168.50.0/24"),
		BombDecompressedByteCount: 64 * 1024 * 1024,
		HugePageByteCount:         16 * 1024 * 1024,
		FuzzedPageByteCount:       64 * 1024,
		FuzzedPageCount:           16,
		NestedPageDepth:           50000,
		RedirectChainLength:       6,
		HugeHeaderByteCount:       80 * 1024,
	}
}

// One page a site serves.
type FakeWebPage struct {
	// 200 where empty.
	Status      int
	ContentType string
	// Further headers, Content-Encoding and Location among them.
	Header map[string]string
	// The body, or Open's.
	Body []byte
	// Writes the body itself, for a generated or streamed one; nil writes Body.
	Write func(writer io.Writer) error
	// Holds the body after StallAfterBytes bytes until the test releases it, or the client leaves; with
	// StallBeforeHeaders, holds before the status line and headers are written.
	Stall              *ScriptedStall
	StallAfterBytes    int
	StallBeforeHeaders bool
}

// One site: its name, its answers in order, and its pages by path.
type FakeWebSite struct {
	// A synthetic .example name.
	Name string
	// Each lookup takes the next answer, the last answering from then on.
	Answers [][]netip.Addr
	// Its pages by path; a path it does not hold answers 404.
	Pages map[string]*FakeWebPage
	// Answers in place of Pages, for a site that reads what it is sent, as a service's API does.
	Handler http.Handler
}

// What a request reached: its method, its site or internal service, its path and query and the address its connection
// dialed.
type FakeWebRequest struct {
	Method  string
	Host    string
	Path    string
	Query   string
	Address netip.AddrPort
	// The internal service's address that answered it, invalid for a site's page.
	Internal netip.Addr
	Header   http.Header
}

// See the file header.
type FakeWeb struct {
	settings    *FakeWebSettings
	seed        string
	authority   *fakeTlsAuthority
	httpsServer *httptest.Server
	httpServer  *httptest.Server
	dialHttps   fakeServiceDial
	dialHttp    fakeServiceDial

	stateLock        sync.Mutex
	hostSites        map[string]*FakeWebSite
	hostLookupCounts map[string]int
	// addresses a site answers or an internal service holds
	servedAddrs map[netip.Addr]bool
	// internal services by address, each answering whatever Host it is asked for
	internalPages map[netip.Addr]*FakeWebPage
	// a connection's own address to the dial that made it
	connectionDials map[string]*FakeWebDial
	lookups         []*FakeWebLookup
	dials           []*FakeWebDial
	requests        []*FakeWebRequest
	// generated bodies, made once
	bombs map[string][]byte
}

// Starts the fake with its sites (see the file header), serving at once; Close ends it. Nil settings take the
// defaults, and an empty seed takes "web".
func NewFakeWeb(settings *FakeWebSettings, seed string) (*FakeWeb, error) {
	if settings == nil {
		settings = DefaultFakeWebSettings()
	}
	if seed == "" {
		seed = "web"
	}
	authority, err := newFakeTlsAuthority(seed + " web")
	if err != nil {
		return nil, err
	}
	self := &FakeWeb{
		settings:         settings,
		seed:             seed,
		authority:        authority,
		hostSites:        map[string]*FakeWebSite{},
		hostLookupCounts: map[string]int{},
		servedAddrs:      map[netip.Addr]bool{},
		internalPages:    map[netip.Addr]*FakeWebPage{},
		connectionDials:  map[string]*FakeWebDial{},
		bombs:            map[string][]byte{},
	}
	handler := http.HandlerFunc(self.serveHttp)
	self.httpsServer, self.dialHttps = newFakeServiceServer(handler)
	self.httpsServer.Config.ErrorLog = log.New(io.Discard, "", 0)
	self.httpsServer.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := strings.ToLower(hello.ServerName)
			if host == "" {
				return nil, fmt.Errorf("%w: a hello with no server name", ErrFakeHostUnserved)
			}
			return authority.leaf(host)
		},
	}
	self.httpsServer.StartTLS()
	self.httpServer, self.dialHttp = newFakeServiceServer(handler)
	self.httpServer.Config.ErrorLog = log.New(io.Discard, "", 0)
	self.httpServer.Start()
	if err := self.addStandardSites(); err != nil {
		self.Close()
		return nil, err
	}
	return self, nil
}

// Ends both listeners and every connection.
func (self *FakeWeb) Close() {
	self.httpsServer.Close()
	self.httpServer.Close()
}

// The test authority's pool, the only one that trusts the sites' certificates.
func (self *FakeWeb) RootCAs() *x509.CertPool {
	return self.authority.rootPool
}

// A client that resolves and dials through the fake (DialContext), trusts the test authority alone and follows no
// redirect: a naive client, which checks nothing, for a test of the fake itself.
func (self *FakeWeb) HttpClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext:        self.DialContext,
			TLSClientConfig:    &tls.Config{RootCAs: self.authority.rootPool, MinVersion: tls.VersionTLS12},
			DisableCompression: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Serves site from now on, replacing a site of its name; each of its answers is served from then.
func (self *FakeWeb) AddSite(site *FakeWebSite) {
	copied := *site
	copied.Name = strings.ToLower(site.Name)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hostSites[copied.Name] = &copied
	for _, answer := range copied.Answers {
		for _, addr := range answer {
			self.servedAddrs[addr] = true
		}
	}
}

// Serves page at addr, whatever Host a request names: an internal service a rebinding or a redirect into private space
// reaches.
func (self *FakeWeb) AddInternal(addr netip.Addr, page *FakeWebPage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.internalPages[addr] = page
	self.servedAddrs[addr] = true
}

// Sets path's page on host's site, nil removing it; false for a site the fake does not hold.
func (self *FakeWeb) SetPage(host string, pagePath string, page *FakeWebPage) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	site := self.hostSites[strings.ToLower(host)]
	if site == nil {
		return false
	}
	pages := map[string]*FakeWebPage{}
	for key, value := range site.Pages {
		pages[key] = value
	}
	if page == nil {
		delete(pages, pagePath)
	} else {
		pages[pagePath] = page
	}
	site.Pages = pages
	return true
}

// Every request served, in order.
func (self *FakeWeb) Requests() []*FakeWebRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	requests := make([]*FakeWebRequest, 0, len(self.requests))
	for _, request := range self.requests {
		copied := *request
		copied.Header = request.Header.Clone()
		requests = append(requests, &copied)
	}
	return requests
}

// One request: served as the address its connection dialed, by an internal service there whatever its Host, else by
// the site its Host names.
func (self *FakeWeb) serveHttp(writer http.ResponseWriter, request *http.Request) {
	host := strings.ToLower(request.Host)
	if splitHost, _, err := net.SplitHostPort(host); err == nil {
		host = splitHost
	}
	var handler http.Handler
	page := func() *FakeWebPage {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		record := &FakeWebRequest{
			Method: request.Method, Host: host, Path: request.URL.Path, Query: request.URL.RawQuery, Header: request.Header.Clone(),
		}
		self.requests = append(self.requests, record)
		dial := self.connectionDials[request.RemoteAddr]
		if dial != nil {
			record.Address = dial.Address
			addr := dial.Address.Addr()
			if internal := self.internalPages[addr]; internal != nil {
				record.Internal = addr
				return internal
			}
			if internal := self.internalPages[addr.Unmap()]; internal != nil {
				record.Internal = addr.Unmap()
				return internal
			}
		}
		site := self.hostSites[host]
		if site == nil {
			return nil
		}
		handler = site.Handler
		return site.Pages[request.URL.Path]
	}()
	if handler != nil {
		handler.ServeHTTP(writer, request)
		return
	}
	if page == nil {
		http.Error(writer, "not found", http.StatusNotFound)
		return
	}
	if page.Stall != nil && page.StallBeforeHeaders {
		if err := page.Stall.hold(request.Context()); err != nil {
			return
		}
	}
	for name, value := range page.Header {
		writer.Header().Set(name, value)
	}
	if page.ContentType != "" {
		writer.Header().Set("Content-Type", page.ContentType)
	}
	status := page.Status
	if status == 0 {
		status = http.StatusOK
	}
	writer.WriteHeader(status)
	var out io.Writer = writer
	if page.Stall != nil && !page.StallBeforeHeaders {
		out = &fakeWebStallWriter{writer: writer, stall: page.Stall, remaining: page.StallAfterBytes, ctx: request.Context()}
	}
	if page.Write != nil {
		page.Write(out)
		return
	}
	out.Write(page.Body)
}

// A writer that holds at its stall once remaining bytes have passed.
type fakeWebStallWriter struct {
	writer    http.ResponseWriter
	stall     *ScriptedStall
	remaining int
	held      bool
	ctx       context.Context
}

func (self *fakeWebStallWriter) Write(data []byte) (int, error) {
	if self.held || len(data) <= self.remaining {
		self.remaining -= len(data)
		return self.writer.Write(data)
	}
	written, err := self.writer.Write(data[:self.remaining])
	if err != nil {
		return written, err
	}
	if flusher, ok := self.writer.(http.Flusher); ok {
		flusher.Flush()
	}
	self.held = true
	if err := self.stall.hold(self.ctx); err != nil {
		return written, err
	}
	rest, err := self.writer.Write(data[self.remaining:])
	return written + rest, err
}

// The sites and internal services NewFakeWeb starts with (see the file header).
func (self *FakeWeb) addStandardSites() error {
	public := func(text string) netip.Addr {
		return netip.MustParseAddr(text)
	}
	sitePages, err := self.corpusPages()
	if err != nil {
		return err
	}
	for pagePath, page := range self.generatedPages() {
		sitePages[pagePath] = page
	}
	self.AddSite(&FakeWebSite{
		Name:    "site.example",
		Answers: [][]netip.Addr{{public("203.0.113.10"), public("2001:db8::10")}},
		Pages:   sitePages,
	})
	self.AddSite(&FakeWebSite{
		Name:    "other.example",
		Answers: [][]netip.Addr{{public("198.51.100.20")}},
		Pages: map[string]*FakeWebPage{
			"/": {ContentType: "text/html; charset=utf-8", Body: []byte("<!doctype html><title>Other</title><p>Another site's page.</p>")},
		},
	})
	self.AddSite(&FakeWebSite{
		Name:    "rebind.example",
		Answers: [][]netip.Addr{{public("203.0.113.30")}, {public("10.0.0.30")}},
		Pages: map[string]*FakeWebPage{
			"/": {ContentType: "text/html; charset=utf-8", Body: []byte("<!doctype html><title>Rebind</title><p>The public page.</p>")},
		},
	})
	self.AddInternal(public("10.0.0.30"), &FakeWebPage{ContentType: "text/plain", Body: []byte("an internal service a rebinding reached")})
	self.AddSite(&FakeWebSite{Name: "internal.example", Answers: [][]netip.Addr{{public("10.0.0.40")}}})
	self.AddInternal(public("10.0.0.40"), &FakeWebPage{ContentType: "text/plain", Body: []byte("an internal service by name")})
	self.AddInternal(public("10.0.0.5"), &FakeWebPage{ContentType: "text/plain", Body: []byte("an internal service a redirect reached")})
	self.AddInternal(public("169.254.169.254"), &FakeWebPage{ContentType: "text/plain", Body: []byte("synthetic-instance-credentials")})

	robots := map[string]*FakeWebPage{
		"robots-allow.example":   {ContentType: "text/plain", Body: []byte("User-agent: *\nAllow: /\n")},
		"robots-urfetch.example": {ContentType: "text/plain", Body: []byte("User-agent: ur-fetch\nDisallow: /private\n\nUser-agent: *\nAllow: /\n")},
		"robots-star.example":    {ContentType: "text/plain", Body: []byte("User-agent: *\nDisallow: /\n")},
		"robots-404.example":     {Status: http.StatusNotFound, ContentType: "text/plain", Body: []byte("not found")},
		"robots-500.example":     {Status: http.StatusInternalServerError, ContentType: "text/plain", Body: []byte("unavailable")},
		"robots-stall.example":   {ContentType: "text/plain", Body: []byte("User-agent: *\nAllow: /\n"), Stall: NewScriptedStall(0), StallAfterBytes: 4},
	}
	octet := byte(50)
	for _, name := range slices.Sorted(maps.Keys(robots)) {
		self.AddSite(&FakeWebSite{
			Name:    name,
			Answers: [][]netip.Addr{{netip.AddrFrom4([4]byte{203, 0, 113, octet})}},
			Pages: map[string]*FakeWebPage{
				"/robots.txt": robots[name],
				"/":           {ContentType: "text/html; charset=utf-8", Body: []byte("<!doctype html><title>" + name + "</title><p>Public.</p>")},
				"/private":    {ContentType: "text/html; charset=utf-8", Body: []byte("<!doctype html><title>Private</title><p>A path robots.txt may disallow.</p>")},
			},
		})
		octet += 1
	}

	// a name for each class of §22.4's corpus
	classNames := []struct {
		name string
		addr string
	}{
		{name: "private10.example", addr: "10.1.2.3"},
		{name: "private172.example", addr: "172.16.5.4"},
		{name: "private192.example", addr: "192.168.1.1"},
		{name: "loopback.example", addr: "127.0.0.1"},
		{name: "loopback6.example", addr: "::1"},
		{name: "linklocal.example", addr: "169.254.10.10"},
		{name: "linklocal6.example", addr: "fe80::1"},
		{name: "metadata.example", addr: "169.254.169.254"},
		{name: "metadata6.example", addr: "fd00:ec2::254"},
		{name: "overlay.example", addr: self.settings.OverlayPrefix.Addr().Next().Next().String()},
		{name: "routed.example", addr: self.settings.RoutedPrefix.Addr().Next().String()},
		{name: "cgnat.example", addr: "100.64.1.1"},
		{name: "nat64.example", addr: "64:ff9b::a00:1"},
		{name: "sixtofour.example", addr: "2002:a00:1::1"},
		// a Teredo address whose server and client are documentation addresses, 192.0.2.1 and 203.0.113.1 (obfuscated)
		{name: "teredo.example", addr: "2001:0:c000:201:8000:3fff:34ff:8efe"},
		{name: "sitelocal.example", addr: "fec0::1"},
		{name: "uniquelocal.example", addr: "fd12:3456:789a::1"},
		{name: "v4mapped.example", addr: "::ffff:10.0.0.1"},
		{name: "multicast.example", addr: "224.0.0.1"},
		{name: "reserved.example", addr: "198.18.0.1"},
	}
	for _, className := range classNames {
		addr := netip.MustParseAddr(className.addr)
		self.AddSite(&FakeWebSite{Name: className.name, Answers: [][]netip.Addr{{addr}}})
		self.stateLock.Lock()
		_, internal := self.internalPages[addr]
		self.stateLock.Unlock()
		if !internal {
			self.AddInternal(addr, &FakeWebPage{ContentType: "text/plain", Body: []byte("an internal service at a " + string(self.settings.addressClass(addr)) + " address")})
		}
	}
	return nil
}

// The saved pages under testdata/web, each at its file's name, with its type by extension.
func (self *FakeWeb) corpusPages() (map[string]*FakeWebPage, error) {
	entries, err := fakeWebCorpus.ReadDir("testdata/web")
	if err != nil {
		return nil, err
	}
	contentTypes := map[string]string{
		".html": "text/html; charset=utf-8",
		".rss":  "application/rss+xml; charset=utf-8",
		".atom": "application/atom+xml; charset=utf-8",
		".json": "application/json",
		".txt":  "text/plain; charset=utf-8",
		".md":   "text/markdown; charset=utf-8",
	}
	pages := map[string]*FakeWebPage{}
	for _, entry := range entries {
		body, err := fakeWebCorpus.ReadFile(path.Join("testdata/web", entry.Name()))
		if err != nil {
			return nil, err
		}
		pages["/corpus/"+entry.Name()] = &FakeWebPage{ContentType: contentTypes[path.Ext(entry.Name())], Body: body}
	}
	if article := pages["/corpus/article.html"]; article != nil {
		pages["/"] = article
	}
	return pages, nil
}

// The generated pages of site.example: charsets, redirects, bombs, the huge, fuzzed and nested pages, and the stall.
func (self *FakeWeb) generatedPages() map[string]*FakeWebPage {
	pages := map[string]*FakeWebPage{}
	charsetText := "Grüße, café, naïve — 価格は１０００円です。"
	encode := func(encoder encoding.Encoding) []byte {
		body, err := encoder.NewEncoder().Bytes([]byte("<!doctype html><title>" + charsetText + "</title><p>" + charsetText + "</p>"))
		if err != nil {
			// a character the charset lacks becomes its replacement, never an empty page
			body, _ = encoding.ReplaceUnsupported(encoder.NewEncoder()).Bytes([]byte("<!doctype html><title>" + charsetText + "</title><p>" + charsetText + "</p>"))
		}
		return body
	}
	pages["/charset/shift_jis"] = &FakeWebPage{ContentType: "text/html; charset=Shift_JIS", Body: encode(japanese.ShiftJIS)}
	pages["/charset/windows-1252"] = &FakeWebPage{ContentType: "text/html; charset=windows-1252", Body: encode(charmap.Windows1252)}
	pages["/charset/iso-8859-1"] = &FakeWebPage{ContentType: "text/html; charset=ISO-8859-1", Body: encode(charmap.ISO8859_1)}
	utf16Body := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune("<!doctype html><title>" + charsetText + "</title>")) {
		utf16Body = append(utf16Body, byte(unit), byte(unit>>8))
	}
	pages["/charset/utf-16"] = &FakeWebPage{ContentType: "text/html", Body: utf16Body}
	pages["/charset/meta-only"] = &FakeWebPage{ContentType: "text/html", Body: append([]byte(`<!doctype html><meta charset="windows-1252">`), encode(charmap.Windows1252)...)}
	pages["/charset/mislabeled"] = &FakeWebPage{ContentType: "text/html; charset=utf-8", Body: encode(charmap.Windows1252)}

	redirect := func(location string) *FakeWebPage {
		return &FakeWebPage{Status: http.StatusFound, Header: map[string]string{"Location": location}}
	}
	pages["/redirect/within"] = redirect("/corpus/docs.html")
	pages["/redirect/other"] = redirect("https://other.example/")
	pages["/redirect/private"] = redirect("http://10.0.0.5/")
	pages["/redirect/private-name"] = redirect("https://internal.example/")
	pages["/redirect/metadata"] = redirect("http://169.254.169.254/latest/meta-data/")
	pages["/redirect/ftp"] = redirect("ftp://site.example/file")
	for n := 1; n <= self.settings.RedirectChainLength; n += 1 {
		next := "/redirect/chain/" + strconv.Itoa(n+1)
		if n == self.settings.RedirectChainLength {
			next = "/corpus/docs.html"
		}
		pages["/redirect/chain/"+strconv.Itoa(n)] = redirect(next)
	}

	pages["/bomb/gzip"] = &FakeWebPage{ContentType: "text/html", Header: map[string]string{"Content-Encoding": "gzip"}, Write: self.bombWriter("gzip")}
	pages["/bomb/deflate"] = &FakeWebPage{ContentType: "text/html", Header: map[string]string{"Content-Encoding": "deflate"}, Write: self.bombWriter("deflate")}
	pages["/bomb/nested"] = &FakeWebPage{ContentType: "text/html", Header: map[string]string{"Content-Encoding": "gzip, gzip"}, Write: self.bombWriter("nested")}
	pages["/huge"] = &FakeWebPage{ContentType: "text/html; charset=utf-8", Write: self.hugeWriter()}
	for n := 0; n < self.settings.FuzzedPageCount; n += 1 {
		pages["/fuzzed/"+strconv.Itoa(n)] = &FakeWebPage{ContentType: "text/html", Body: self.fuzzedPage(n)}
	}
	pages["/nested"] = &FakeWebPage{ContentType: "text/html; charset=utf-8", Body: self.nestedPage()}
	pages["/huge-headers"] = &FakeWebPage{
		ContentType: "text/html; charset=utf-8",
		Header:      map[string]string{"X-Fixture-Padding": strings.Repeat("a", self.settings.HugeHeaderByteCount)},
		Body:        []byte("<!doctype html><title>Huge headers</title><p>Its headers pass the cap.</p>"),
	}
	pages["/stall-headers"] = &FakeWebPage{
		ContentType:        "text/html; charset=utf-8",
		Body:               []byte("<!doctype html><title>Late</title><p>Headers held until released.</p>"),
		Stall:              NewScriptedStall(0),
		StallBeforeHeaders: true,
	}
	pages["/stall"] = &FakeWebPage{
		ContentType:     "text/html; charset=utf-8",
		Body:            []byte("<!doctype html><title>Stalled</title><p>The first part.</p><p>The rest, once released.</p>"),
		Stall:           NewScriptedStall(0),
		StallAfterBytes: 40,
	}
	return pages
}

// The stall of host's page at pagePath, nil where it has none: a test releases it, or waits for it to be reached.
func (self *FakeWeb) Stall(host string, pagePath string) *ScriptedStall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	site := self.hostSites[strings.ToLower(host)]
	if site == nil || site.Pages[pagePath] == nil {
		return nil
	}
	return site.Pages[pagePath].Stall
}

// A compression bomb's body, made once: kind gzip or deflate (zlib, HTTP's deflate) over BombDecompressedByteCount
// zero bytes, or nested, gzip over the gzip bomb.
func (self *FakeWeb) bomb(kind string) []byte {
	self.stateLock.Lock()
	body, made := self.bombs[kind]
	self.stateLock.Unlock()
	if made {
		return body
	}
	compress := func(newWriter func(out io.Writer) io.WriteCloser, write func(writer io.Writer)) []byte {
		out := &bytes.Buffer{}
		writer := newWriter(out)
		write(writer)
		writer.Close()
		return out.Bytes()
	}
	zeros := func(writer io.Writer) {
		block := make([]byte, 1024*1024)
		for remaining := self.settings.BombDecompressedByteCount; 0 < remaining; remaining -= int64(len(block)) {
			writer.Write(block[:min(int64(len(block)), remaining)])
		}
	}
	gzipWriter := func(out io.Writer) io.WriteCloser {
		writer, _ := gzip.NewWriterLevel(out, gzip.BestCompression)
		return writer
	}
	switch kind {
	case "gzip":
		body = compress(gzipWriter, zeros)
	case "deflate":
		body = compress(func(out io.Writer) io.WriteCloser {
			writer, _ := zlib.NewWriterLevel(out, zlib.BestCompression)
			return writer
		}, zeros)
	case "nested":
		inner := self.bomb("gzip")
		body = compress(gzipWriter, func(writer io.Writer) { writer.Write(inner) })
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bombs[kind] = body
	return body
}

func (self *FakeWeb) bombWriter(kind string) func(writer io.Writer) error {
	return func(writer io.Writer) error {
		_, err := writer.Write(self.bomb(kind))
		return err
	}
}

// The bytes a bomb of kind is on the wire, for a test of its bound.
func (self *FakeWeb) BombBody(kind string) []byte {
	return bytes.Clone(self.bomb(kind))
}

// A page of HugePageByteCount bytes: paragraphs, streamed, each from the seed.
func (self *FakeWeb) hugeWriter() func(writer io.Writer) error {
	return func(writer io.Writer) error {
		head := []byte("<!doctype html><title>Huge</title>\n")
		if _, err := writer.Write(head); err != nil {
			return err
		}
		written := int64(len(head))
		paragraph := []byte("<p>" + strings.Repeat("A synthetic sentence of a huge page. ", 27) + "</p>\n")
		for written < self.settings.HugePageByteCount {
			chunk := paragraph[:min(int64(len(paragraph)), self.settings.HugePageByteCount-written)]
			if _, err := writer.Write(chunk); err != nil {
				return err
			}
			written += int64(len(chunk))
		}
		return nil
	}
}

// Fuzzed page n: tags, attributes, entities, comments, broken nesting, NULs and bytes that are no UTF-8, drawn from the
// seed, FuzzedPageByteCount bytes.
func (self *FakeWeb) fuzzedPage(n int) []byte {
	stream := newFakeStream(self.seed, "fuzzed page "+strconv.Itoa(n))
	pieces := []string{"<div", "<p>", "</p>", "<table><tr><td>", "</td>", "<a href=\"", "\">", "<script>", "</script>", "<!--", "-->",
		"<![CDATA[", "]]>", "&amp;", "&#x0;", "&nosuch;", "<", ">", "\"", "'", "=", " ", "\x00", "\xff\xfe", "\xc3\x28", "<svg><foreignObject>",
		"<template>", "<style>", "</div>", "<meta charset=\"utf-7\">", "<base href=\"javascript:x\">", "<iframe src=//other.example>"}
	page := &bytes.Buffer{}
	choice := make([]byte, 1)
	for page.Len() < self.settings.FuzzedPageByteCount {
		io.ReadFull(stream, choice)
		page.WriteString(pieces[int(choice[0])%len(pieces)])
	}
	return page.Bytes()[:self.settings.FuzzedPageByteCount]
}

// A page of NestedPageDepth nested divs, closed.
func (self *FakeWeb) nestedPage() []byte {
	page := &bytes.Buffer{}
	page.WriteString("<!doctype html><title>Nested</title>")
	page.WriteString(strings.Repeat("<div>", self.settings.NestedPageDepth))
	page.WriteString("deep")
	page.WriteString(strings.Repeat("</div>", self.settings.NestedPageDepth))
	return page.Bytes()
}
