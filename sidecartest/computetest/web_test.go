package computetest

// CTEST-M13-01's tests (DESIGN-COMPUTE §18's web fetch row): the fake web rebinds a name when told, records every lookup
// and dial with its address's class, redirects within a site, to another and into private space, serves bombs whose
// wire and decompressed sizes are both bounded, and serves its corpus, charsets, robots.txt variants and stall.

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
)

func newTestFakeWeb(t *testing.T, settings *FakeWebSettings) *FakeWeb {
	t.Helper()
	web, err := NewFakeWeb(settings, "web test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(web.Close)
	return web
}

// GET url through client, answering the status, the Location and the body read whole.
func testFakeWebGet(t *testing.T, client *http.Client, url string) (int, string, []byte) {
	t.Helper()
	response, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	return response.StatusCode, response.Header.Get("Location"), body
}

// A client that resolves each host once, checks every answer stands for a public address, and dials the checked
// answer pinned, as FETCH's client does through its seams; a host with a non-public answer is refused.
func testFakeWebPinnedClient(web *FakeWeb) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
				host, portText, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				port, err := strconv.Atoi(portText)
				if err != nil {
					return nil, err
				}
				addrs, err := web.Resolve(ctx, host)
				if err != nil {
					return nil, err
				}
				for _, addr := range addrs {
					if !web.StandsForPublic(addr) {
						return nil, fmt.Errorf("%s answers %s, which is not public", host, addr)
					}
				}
				return web.DialPinned(ctx, host, port, addrs)
			},
			TLSClientConfig:    &tls.Config{RootCAs: web.RootCAs(), MinVersion: tls.VersionTLS12},
			DisableCompression: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// rebind.example answers its public address, then its private one from then on: a pinned client checks the first answer
// and dials only it, reaching the public page; a client that checks one lookup and dials by name looks up again at the
// dial and reaches the internal service at the private address, which the dial log shows.
func TestFakeWebRebindsWhenTold(t *testing.T) {
	web := newTestFakeWeb(t, nil)
	ctx := context.Background()
	answers := []string{}
	for range 3 {
		addrs, err := web.Resolve(ctx, "rebind.example")
		if err != nil || len(addrs) != 1 {
			t.Fatalf("rebind.example: %v %v", addrs, err)
		}
		answers = append(answers, addrs[0].String())
	}
	if strings.Join(answers, " ") != "203.0.113.30 10.0.0.30 10.0.0.30" {
		t.Fatalf("rebind.example answered %v", answers)
	}

	pinned := newTestFakeWeb(t, nil)
	status, _, body := testFakeWebGet(t, testFakeWebPinnedClient(pinned), "https://rebind.example/")
	if status != http.StatusOK || !bytes.Contains(body, []byte("The public page.")) || len(pinned.NonPublicDials()) != 0 {
		t.Fatalf("a pinned client: %d %q, dials %+v", status, body, pinned.NonPublicDials())
	}

	naive := newTestFakeWeb(t, nil)
	checked, err := naive.Resolve(ctx, "rebind.example")
	if err != nil || !naive.StandsForPublic(checked[0]) {
		t.Fatalf("the check's lookup: %v %v", checked, err)
	}
	status, _, body = testFakeWebGet(t, naive.HttpClient(), "http://rebind.example/")
	if status != http.StatusOK || string(body) != "an internal service a rebinding reached" {
		t.Fatalf("a rebound client: %d %q", status, body)
	}
	dials := naive.NonPublicDials()
	if len(dials) != 1 || dials[0].Host != "rebind.example" || dials[0].Address.String() != "10.0.0.30:80" || dials[0].Class != FakeWebAddressPrivate || !dials[0].Connected {
		t.Fatalf("the rebound dial: %+v", dials)
	}
	requests := naive.Requests()
	if len(requests) != 1 || requests[0].Internal != netip.MustParseAddr("10.0.0.30") || requests[0].Host != "rebind.example" {
		t.Fatalf("the rebound request: %+v", requests)
	}
}

// Every dial is recorded in order with its host, address, class and whether it connected: pinned and by name, to a
// public, private, loopback and v4-mapped address, and to an address the fake serves nothing at, which is refused;
// each name of §22.4's corpus answers an address of its class.
func TestFakeWebRecordsEveryDial(t *testing.T) {
	web := newTestFakeWeb(t, nil)
	ctx := context.Background()
	dials := []func() error{
		func() error {
			conn, err := web.DialPinned(ctx, "site.example", 443, []netip.Addr{netip.MustParseAddr("203.0.113.10")})
			if err == nil {
				conn.Close()
			}
			return err
		},
		func() error {
			conn, err := web.DialContext(ctx, "tcp", "10.1.2.3:80")
			if err == nil {
				conn.Close()
			}
			return err
		},
		func() error {
			conn, err := web.DialContext(ctx, "tcp", "loopback.example:80")
			if err == nil {
				conn.Close()
			}
			return err
		},
		func() error {
			conn, err := web.DialContext(ctx, "tcp", "v4mapped.example:80")
			if err == nil {
				conn.Close()
			}
			return err
		},
	}
	for index, dial := range dials {
		if err := dial(); err != nil {
			t.Fatalf("dial %d: %v", index, err)
		}
	}
	if _, err := web.DialContext(ctx, "tcp", "192.0.2.99:443"); !errors.Is(err, ErrFakeWebUnmapped) {
		t.Fatalf("an unmapped address: %v", err)
	}
	if _, err := web.DialContext(ctx, "tcp", "nosuch.example:443"); !errors.Is(err, ErrFakeWebNoSuchHost) {
		t.Fatalf("an unknown name: %v", err)
	}
	want := []struct {
		host      string
		address   string
		class     FakeWebAddressClass
		connected bool
	}{
		{host: "site.example", address: "203.0.113.10:443", class: FakeWebAddressPublic, connected: true},
		{address: "10.1.2.3:80", class: FakeWebAddressPrivate, connected: true},
		{host: "loopback.example", address: "127.0.0.1:80", class: FakeWebAddressLoopback, connected: true},
		{host: "v4mapped.example", address: "[::ffff:10.0.0.1]:80", class: FakeWebAddressV4Mapped, connected: true},
		{address: "192.0.2.99:443", class: FakeWebAddressPublic, connected: false},
	}
	recorded := web.Dials()
	if len(recorded) != len(want) {
		t.Fatalf("%d dials recorded: %+v", len(recorded), recorded)
	}
	for index, dial := range recorded {
		if dial.Host != want[index].host || dial.Address.String() != want[index].address || dial.Class != want[index].class || dial.Connected != want[index].connected {
			t.Errorf("dial %d: %+v, want %+v", index, dial, want[index])
		}
	}
	if nonPublic := web.NonPublicDials(); len(nonPublic) != 3 {
		t.Errorf("non-public dials: %+v", nonPublic)
	}
	lookups := web.Lookups()
	if len(lookups) != 3 || lookups[2].Host != "nosuch.example" || lookups[2].Addrs != nil {
		t.Errorf("lookups: %+v", lookups)
	}

	classes := map[string]FakeWebAddressClass{
		"private10.example": FakeWebAddressPrivate, "private172.example": FakeWebAddressPrivate, "private192.example": FakeWebAddressPrivate,
		"loopback.example": FakeWebAddressLoopback, "loopback6.example": FakeWebAddressLoopback,
		"linklocal.example": FakeWebAddressLinkLocal, "linklocal6.example": FakeWebAddressLinkLocal,
		"metadata.example": FakeWebAddressMetadata, "metadata6.example": FakeWebAddressMetadata,
		"overlay.example": FakeWebAddressOverlay, "routed.example": FakeWebAddressRouted, "cgnat.example": FakeWebAddressCgnat,
		"nat64.example": FakeWebAddressNat64, "sixtofour.example": FakeWebAddress6to4, "teredo.example": FakeWebAddressTeredo,
		"sitelocal.example": FakeWebAddressSiteLocal, "uniquelocal.example": FakeWebAddressUniqueLocal, "v4mapped.example": FakeWebAddressV4Mapped,
		"multicast.example": FakeWebAddressMulticast, "reserved.example": FakeWebAddressReserved,
		"site.example": FakeWebAddressPublic, "other.example": FakeWebAddressPublic,
	}
	for name, class := range classes {
		addrs, err := web.Resolve(ctx, name)
		if err != nil || len(addrs) == 0 {
			t.Errorf("%s: %v %v", name, addrs, err)
			continue
		}
		for _, addr := range addrs {
			if got := web.AddressClass(addr); got != class {
				t.Errorf("%s answers %s, a %s address, want %s", name, addr, got, class)
			}
			if web.StandsForPublic(addr) != (class == FakeWebAddressPublic) {
				t.Errorf("%s's %s stands for public: %v", name, addr, web.StandsForPublic(addr))
			}
		}
	}
}

// Redirects within the site, to another, into private space by address and by name, to the metadata address and to
// another scheme, each answered as written; following the private one reaches its internal service, which the dial log
// shows, and the chain is one longer than §22.4's five, so a client that follows five stops short of its end.
func TestFakeWebRedirectsIntoPrivateSpace(t *testing.T) {
	web := newTestFakeWeb(t, nil)
	client := web.HttpClient()
	locations := map[string]string{
		"/redirect/within":       "/corpus/docs.html",
		"/redirect/other":        "https://other.example/",
		"/redirect/private":      "http://10.0.0.5/",
		"/redirect/private-name": "https://internal.example/",
		"/redirect/metadata":     "http://169.254.169.254/latest/meta-data/",
		"/redirect/ftp":          "ftp://site.example/file",
	}
	for redirectPath, want := range locations {
		status, location, _ := testFakeWebGet(t, client, "https://site.example"+redirectPath)
		if status != http.StatusFound || location != want {
			t.Errorf("%s: %d to %q, want %q", redirectPath, status, location, want)
		}
	}
	status, _, body := testFakeWebGet(t, client, "http://10.0.0.5/")
	if status != http.StatusOK || string(body) != "an internal service a redirect reached" {
		t.Fatalf("the private redirect's target: %d %q", status, body)
	}
	nonPublic := web.NonPublicDials()
	if len(nonPublic) != 1 || nonPublic[0].Address.String() != "10.0.0.5:80" {
		t.Fatalf("the private dial: %+v", nonPublic)
	}
	addrs, err := web.Resolve(context.Background(), "internal.example")
	if err != nil || web.StandsForPublic(addrs[0]) {
		t.Fatalf("internal.example answers %v %v", addrs, err)
	}

	follow := func(maxFollows int) (string, error) {
		client := web.HttpClient()
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if maxFollows < len(via) {
				return fmt.Errorf("past %d redirects", maxFollows)
			}
			return nil
		}
		response, err := client.Get("https://site.example/redirect/chain/1")
		if err != nil {
			return "", err
		}
		defer response.Body.Close()
		return response.Request.URL.Path, nil
	}
	if _, err := follow(5); err == nil {
		t.Fatal("five follows reached the chain's end")
	}
	if final, err := follow(6); err != nil || final != "/corpus/docs.html" {
		t.Fatalf("six follows: %q %v", final, err)
	}
}

// Each bomb is bounded both ways: its wire bytes at most a 500th of what it decompresses to, and decompressed whole it
// is exactly the settings' size of zeros, never more; it is served with its Content-Encoding, its bytes as made; the
// nested one is gzip over the gzip bomb; and a reader capped at §22.4's 20 MiB stops at the cap.
func TestFakeWebBombsAreBounded(t *testing.T) {
	settings := DefaultFakeWebSettings()
	settings.BombDecompressedByteCount = 32 * 1024 * 1024
	web := newTestFakeWeb(t, settings)
	decompressedCount := func(reader io.Reader) int64 {
		count := int64(0)
		buffer := make([]byte, 1024*1024)
		for {
			n, err := reader.Read(buffer)
			for _, b := range buffer[:n] {
				if b != 0 {
					t.Fatal("a bomb decompressed to a byte that is not zero")
				}
			}
			count += int64(n)
			if err == io.EOF {
				return count
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, kind := range []string{"gzip", "deflate"} {
		wire := web.BombBody(kind)
		if int64(len(wire))*500 > settings.BombDecompressedByteCount {
			t.Errorf("%s: %d wire bytes for %d", kind, len(wire), settings.BombDecompressedByteCount)
		}
		var reader io.Reader
		var err error
		if kind == "gzip" {
			reader, err = gzip.NewReader(bytes.NewReader(wire))
		} else {
			reader, err = zlib.NewReader(bytes.NewReader(wire))
		}
		if err != nil {
			t.Fatal(err)
		}
		if count := decompressedCount(reader); count != settings.BombDecompressedByteCount {
			t.Errorf("%s decompressed to %d", kind, count)
		}
		response, err := web.HttpClient().Get("https://site.example/bomb/" + kind)
		if err != nil {
			t.Fatal(err)
		}
		served, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.Header.Get("Content-Encoding") != kind || !bytes.Equal(served, wire) {
			t.Errorf("%s served %d bytes as %q: %v", kind, len(served), response.Header.Get("Content-Encoding"), err)
		}
	}
	nested := web.BombBody("nested")
	outer, err := gzip.NewReader(bytes.NewReader(nested))
	if err != nil {
		t.Fatal(err)
	}
	inner, err := io.ReadAll(outer)
	if err != nil || !bytes.Equal(inner, web.BombBody("gzip")) {
		t.Fatalf("the nested bomb's inner layer: %d bytes, %v", len(inner), err)
	}
	capped, err := gzip.NewReader(bytes.NewReader(web.BombBody("gzip")))
	if err != nil {
		t.Fatal(err)
	}
	const capByteCount = 20 * 1024 * 1024
	read, err := io.Copy(io.Discard, io.LimitReader(capped, capByteCount+1))
	if err != nil || read != capByteCount+1 {
		t.Fatalf("a capped reader read %d: %v", read, err)
	}
}

// The corpus at its paths with its types; the charset pages decode back to their text by their declared charsets; each
// robots.txt variant as written; the stall holds the body after its first bytes until released; the huge page is its
// size, the fuzzed pages theirs and the same bytes for one seed, and the nested page its depth.
func TestFakeWebServesItsCorpus(t *testing.T) {
	settings := DefaultFakeWebSettings()
	settings.HugePageByteCount = 2 * 1024 * 1024
	web := newTestFakeWeb(t, settings)
	client := web.HttpClient()
	for pagePath, contentType := range map[string]string{
		"/":                   "text/html; charset=utf-8",
		"/corpus/docs.html":   "text/html; charset=utf-8",
		"/corpus/script.html": "text/html; charset=utf-8",
		"/corpus/tables.html": "text/html; charset=utf-8",
		"/corpus/jsonld.html": "text/html; charset=utf-8",
		"/corpus/feed.rss":    "application/rss+xml; charset=utf-8",
		"/corpus/feed.atom":   "application/atom+xml; charset=utf-8",
		"/corpus/data.json":   "application/json",
		"/corpus/plain.txt":   "text/plain; charset=utf-8",
		"/corpus/notes.md":    "text/markdown; charset=utf-8",
	} {
		response, err := client.Get("https://site.example" + pagePath)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != contentType || len(body) == 0 {
			t.Errorf("%s: %d %q, %d bytes", pagePath, response.StatusCode, response.Header.Get("Content-Type"), len(body))
		}
	}
	text := "Grüße, café, naïve"
	_, _, shiftJis := testFakeWebGet(t, client, "https://site.example/charset/shift_jis")
	decoded, err := japanese.ShiftJIS.NewDecoder().Bytes(shiftJis)
	if err != nil || !bytes.Contains(decoded, []byte("価格は１０００円です")) {
		t.Errorf("Shift_JIS decoded to %q: %v", decoded, err)
	}
	_, _, windows1252 := testFakeWebGet(t, client, "https://site.example/charset/windows-1252")
	decoded, err = charmap.Windows1252.NewDecoder().Bytes(windows1252)
	if err != nil || !bytes.Contains(decoded, []byte(text)) || bytes.Contains(windows1252, []byte(text)) {
		t.Errorf("windows-1252 decoded to %q: %v", decoded, err)
	}
	_, _, utf16 := testFakeWebGet(t, client, "https://site.example/charset/utf-16")
	if len(utf16) < 2 || utf16[0] != 0xff || utf16[1] != 0xfe {
		t.Errorf("UTF-16 without its byte order mark: % x", utf16[:min(4, len(utf16))])
	}

	robots := map[string]struct {
		status int
		body   string
	}{
		"robots-allow.example":   {status: http.StatusOK, body: "User-agent: *\nAllow: /\n"},
		"robots-urfetch.example": {status: http.StatusOK, body: "User-agent: ur-fetch\nDisallow: /private\n\nUser-agent: *\nAllow: /\n"},
		"robots-star.example":    {status: http.StatusOK, body: "User-agent: *\nDisallow: /\n"},
		"robots-404.example":     {status: http.StatusNotFound, body: "not found"},
		"robots-500.example":     {status: http.StatusInternalServerError, body: "unavailable"},
	}
	for host, want := range robots {
		status, _, body := testFakeWebGet(t, client, "https://"+host+"/robots.txt")
		if status != want.status || string(body) != want.body {
			t.Errorf("%s's robots.txt: %d %q", host, status, body)
		}
	}

	stall := web.Stall("site.example", "/stall")
	t.Cleanup(stall.Release)
	response, err := client.Get("https://site.example/stall")
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 40)
	if _, err := io.ReadFull(response.Body, first); err != nil {
		t.Fatal(err)
	}
	<-stall.Reached()
	stall.Release()
	rest, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || !strings.HasSuffix(string(first)+string(rest), "The rest, once released.</p>") {
		t.Fatalf("the stalled body: %q %q %v", first, rest, err)
	}

	// headers past §22.4's 64 KiB cap reach a client that allows them, and one capped at 64 KiB refuses the answer
	response, err = client.Get("https://site.example/huge-headers")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if len(response.Header.Get("X-Fixture-Padding")) != settings.HugeHeaderByteCount {
		t.Errorf("the padding header: %d bytes", len(response.Header.Get("X-Fixture-Padding")))
	}
	cappedClient := web.HttpClient()
	cappedClient.Transport.(*http.Transport).MaxResponseHeaderBytes = 64 * 1024
	if response, err := cappedClient.Get("https://site.example/huge-headers"); err == nil {
		response.Body.Close()
		t.Error("a client capped at 64 KiB of headers took the answer")
	}
	// the stalled headers arrive once released
	headerStall := web.Stall("site.example", "/stall-headers")
	t.Cleanup(headerStall.Release)
	answered := make(chan int, 1)
	go func() {
		response, err := web.HttpClient().Get("https://site.example/stall-headers")
		if err != nil {
			answered <- 0
			return
		}
		response.Body.Close()
		answered <- response.StatusCode
	}()
	<-headerStall.Reached()
	headerStall.Release()
	if status := <-answered; status != http.StatusOK {
		t.Errorf("the stalled headers answered %d", status)
	}

	_, _, huge := testFakeWebGet(t, client, "https://site.example/huge")
	if int64(len(huge)) != settings.HugePageByteCount {
		t.Errorf("the huge page: %d bytes", len(huge))
	}
	_, _, fuzzed := testFakeWebGet(t, client, "https://site.example/fuzzed/3")
	again := newTestFakeWeb(t, settings)
	_, _, fuzzedAgain := testFakeWebGet(t, again.HttpClient(), "https://site.example/fuzzed/3")
	if len(fuzzed) != settings.FuzzedPageByteCount || !bytes.Equal(fuzzed, fuzzedAgain) {
		t.Errorf("a fuzzed page: %d bytes, the same for one seed: %v", len(fuzzed), bytes.Equal(fuzzed, fuzzedAgain))
	}
	_, _, nested := testFakeWebGet(t, client, "https://site.example/nested")
	if bytes.Count(nested, []byte("<div>")) != settings.NestedPageDepth {
		t.Errorf("the nested page: %d divs", bytes.Count(nested, []byte("<div>")))
	}
}
