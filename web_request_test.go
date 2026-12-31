//go:build !ios_extension && !sidecar_http

// One request of ur bash's curl through the fetcher's way out (web_request.go), on computetest.FakeWeb behind the loopback
// session of fetch_get_test.go.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
)

// A request for a page of the fake web, over TLS.
func testWebRequest(host string, target string, headers ...string) *sidecar.WebRequest {
	return &sidecar.WebRequest{Method: "GET", IsSecure: true, Host: host, Port: 443, Target: target, Version: "1.1",
		Headers: append([]string{"Host: " + host}, headers...)}
}

// Sends the request through the world's session, and answers all that came back.
func (self *testFetchWorld) exchange(request *sidecar.WebRequest, robots bool) (string, error) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testFetchWait)
	defer cancel()
	answer, err := self.client.Exchange(ctx, request, &sidecar.WebExchangeArgs{
		Open: func(context.Context) (sidecar.FetchSession, error) { return self.session, nil }, Robots: robots})
	if err != nil {
		return "", err
	}
	defer answer.Stream.Close()
	content, err := io.ReadAll(answer.Stream)
	return string(content), err
}

// What is asked goes as it is written, and what is answered comes back with its status line and its headers.
func TestWebExchangeIsByteForByte(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	request := testWebRequest("other.example", "/?a=%20b", "User-Agent: curl/8.14.1", "x-Odd:  two  spaces", "Connection: close")
	content, err := world.exchange(request, false)
	connect.AssertEqual(t, err, nil)
	if !strings.HasPrefix(content, "HTTP/1.1 200 OK\r\n") || !strings.Contains(content, "\r\n\r\n<!doctype html><title>Other</title>") {
		t.Errorf("answered %q", content)
	}
	connect.AssertEqual(t, string(request.Head()), "GET /?a=%20b HTTP/1.1\r\nHost: other.example\r\nUser-Agent: curl/8.14.1\r\nx-Odd:  two  spaces\r\nConnection: close\r\n\r\n")
	served := world.requests("other.example")
	if len(served) != 1 || served[0].Query != "a=%20b" || served[0].Header.Get("X-Odd") != "two  spaces" || served[0].Header.Get("Accept-Encoding") != "" {
		t.Errorf("the site was asked %+v", served)
	}
	if !world.session.ended() {
		t.Error("the session outlives its answer")
	}

	// over plain http what is written can be read back
	plain := testWebRequest("other.example", "/", "Content-Length: 5", "Connection: close")
	plain.Method, plain.IsSecure, plain.Port, plain.Body, plain.BodyByteCount = "POST", false, 80, strings.NewReader("a=b&c"), 5
	if _, err := world.exchange(plain, false); err != nil {
		t.Fatal(err)
	}
	conns := world.session.dialed()
	connect.AssertEqual(t, string(conns[len(conns)-1].request()), string(plain.Head())+"a=b&c")
}

// An address inside a private network is never dialed, by its number, by a name, or by a name that led to a public one the
// time before.
func TestWebExchangeKeepsToPublicAddresses(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	for _, host := range []string{"internal.example", "loopback.example", "metadata.example", "overlay.example", "v4mapped.example", "127.0.0.1", "10.0.0.5", "::1", "169.254.169.254"} {
		if _, err := world.exchange(testWebRequest(host, "/"), false); sidecar.FetchCodeOf(err) != string(sidecar.SidecarEgressCodeAddressRefused) {
			t.Errorf("%s: %v", host, err)
		}
	}
	if content, err := world.exchange(testWebRequest("rebind.example", "/", "Connection: close"), false); err != nil || !strings.Contains(content, "The public page.") {
		t.Errorf("a public address: %q %v", content, err)
	}
	if _, err := world.exchange(testWebRequest("rebind.example", "/"), false); sidecar.FetchCodeOf(err) != string(sidecar.SidecarEgressCodeAddressRefused) {
		t.Errorf("a name that leads inside now: %v", err)
	}
	lookups := len(world.web.Lookups())
	mail := testWebRequest("site.example", "/")
	mail.Port = 25
	if _, err := world.exchange(mail, false); sidecar.FetchCodeOf(err) != string(sidecar.SidecarEgressCodePortRefused) || len(world.web.Lookups()) != lookups {
		t.Errorf("port 25: %v", err)
	}
	world.noNonPublicDial()
}

// No part of a request can bring a line, a header or a second request of its own.
func TestWebExchangeRefusesWhatWouldSplitIt(t *testing.T) {
	world := newTestFetchWorld(t, func(settings *sidecar.FetchSettings) { settings.WebHeadMaxByteCount = 300 })
	for name, edit := range map[string]func(request *sidecar.WebRequest){
		"a line in a header":   func(request *sidecar.WebRequest) { request.Headers = []string{"X-A: b\r\nX-C: d"} },
		"a newline alone":      func(request *sidecar.WebRequest) { request.Headers = []string{"X-A: b\nX-C: d"} },
		"a zero byte":          func(request *sidecar.WebRequest) { request.Headers = []string{"X-A: b\x00"} },
		"no header":            func(request *sidecar.WebRequest) { request.Headers = []string{"X-A"} },
		"a header's name":      func(request *sidecar.WebRequest) { request.Headers = []string{"X A: b"} },
		"a line in the method": func(request *sidecar.WebRequest) { request.Method = "GET / HTTP/1.1\r\nX-A: b\r\n\r\nGET" },
		"a line in the path":   func(request *sidecar.WebRequest) { request.Target = "/ HTTP/1.1\r\nX-A: b" },
		"a space in the path":  func(request *sidecar.WebRequest) { request.Target = "/a b" },
		"another host":         func(request *sidecar.WebRequest) { request.Host = "site.example/@other.example" },
		"no host":              func(request *sidecar.WebRequest) { request.Host = "" },
		"another version":      func(request *sidecar.WebRequest) { request.Version = "1.1\r\nX-A: b" },
		"too much":             func(request *sidecar.WebRequest) { request.Headers = []string{"X-A: " + strings.Repeat("b", 300)} },
	} {
		request := testWebRequest("site.example", "/")
		edit(request)
		if _, err := world.exchange(request, false); sidecar.FetchCodeOf(err) != sidecar.FetchCodeUrlRefused {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(world.web.Dials()) != 0 {
		t.Error("a request that was refused was sent")
	}
}

// What an agent reads by itself asks robots.txt first. What a person does, doesn't.
func TestWebExchangeRobots(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	private := testWebRequest("robots-urfetch.example", "/private", "Connection: close")
	if _, err := world.exchange(private, true); sidecar.FetchCodeOf(err) != sidecar.FetchCodeRobotsDisallowed {
		t.Errorf("a page the site keeps from ur-fetch: %v", err)
	}
	if content, err := world.exchange(testWebRequest("robots-urfetch.example", "/", "Connection: close"), true); err != nil || !strings.HasPrefix(content, "HTTP/1.1 200") {
		t.Errorf("a page that it doesn't: %q %v", content, err)
	}
	connect.AssertEqual(t, world.paths("robots-urfetch.example"), []string{"/robots.txt", "/"})
	if content, err := world.exchange(private, false); err != nil || !strings.HasPrefix(content, "HTTP/1.1 200") {
		t.Errorf("for a person: %q %v", content, err)
	}
	connect.AssertEqual(t, world.paths("robots-urfetch.example"), []string{"/robots.txt", "/", "/private"})
}

// A site whose certificate nobody vouches for is told by curl's words for it, before anything is sent.
func TestWebExchangeCertificate(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	stranger, err := sidecar.NewFetchClient(&sidecar.FetchClientArgs{Settings: world.settings, Clock: world.clock})
	connect.AssertEqual(t, err, nil)
	world.client = stranger
	if _, err := world.exchange(testWebRequest("site.example", "/"), false); sidecar.FetchCodeOf(err) != sidecar.FetchCodeCertificate ||
		!strings.Contains(err.Error(), "SSL certificate problem: ") {
		t.Errorf("an unknown authority: %v", err)
	}
	if served := world.requests("site.example"); len(served) != 0 {
		t.Errorf("the site was asked %v", served)
	}
}

// An answer outlives the call that began it, and ends with the life that it is given.
func TestWebExchangeLife(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	life, end := context.WithCancel(context.Background())
	defer end()
	ctx, cancel := context.WithTimeout(context.Background(), testFetchWait)
	answer, err := world.client.Exchange(ctx, testWebRequest("other.example", "/"), &sidecar.WebExchangeArgs{
		Open: func(context.Context) (sidecar.FetchSession, error) { return world.session, nil }, Life: life})
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	start := make([]byte, len("HTTP/1.1 200"))
	if _, err := io.ReadFull(answer.Stream, start); err != nil || string(start) != "HTTP/1.1 200" {
		t.Errorf("after the call: %q %v", start, err)
	}
	// the site keeps the connection, so only the life's end ends the answer
	end()
	if _, err := io.Copy(io.Discard, answer.Stream); err == nil {
		t.Error("an answer that was cut reads as a whole one")
	}
	answer.Stream.Close()
	if !world.session.ended() {
		t.Error("the session outlives its answer")
	}
}

// Whatever may change something at the site is a send, a method in a header among it.
func TestWebRequestSends(t *testing.T) {
	for name, each := range map[string]struct {
		method  string
		headers []string
		body    int64
		want    bool
	}{
		"get":               {method: "GET"},
		"head":              {method: "HEAD"},
		"options":           {method: "OPTIONS"},
		"a header":          {method: "GET", headers: []string{"Authorization: Bearer a"}},
		"post":              {method: "POST", want: true},
		"another word":      {method: "PROPFIND", want: true},
		"small letters":     {method: "get", want: true},
		"a get with a body": {method: "GET", body: 3, want: true},
		"chunks":            {method: "GET", body: -1, want: true},
		"another method":    {method: "GET", headers: []string{"x-HTTP-method-override : DELETE"}, want: true},
		"an upgrade":        {method: "GET", headers: []string{"Upgrade: websocket"}, want: true},
	} {
		request := testWebRequest("site.example", "/", each.headers...)
		request.Method, request.BodyByteCount = each.method, each.body
		if got := request.Sends(); got != each.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestWebRequestAddress(t *testing.T) {
	for want, request := range map[string]*sidecar.WebRequest{
		"https://site.example/a?b":       {IsSecure: true, Host: "site.example", Port: 443, Target: "/a?b"},
		"https://site.example:8443/":     {IsSecure: true, Host: "site.example", Port: 8443, Target: "/"},
		"http://site.example:443/":       {Host: "site.example", Port: 443, Target: "/"},
		"http://[2001:db8::1]:8080/x":    {Host: "2001:db8::1", Port: 8080, Target: "/x"},
		"http://203.0.113.10/robots.txt": {Host: "203.0.113.10", Port: 80, Target: "/robots.txt"},
	} {
		connect.AssertEqual(t, request.Address(), want)
	}
}

// Which hosts are this computer and its network, by how they are written, and where their names lead.
func TestWebLocalHosts(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "LocalHost.": true, "app.localhost": true, "nas": true, "printer.local": true, "127.0.0.1": true, "127.9.9.9": true, "10.0.0.5": true, "192.168.1.1": true,
		"0.0.0.0": true, "::1": true, "fe80::1": true, "fd00::1": true, "::ffff:127.0.0.1": true, "": false, ".": false, "site.example": false, "local": true,
		"localhost.example": false, "203.0.113.10": false, "2001:db8::1": false, "10.0.0.5.example": false,
	} {
		if got := sidecar.WebIsLocalHost(host); got != want {
			t.Errorf("%q: %v", host, got)
		}
	}
	lookUp := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "nas":
			return []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("10.0.0.7")}, nil
		case "shop":
			return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
		}
		return nil, errors.New("asked for " + host)
	}
	for host, want := range map[string]string{"localhost": "[127.0.0.1 ::1]", "a.localhost": "[127.0.0.1 ::1]", "10.0.0.5": "[10.0.0.5]", "NAS": "[10.0.0.7]"} {
		if got, err := sidecar.WebLocalAddresses(t.Context(), host, lookUp); err != nil || fmt.Sprint(got) != want {
			t.Errorf("%s: %v, %v", host, got, err)
		}
	}
	if _, err := sidecar.WebLocalAddresses(t.Context(), "shop", lookUp); sidecar.FetchCodeOf(err) != sidecar.FetchCodeDenied {
		t.Errorf("a name without a dot that leads to a public address: %v", err)
	}
}
