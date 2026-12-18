//go:build js && sidecar_page && !ios_extension && !sidecar_http

// The Worker sees a real fetch implementation under legs_test.go's harness. Only the
// in-memory carrier below may see these requests, including robots and refused hops.
package sidecar

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"syscall/js"
	"testing"
)

// A site reachable only by the session's synthetic public address. Never dials a socket.
type testPageFetchSession struct {
	offline bool
	dials   atomic.Int32
}

// The test network treats its configured service address as internal.
func (self *testPageFetchSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	addr := netip.MustParseAddr("192.0.2.80")
	switch host {
	case "internal.example":
		addr = netip.MustParseAddr("192.0.2.81")
	case "article.example":
	default:
		return nil, errors.New("unexpected page site")
	}
	check := &EgressAddressCheck{NetworkPrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.81/32")}}
	return check.CheckAll([]netip.Addr{addr})
}

// One HTTP connection for exactly the public name and the checked address.
func (self *testPageFetchSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	self.dials.Add(1)
	if self.offline || host != "article.example" || port != 80 || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("192.0.2.80")}) {
		return nil, errors.New("no transport on the page")
	}
	client, site := net.Pipe()
	go func() {
		defer site.Close()
		request, err := http.ReadRequest(bufio.NewReader(site))
		if err != nil {
			return
		}
		defer request.Body.Close()
		if request.Method != http.MethodGet || request.Host != "article.example" || request.Header.Get("Cookie") != "" || request.Header.Get("Authorization") != "" {
			return
		}
		var contentType, body string
		switch request.URL.RequestURI() {
		case "/robots.txt":
			contentType, body = "text/plain", "User-agent: *\nAllow: /\n"
		case "/story":
			contentType, body = "text/html", "<html><head><title>Field notes</title></head><body><article><h1>Ridges</h1><p>Several willow trees are visible from this ridge, along the old road to the coast.</p></article></body></html>"
		default:
			return
		}
		fmt.Fprintf(site, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", contentType, len(body), body)
	}()
	return client, nil
}

// Each connection ends after one request.
func (self *testPageFetchSession) Close() error { return nil }

// Exercise robots, extraction and an overlay refusal before a dial through the Worker's HTTP stack.
func TestFetchOnPageLeg(t *testing.T) {
	client, err := NewFetchClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	session := &testPageFetchSession{}
	page, err := client.Get(t.Context(), "http://article.example/story", session)
	if err != nil {
		t.Fatal(err)
	}
	if page.Title != "Field notes" || !strings.Contains(page.Text, "willow trees") || !page.Insecure || session.dials.Load() != 2 {
		t.Fatalf("extracted %q and %q with %d dials", page.Title, page.Text, session.dials.Load())
	}
	_, err = client.Get(t.Context(), "http://internal.example/story", session)
	if FetchCodeOf(err) != string(SidecarEgressCodeAddressRefused) || session.dials.Load() != 2 {
		t.Fatalf("internal address got %v and %d total dials", err, session.dials.Load())
	}
}

// Require an observable Worker stub, since node by itself disables fetch in Go.
func testPageFetchWitness(t *testing.T) js.Value {
	t.Helper()
	calls := js.Global().Get("workerFetchCalls")
	if calls.IsUndefined() {
		t.Skip("needs the Worker harness")
	}
	calls.Set("length", 0)
	return calls
}

// A missing exit and a failed carrier cannot fall through to the browser.
func TestFetchPageNeverUsesBrowserFetch(t *testing.T) {
	calls := testPageFetchWitness(t)
	client, err := NewFetchClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(t.Context(), "http://article.example/story", nil); FetchCodeOf(err) != FetchCodeUnreachable {
		t.Fatalf("without a session got %v", err)
	}
	session := &testPageFetchSession{offline: true}
	if _, err := client.Get(t.Context(), "http://article.example/story", session); err == nil || session.dials.Load() == 0 {
		t.Fatalf("offline carrier got %v and %d dials", err, session.dials.Load())
	}
	if calls.Length() != 0 {
		t.Fatal("a refused carrier reached the browser")
	}
}

// A stored direct link cannot send its private path or its authorization to browser fetch.
// The same page prohibition applies to explicit device preferences for remote models.
func TestCalendarLinkSecretStaysInWorker(t *testing.T) {
	calls := testPageFetchWitness(t)
	dialer, err := newSidecarServiceEgressDirect(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	egress, err := NewServiceEgress(&ServiceEgressArgs{Dialer: dialer})
	if err != nil {
		t.Fatal(err)
	}
	session, err := egress.Session(&ServiceEgressSessionArgs{
		Policy: &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressDirect},
		Hosts:  []*ServiceEgressHost{{Name: "calendar.example", Port: 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	request, err := http.NewRequestWithContext(t.Context(), "GET", "https://calendar.example/links/synthetic/event.ics", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer synthetic")
	if response, err := session.Do(request); err == nil || response != nil || !errors.Is(err, ErrServiceEgressUnavailable) {
		t.Fatalf("calendar direct request got %v", err)
	}
	if calls.Length() != 0 {
		t.Fatal("calendar link escaped to browser fetch")
	}
	models := &HarnessModelsKey{Egress: map[string]ModelEgress{"provider": ModelEgressDevice}}
	for _, plan := range []bool{false, true} {
		if models.ModelEgressFor("provider", plan) != ModelEgressAuto {
			t.Fatal("a page reached a device route")
		}
	}
}
