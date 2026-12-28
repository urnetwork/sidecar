//go:build !ios_extension && !sidecar_http

// A request's client trace and the requests its dial makes (http_request_trace.go): what the tests of the dials share, and
// a plan's own transport. A connection's egress and its refresh are in oauth_egress_test.go and oauth_strict_test.go.

package sidecar

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sync/atomic"
	"testing"
)

// A request of a dial's own on the dial's ctx, as the write of a chosen exit to evs is one, answered in memory.
func DialsOwnRequestForTest(ctx context.Context) error {
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			if _, err := http.ReadRequest(bufio.NewReader(far)); err == nil {
				io.WriteString(far, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
			}
		}()
		return near, nil
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://store.example/record", nil)
	if err != nil {
		return err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return err
	}
	return response.Body.Close()
}

// ctx with a trace that counts the connections its request was given.
func CountConnectionsForTest(ctx context.Context) (context.Context, *atomic.Int64) {
	count := &atomic.Int64{}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { count.Add(1) }}), count
}

// The context hides the trace alone: a value and the end are the parent's, and a trace set under it hears its own request.
func TestWithoutClientTraceKeepsTheContext(t *testing.T) {
	type valueKey struct{}
	parent, cancel := context.WithCancel(context.WithValue(t.Context(), valueKey{}, "kept"))
	defer cancel()
	if withoutClientTrace(parent) != parent {
		t.Fatal("a context with no trace was wrapped")
	}
	traced, outer := CountConnectionsForTest(parent)
	hidden := withoutClientTrace(traced)
	inner, own := CountConnectionsForTest(hidden)
	if err := DialsOwnRequestForTest(inner); err != nil {
		t.Fatal(err)
	}
	if outer.Load() != 0 || own.Load() != 1 {
		t.Fatalf("the outer trace heard %d connections and the request's own %d", outer.Load(), own.Load())
	}
	cancel()
	if hidden.Value(valueKey{}) != "kept" || !errors.Is(hidden.Err(), context.Canceled) {
		t.Fatal("the context lost its value or its end")
	}
}

// A plan's window whose opening makes a request of its own, and by which no connection to the company comes about.
type testOwnRequestWindow struct {
	ServiceEgressDialSession
	t *testing.T
}

// See ServiceEgressDialer: the window itself.
func (self *testOwnRequestWindow) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	return self, DialsOwnRequestForTest(ctx)
}

// See ServiceEgressDialSession.
func (self *testOwnRequestWindow) Exit() (Id, string) { return Id{1}, "ca" }

// See ServiceEgressDialSession.
func (self *testOwnRequestWindow) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, DialsOwnRequestForTest(ctx)
}

// See ServiceEgressDialSession.
func (self *testOwnRequestWindow) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if err := DialsOwnRequestForTest(ctx); err != nil {
		self.t.Error(err)
	}
	return nil, errors.New("the company refused the connection")
}

// See ServiceEgressDialSession.
func (self *testOwnRequestWindow) Close() error { return nil }

// A plan's request the company took no connection for never left, whatever requests opening its exit made: a renewal's token
// is unspent, and the login stays.
func TestPlanRequestThatNeverLeftShowsNoConnection(t *testing.T) {
	source, err := NewPlanDefinitionsForTest([]byte(testPlansLine), 7)
	if err != nil {
		t.Fatal(err)
	}
	window := &testOwnRequestWindow{t: t}
	dialer := &ModelEgressDialer{settings: DefaultPlanSettings(), clock: clockOrReal(nil), route: func(context.Context, *modelEgressRequest) (ServiceEgressDialer, string, error) {
		return window, "", nil
	}}
	transport := &planModelTransport{store: &PlanStore{definitions: source}, dialer: dialer, planId: PlanIdGrok, choice: ModelEgressAuto, definition: source.definitions.Get(PlanIdGrok)}
	ctx, connections := CountConnectionsForTest(t.Context())
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://issuer.device.example/token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(request); err == nil {
		t.Fatal("a refused connection answered")
	}
	if count := connections.Load(); count != 0 {
		t.Fatalf("a request that never left was shown %d connections", count)
	}
}
