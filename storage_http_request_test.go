//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// net/http serving local synthetic store streams and deterministic fragments
// on an isolated acceptor. Only the isolated fixture supplies carrier evidence.
package sidecar

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	testStorageRequestGet  = "GET /a HTTP/1.1\r\nHost: evs-store.invalid\r\n\r\n"
	testStorageRequestPost = "POST /b HTTP/1.1\r\nHost: evs-store.invalid\r\nContent-Length: 5\r\n\r\n\r\n\r\nx"
	testStorageRequestLast = "GET /z HTTP/1.1\r\nHost: evs-store.invalid\r\nConnection: close\r\n\r\n"
)

// The socket and storage listener wrappers used by the holder. No external
// server, keys, user data, timers or names are needed.
func testStorageRequestConn(stream *SubprotocolStream) *storageListenConn {
	transport := &socketListenerStream{listener: &SocketListener{}, stream: newSubprotocolSocketStream(stream)}
	socket := newSocketConn(transport, &SocketAddr{}, &SocketAddr{}, &protocol.SocketTicket{Name: SocketStoreName}, nil)
	return &storageListenConn{SocketConn: socket, listener: &StorageListener{}}
}

// Serve one preloaded stream through the real StoreOpen replay, service
// handoff and net/http parser. The final request asks for connection close.
// StateClosed is the barrier after which no further observation can arrive.
func testStorageRequestServe(t *testing.T, wire string, short bool, responseCount int, handle func(*http.Request, int)) []storageHttpRequestInterval {
	t.Helper()
	return testStorageRequestServeResults(t, wire, short, responseCount, 8, func(request *http.Request, results <-chan storageHttpRequestInterval) {
		handle(request, len(results))
	})
}

// Let a handler check the result channel before its first response write.
func testStorageRequestServeResults(t *testing.T, wire string, short bool, responseCount, resultCount int, handle func(*http.Request, <-chan storageHttpRequestInterval)) []storageHttpRequestInterval {
	t.Helper()
	_, holder, dialer := newTestStreamSides(t, nil)
	incoming := testStreamAccepting(t, holder, testDeliveryTarget)
	header := StoreOpenHeader(protocol.StoreOpenKind_STORE_OPEN_HTTP)
	client, accepted := testStreamOpen(t, dialer, holder, incoming, &StreamOpenRequest{Target: testDeliveryTarget, EarlyData: header[:]})
	defer client.Close()
	defer accepted.Close()
	tracked := testStorageRequestConn(accepted)
	tracked.listener.clock = holder.clock
	tracked.listener.headerTimeout = testStorageHeaderTimeout
	got, err := tracked.listener.readStoreOpen(tracked)
	if err != nil || got != header {
		t.Fatalf("StoreOpen %x, %v", got, err)
	}
	opened := &storageOpenedConn{storageListenConn: tracked, header: got}
	service := &StorageService{listener: newStorageStreamListener()}
	closed := make(chan struct{})
	var results <-chan storageHttpRequestInterval
	server := &http.Server{
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return WithStoragePeer(ctx, conn.(*storageStreamConn).peer)
		},
		ConnState: func(conn net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				close(closed)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if peer, ok := StoragePeerOf(r.Context()); !ok || peer.Position != 17 {
				t.Error("lost original peer")
			}
			handle(r, results)
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	results = observeStorageHttpRequests(server, storageHttpRequestSettings{pendingRequestCount: 8, resultCount: resultCount})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(service.listener)
	}()
	defer func() {
		service.listener.Close()
		server.Close()
		<-done
	}()
	if n, err := io.WriteString(client, wire); n != len(wire) || err != nil {
		t.Fatalf("write %d, %v", n, err)
	}
	if short {
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	if err := service.ServeStream(t.Context(), opened, &StoragePeer{Position: 17}); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	for range responseCount {
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatalf("response %d", response.StatusCode)
		}
	}
	testAwait(t, closed, "holder connection closed")
	var intervals []storageHttpRequestInterval
	for len(results) > 0 {
		intervals = append(intervals, <-results)
	}
	return intervals
}

// All requests are in one write. The first body contains a header terminator.
// The handler reads it, explicitly closes the second body and leaves the third
// for net/http to drain. Every positive body waits for reuse.
func TestStorageHttpRequestPipeline(t *testing.T) {
	parts := []string{
		testStorageRequestGet, testStorageRequestPost,
		"PUT /c HTTP/1.1\r\nHost: evs-store.invalid\r\ncontent-length: 2\r\n\r\nok",
		"POST /d HTTP/1.1\r\nHost: evs-store.invalid\r\nContent-Length: 1\r\n\r\nx",
		testStorageRequestLast,
	}
	intervals := testStorageRequestServe(t, strings.Join(parts, ""), false, len(parts), func(request *http.Request, published int) {
		want := map[string]int{"/a": 1, "/b": 1, "/c": 2, "/d": 3, "/z": 5}
		if published != want[request.URL.Path] {
			t.Errorf("%s saw %d intervals", request.URL.Path, published)
		}
		switch request.URL.Path {
		case "/a", "/z":
			if request.Body != http.NoBody {
				t.Error("changed an empty body")
			}
		case "/b":
			data, err := io.ReadAll(request.Body)
			if err != nil || string(data) != "\r\n\r\nx" {
				t.Errorf("read %q, %v", data, err)
			}
		case "/c":
			if err := request.Body.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	if len(intervals) != len(parts) {
		t.Fatalf("got %d intervals", len(intervals))
	}
	offset := uint64(2)
	for i, interval := range intervals {
		end := offset + uint64(len(parts[i]))
		if interval.ordinal != uint64(i+1) || interval.start.offset != offset || interval.end.offset != end ||
			interval.start.owner != intervals[0].start.owner || interval.end.owner != interval.start.owner ||
			interval.beforeHandler != (i == 0 || i == len(parts)-1) || interval.bytes() != nil {
			t.Fatalf("request %d interval %+v", i, interval)
		}
		offset = end
	}
}

// Unsupported requests continue to reach their handler. A fully buffered
// body closed on a terminal connection and a truncated body stay unavailable.
func TestStorageHttpRequestUnavailable(t *testing.T) {
	const header = "POST /b HTTP/1.1\r\nHost: evs-store.invalid\r\nConnection: close\r\n"
	for _, test := range []struct {
		name, wire, want  string
		short, closeEarly bool
	}{
		{name: "chunked", wire: header + "Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", want: "ok"},
		{name: "close", wire: header + "Content-Length: 2\r\n\r\nok", closeEarly: true},
		{name: "terminal", wire: header + "Content-Length: 2\r\n\r\nok", want: "ok"},
		{name: "incomplete", wire: header + "Content-Length: 4\r\n\r\nok", want: "ok", short: true},
		{name: "version", wire: "GET /a HTTP/1.0\r\nHost: evs-store.invalid\r\n\r\n"},
		{name: "upgrade", wire: header + "Upgrade: test\r\n\r\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			intervals := testStorageRequestServe(t, test.wire, test.short, 1, func(r *http.Request, published int) {
				called = true
				if test.closeEarly {
					if err := r.Body.Close(); err != nil {
						t.Error(err)
					}
					return
				}
				data, err := io.ReadAll(r.Body)
				if string(data) != test.want || test.short && !errors.Is(err, io.ErrUnexpectedEOF) || !test.short && err != nil {
					t.Errorf("body %q, %v", data, err)
				}
			})
			if !called || len(intervals) != 0 {
				t.Fatalf("handler called %v, intervals %+v", called, intervals)
			}
		})
	}
}

// An isolated acceptor with a real stream buffer and synthetic carrier inputs.
// Explicit server callbacks let the fixture control the instant of each read.
func testStorageRequestAcceptor(t *testing.T, settings storageHttpRequestSettings) (*SubprotocolStream, *storageHttpRequestConn, <-chan storageHttpRequestInterval) {
	t.Helper()
	header := StoreOpenHeader(protocol.StoreOpenKind_STORE_OPEN_HTTP)
	pair := newTestStreamPair(t, testStreamSettings(), header[:])
	if _, err := pair.acceptor.accept(); err != nil {
		t.Fatal(err)
	}
	s := newSubprotocolStream(&Subprotocol{log: NewNoopLogger()}, &streamPeer{}, pair.acceptor.streamId, pair.acceptor)
	s.identity = &SubprotocolPeerIdentity{}
	s.target = testDeliveryTarget
	s.delivery = newStorageHttpDelivery(s, header[:])
	tracked := testStorageRequestConn(s)
	if _, err := ReadStoreOpen(tracked); err != nil {
		t.Fatal(err)
	}
	opened := &storageOpenedConn{storageListenConn: tracked, header: header}
	if _, err := ReadStoreOpen(opened); err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.NotFoundHandler()}
	results := observeStorageHttpRequests(server, settings)
	conn := &storageStreamConn{Conn: opened, peer: &StoragePeer{}}
	server.ConnContext(t.Context(), conn)
	observed, ok := conn.Conn.(*storageHttpRequestConn)
	if !ok {
		t.Fatal("missing holder observation")
	}
	return s, observed, results
}

// One actual net/http request parsed separately from a deterministic wire fixture.
func testStorageRequestParsed(t *testing.T, wire string) *http.Request {
	t.Helper()
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Body.Close() })
	return r
}

// Every byte can come from a new carrier. A background read of the first
// successor byte belongs to that successor even before the previous idle hook.
func TestStorageHttpRequestFragments(t *testing.T) {
	s, conn, results := testStorageRequestAcceptor(t, storageHttpRequestSettings{pendingRequestCount: 2, resultCount: 2})
	feed := func(b byte, carrier connect.ReceiveCarrier) {
		s.receive(&protocol.StreamData{Offset: s.state.receivedOffset, Data: []byte{b}}, carrier)
		var got [1]byte
		if n, err := conn.Read(got[:]); n != 1 || err != nil || got[0] != b {
			t.Fatalf("read %d, %v, %x", n, err, got)
		}
	}
	request := testStorageRequestParsed(t, testStorageRequestPost)
	for i := range len(testStorageRequestPost) {
		carrier := connect.ReceiveCarrierDirect
		if i%2 == 0 {
			carrier = connect.ReceiveCarrierRelay
		}
		feed(testStorageRequestPost[i], carrier)
		if i+1 == len(testStorageRequestPost)-5 {
			conn.queue.bind(request)
		}
	}
	if _, err := io.Copy(io.Discard, request.Body); err != nil {
		t.Fatal(err)
	}
	feed(testStorageRequestGet[0], connect.ReceiveCarrierDirect)
	if len(results) != 0 {
		t.Fatal("raw bytes or body EOF published before idle")
	}
	conn.queue.transition(http.StateIdle)
	for i := 1; i < len(testStorageRequestGet); i++ {
		feed(testStorageRequestGet[i], connect.ReceiveCarrierDirect)
	}
	conn.queue.bind(testStorageRequestParsed(t, testStorageRequestGet))
	conn.queue.transition(http.StateIdle)
	if len(results) != 2 {
		t.Fatalf("got %d intervals", len(results))
	}
	first, second := <-results, <-results
	if first.end != second.start || first.beforeHandler || !second.beforeHandler || second.bytes() == nil {
		t.Fatal("lost or reassigned the pipelined byte")
	}
	size := uint64(len(testStorageRequestPost))
	testDeliveryBytes(t, first.start, first.end, (size+1)/2, size/2)
	testDeliveryBytes(t, second.start, second.end, 0, uint64(len(testStorageRequestGet)))
}

// If a previous carrier run is already lost, the later saved prefix can
// anchor a new interval. A full queue drops evidence without changing reads.
func TestStorageHttpRequestLimits(t *testing.T) {
	for _, test := range []struct {
		name             string
		pending, results int
		mixed            bool
		want             []uint64
	}{
		{name: "lost cut", pending: 3, results: 3, mixed: true, want: []uint64{3}},
		{name: "pending limit", pending: 2, results: 3, want: []uint64{1, 2}},
		{name: "result limit", pending: 3, results: 1, want: []uint64{1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, conn, results := testStorageRequestAcceptor(t, storageHttpRequestSettings{pendingRequestCount: test.pending, resultCount: test.results})
			for i := range 3 {
				carrier := connect.ReceiveCarrierRelay
				if test.mixed && i == 1 {
					carrier = connect.ReceiveCarrierDirect
				}
				s.receive(&protocol.StreamData{Offset: s.state.receivedOffset, Data: []byte(testStorageRequestGet)}, carrier)
			}
			wire := strings.Repeat(testStorageRequestGet, 3)
			data := make([]byte, len(wire))
			if _, err := io.ReadFull(conn, data); err != nil || string(data) != wire {
				t.Fatalf("read %q, %v", data, err)
			}
			for range 3 {
				conn.queue.bind(testStorageRequestParsed(t, testStorageRequestGet))
				conn.queue.transition(http.StateIdle)
			}
			if len(results) != len(test.want) {
				t.Fatalf("got %d intervals", len(results))
			}
			for _, ordinal := range test.want {
				interval := <-results
				if interval.ordinal != ordinal {
					t.Fatalf("ordinal %d, want %d", interval.ordinal, ordinal)
				}
				testDeliveryBytes(t, interval.start, interval.end, uint64(len(testStorageRequestGet)), 0)
			}
		})
	}
}

// A valid but unsupported chunked body and its successor still reach the
// ordinary handlers. No bytes inside the chunked message can re-anchor a cut.
func TestStorageHttpRequestStopsAtUnsupported(t *testing.T) {
	chunked := "POST /b HTTP/1.1\r\nHost: evs-store.invalid\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
	var paths []string
	got := testStorageRequestServe(t, testStorageRequestGet+chunked+testStorageRequestLast, false, 3, func(r *http.Request, published int) {
		paths = append(paths, r.URL.Path)
		data, err := io.ReadAll(r.Body)
		if err != nil || (r.URL.Path == "/b" && string(data) != "ok") || published != 1 {
			t.Errorf("path %s body %q, %v with %d published", r.URL.Path, data, err, published)
		}
	})
	if strings.Join(paths, ",") != "/a,/b,/z" || len(got) != 1 || got[0].end.offset != 2+uint64(len(testStorageRequestGet)) {
		t.Fatalf("calls %v, intervals %+v", paths, got)
	}
}

// Neither a missing handler dispatch nor a parser disagreement or a partial
// body can turn buffered data into an interval, even on a later idle signal.
func TestStorageHttpRequestLifecycle(t *testing.T) {
	for _, mode := range []string{"skipped dispatch", "different length", "partial body", "hijacked"} {
		t.Run(mode, func(t *testing.T) {
			s, conn, results := testStorageRequestAcceptor(t, storageHttpRequestSettings{pendingRequestCount: 2, resultCount: 2})
			wire := testStorageRequestPost
			if mode == "partial body" {
				wire = wire[:len(wire)-1]
			}
			s.receive(&protocol.StreamData{Offset: s.state.receivedOffset, Data: []byte(wire)}, connect.ReceiveCarrierRelay)
			if _, err := io.ReadFull(conn, make([]byte, len(wire))); err != nil {
				t.Fatal(err)
			}
			request := testStorageRequestParsed(t, testStorageRequestPost)
			switch mode {
			case "skipped dispatch":
				conn.queue.transition(http.StateIdle)
			case "different length":
				request.ContentLength++
			}
			conn.queue.bind(request)
			if mode == "hijacked" {
				conn.queue.transition(http.StateHijacked)
			}
			conn.queue.transition(http.StateIdle)
			if len(results) != 0 {
				t.Fatal("published unconfirmed request")
			}
		})
	}
}
