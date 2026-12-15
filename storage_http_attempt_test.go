//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// An actual net/http transport over synthetic store streams, plus controlled
// observations for exact offsets, silent read-ahead and assignment races.
package sidecar

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	testStorageFixed   = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	testStorageChunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\no\r\n1\r\nk\r\n0\r\n\r\n"
	testStorageShort   = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok"
	testStorageEmpty   = "HTTP/1.1 204 No Content\r\n\r\n"
)

// A script per connection. The empty instruction closes on receipt of a
// request without responding, to force Go's internal retry on a pooled stream.
func testStorageAttemptTransport(t *testing.T, scripts ...[]string) *storageTransport {
	t.Helper()
	_, holder, dialer := newTestStreamSides(t, nil)
	incoming := testStreamAccepting(t, holder, testDeliveryTarget)
	header, err := storeOpenEarlyData(protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if err != nil {
		t.Fatal(err)
	}
	conns := make(chan net.Conn, len(scripts))
	for _, script := range scripts {
		client, server := testStreamOpen(t, dialer, holder, incoming, &StreamOpenRequest{Target: testDeliveryTarget, EarlyData: header})
		testStreamReadFull(t, server, len(header))
		conns <- newSocketConn(newSubprotocolSocketStream(client), nil, nil, &protocol.SocketTicket{Name: SocketStoreName}, nil)
		done := make(chan struct{})
		go func() {
			defer close(done)
			reader := bufio.NewReader(server)
			for _, reply := range script {
				request, err := http.ReadRequest(reader)
				if err != nil {
					server.Close()
					return
				}
				request.Body.Close()
				if reply == "" {
					server.CloseWrite()
					return
				}
				if _, err := io.WriteString(server, reply); err != nil {
					server.Close()
					return
				}
				if reply == testStorageShort {
					server.CloseWrite()
					return
				}
			}
		}()
		t.Cleanup(func() {
			client.Close()
			server.Close()
			<-done
		})
	}
	close(conns)
	transport, err := NewStorageTransport(&StorageTransportArgs{Dial: func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
		conn, ok := <-conns
		if !ok || kind != protocol.StoreOpenKind_STORE_OPEN_HTTP {
			return nil, errors.New("unexpected dial")
		}
		return conn, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	actual := transport.(*storageTransport)
	t.Cleanup(actual.CloseIdleConnections)
	return actual
}

// Consume one full response as the eventual caller would.
func testStorageAttemptRead(t *testing.T, transport *storageTransport, reused *[]bool, want string) *storageHttpResponseInterval {
	t.Helper()
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		*reused = append(*reused, info.Reused)
	}})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, StorageServiceUrl+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, attempt, err := transport.observeResponse(request)
	defer attempt.seal(false)
	if err != nil {
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	interval := attempt.seal(readErr == nil && closeErr == nil)
	if readErr != nil || closeErr != nil || string(data) != want {
		t.Fatalf("response %q, read %v, close %v", data, readErr, closeErr)
	}
	if attempt.seal(true) != nil {
		t.Fatal("sealed twice")
	}
	return interval
}

// Fixed, chunked and bodyless. The Go transport reuses one connection. Each
// interval is exact, while a synthetic peer supplies no carrier evidence.
func TestStorageHttpAttemptReuse(t *testing.T) {
	script := []string{testStorageFixed, testStorageChunked, testStorageEmpty}
	transport := testStorageAttemptTransport(t, script)
	var reused []bool
	var offset uint64
	for i, want := range []string{"ok", "ok", ""} {
		interval := testStorageAttemptRead(t, transport, &reused, want)
		if interval == nil || interval.start.offset != offset || interval.end.offset != offset+uint64(len(script[i])) || interval.bytes() != nil {
			t.Fatalf("response %d interval %+v", i, interval)
		}
		offset = interval.end.offset
	}
	if !slices.Equal(reused, []bool{false, true, true}) {
		t.Fatalf("assignments %v", reused)
	}
}

// The second request was received in full. A retry on a fresh connection
// succeeds, but no receipt can show delivery for the earlier assignment.
func TestStorageHttpAttemptAutomaticRetry(t *testing.T) {
	transport := testStorageAttemptTransport(t, []string{testStorageFixed, ""}, []string{testStorageFixed})
	var reused []bool
	if testStorageAttemptRead(t, transport, &reused, "ok") == nil {
		t.Fatal("missing first response")
	}
	if result := testStorageAttemptRead(t, transport, &reused, "ok"); result != nil || result.bytes() != nil {
		t.Fatal("reported a retry as one complete interval")
	}
	if !slices.Equal(reused, []bool{false, true, false}) {
		t.Fatalf("assignments %v", reused)
	}
}

// A controlled stream with no goroutines. The fixture supplies the parser's
// status and framing choice. Each byte may cross a separate raw read.
func testStorageAttempt(t *testing.T) (*SubprotocolStream, *SocketConn, *storageHttpAttempt) {
	t.Helper()
	s := testDeliveryOpener(t)
	conn := newSocketConn(newSubprotocolSocketStream(s), nil, nil, &protocol.SocketTicket{Name: SocketStoreName}, nil)
	attempt := &storageHttpAttempt{status: 200, length: 2}
	attempt.gotConn(httptrace.GotConnInfo{Conn: conn})
	return s, conn, attempt
}

func TestStorageHttpAttemptFragments(t *testing.T) {
	for _, wire := range []string{testStorageFixed, testStorageChunked} {
		s, _, attempt := testStorageAttempt(t)
		attempt.chunked = wire == testStorageChunked
		for i := range len(wire) {
			carrier := connect.ReceiveCarrierDirect
			if i%2 == 0 && attempt.chunked {
				carrier = connect.ReceiveCarrierRelay
			}
			s.receive(&protocol.StreamData{Offset: uint64(i), Data: []byte{wire[i]}}, carrier)
			testStreamReadFull(t, s, 1)
		}
		attempt.returned = true
		result := attempt.seal(true)
		got := result.bytes()
		var relay uint64
		if attempt.chunked {
			relay = uint64(len(wire)+1) / 2
		}
		if got == nil || got.relay != relay || got.direct != uint64(len(wire))-relay {
			t.Fatalf("wire length %d delivery %+v", len(wire), got)
		}
	}
}

// A raw read can silently consume bytes beyond the parsed response, or leave
// them queued in the stream. Neither gives an exact interval in this subset.
func TestStorageHttpAttemptGaps(t *testing.T) {
	for _, test := range []struct {
		name, wire                    string
		chunked, queued, retry, early bool
	}{
		{name: "read ahead", wire: testStorageFixed + "H"},
		{name: "queued ahead", wire: testStorageFixed + "H", queued: true},
		{name: "same connection retry", wire: testStorageFixed, retry: true},
		{name: "early close after full raw read", wire: testStorageFixed, early: true},
		{name: "short body", wire: testStorageFixed[:len(testStorageFixed)-1]},
		{name: "informational", wire: "HTTP/1.1 100 Continue\r\n\r\n" + testStorageFixed},
		{name: "chunk read ahead", wire: testStorageChunked + "H", chunked: true},
		{name: "missing final LF", wire: testStorageChunked[:len(testStorageChunked)-1], chunked: true},
		{name: "chunk extension", wire: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;x=1\r\nok\r\n0\r\n\r\n", chunked: true},
		{name: "trailer", wire: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: a\r\n\r\n", chunked: true},
	} {
		s, conn, attempt := testStorageAttempt(t)
		attempt.chunked = test.chunked
		if test.retry {
			attempt.gotConn(httptrace.GotConnInfo{Conn: conn, Reused: true})
		}
		s.receive(&protocol.StreamData{Data: []byte(test.wire)}, connect.ReceiveCarrierRelay)
		n := len(test.wire)
		if test.queued {
			n--
		}
		testStreamReadFull(t, s, n)
		attempt.returned = true
		if result := attempt.seal(!test.early); result != nil || result.bytes() != nil {
			t.Fatalf("%s: unexpected response interval %+v", test.name, result)
		}
		if s.delivery.response != nil || s.delivery.responseOffset != 0 {
			t.Fatalf("%s: kept invalid framing", test.name)
		}
	}
}

// The original RoundTrip failure, a short-body error and early close remain
// visible to the caller. Sealing never waits for a possible background drain.
func TestStorageHttpAttemptTerminal(t *testing.T) {
	for _, test := range []struct{ name, reply string }{
		{name: "no response", reply: ""},
		{name: "short body", reply: testStorageShort},
		{name: "early close", reply: testStorageFixed},
	} {
		// each case in its own call, so its deferred seal runs before the next
		func() {
			transport := testStorageAttemptTransport(t, []string{test.reply})
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, StorageServiceUrl+"/", nil)
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			response, attempt, err := transport.observeResponse(request)
			defer attempt.seal(false)
			switch {
			case test.reply == "":
				if err == nil || response != nil {
					t.Fatalf("%s: missing response error %v", test.name, err)
				}
			case err != nil:
				t.Fatalf("%s: %v", test.name, err)
			case test.reply == testStorageShort:
				data, readErr := io.ReadAll(response.Body)
				response.Body.Close()
				if string(data) != "ok" || !errors.Is(readErr, io.ErrUnexpectedEOF) {
					t.Fatalf("%s: read %q with error %v", test.name, data, readErr)
				}
			default:
				if err := response.Body.Close(); err != nil {
					t.Fatalf("%s: %v", test.name, err)
				}
			}
			if attempt.seal(false) != nil || attempt.seal(true) != nil {
				t.Fatalf("%s: an unfinished body supplied an interval", test.name)
			}
		}()
	}
}

// net/http makes a bodyless response's connection available before returning
// the response. Hold its idle callback until the successor actually owns the
// same connection. Delay the first seal until after the second response.
func TestStorageHttpAttemptOverlappingReuse(t *testing.T) {
	transport := testStorageAttemptTransport(t, []string{testStorageEmpty, testStorageFixed})
	type firstResult struct {
		response *http.Response
		attempt  *storageHttpAttempt
		err      error
	}
	idle := make(chan error, 1)
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	var firstConn net.Conn
	firstCtx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { firstConn = info.Conn },
		PutIdleConn: func(err error) {
			idle <- err
			<-resume
		},
	})
	firstRequest, err := http.NewRequestWithContext(firstCtx, http.MethodGet, StorageServiceUrl+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan firstResult, 1)
	go func() {
		response, attempt, err := transport.observeResponse(firstRequest)
		ready <- firstResult{response: response, attempt: attempt, err: err}
	}()
	var first firstResult
	defer func() {
		release()
		if first.attempt == nil {
			first = <-ready
		}
		first.attempt.seal(false)
		if first.response != nil {
			first.response.Body.Close()
		}
	}()
	select {
	case err := <-idle:
		if err != nil {
			t.Fatal(err)
		}
	case first = <-ready:
		t.Fatalf("first request returned before idle callback with error %v", first.err)
	}
	var same bool
	secondCtx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			same = info.Reused && info.Conn == firstConn
			release()
		},
	})
	secondRequest, err := http.NewRequestWithContext(secondCtx, http.MethodGet, StorageServiceUrl+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, second, err := transport.observeResponse(secondRequest)
	defer second.seal(false)
	if err != nil {
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if !same || readErr != nil || closeErr != nil || string(data) != "ok" {
		t.Fatalf("same connection %t, response %q, read %v, close %v", same, data, readErr, closeErr)
	}
	first = <-ready
	if first.err != nil {
		t.Fatal(first.err)
	}
	if first.response.StatusCode != http.StatusNoContent || first.response.Body != http.NoBody {
		t.Fatalf("first status %d, body %T", first.response.StatusCode, first.response.Body)
	}
	if second.seal(true) != nil {
		t.Fatal("successor inherited a busy cursor")
	}
	if first.attempt.seal(true) != nil {
		t.Fatal("first response included the successor's bytes")
	}
}

// An ordinary exchange may run on the same pool between opt-in requests.
// Its untracked bytes invalidate the next start even on an idle connection.
func TestStorageHttpAttemptUnobservedReuse(t *testing.T) {
	transport := testStorageAttemptTransport(t, []string{testStorageFixed, testStorageChunked, testStorageFixed})
	var reused []bool
	if testStorageAttemptRead(t, transport, &reused, "ok") == nil {
		t.Fatal("first response lost its interval")
	}
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = append(reused, info.Reused) },
	})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, StorageServiceUrl+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || string(data) != "ok" {
		t.Fatalf("ordinary response %q, read %v, close %v", data, readErr, closeErr)
	}
	if testStorageAttemptRead(t, transport, &reused, "ok") != nil {
		t.Fatal("claimed a response after a gap in observation")
	}
	if !slices.Equal(reused, []bool{false, true, true}) {
		t.Fatalf("assignments %v", reused)
	}
}
