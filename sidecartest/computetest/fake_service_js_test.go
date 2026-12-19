//go:build js && sidecar_page

// Check the Worker transport's addressing, endpoint lifecycle and refusals.
// Synthetic dials must never leave a canceled or closed listener.
package computetest

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
)

// The peer address at the web handler is the address observed at dial.
// The server returns different addresses to simultaneous fixture clients.
func TestWorkerServiceAddressAndClose(t *testing.T) {
	server, dial := newFakeServiceServer(http.NotFoundHandler())
	listener := server.Listener
	defer listener.Close()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if conn, err := dial(canceled); conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("accepted canceled call", err)
	}
	type accepted struct {
		conn net.Conn
		err  error
	}
	sent := make(chan accepted, 1)
	seen := map[string]bool{}
	for range 2 {
		go func() {
			conn, err := listener.Accept()
			sent <- accepted{conn: conn, err: err}
		}()
		conn, err := dial(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		peer := <-sent
		if peer.err != nil {
			t.Fatal(peer.err)
		}
		defer peer.conn.Close()
		local := conn.LocalAddr().String()
		if seen[local] || local != peer.conn.RemoteAddr().String() || conn.RemoteAddr().String() != peer.conn.LocalAddr().String() {
			t.Fatal("unstable pipe identity", local)
		}
		// Neither TLS peer must wait for its writes to be drained by
		// the other before it can respond, cancel or close.
		if _, err := conn.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if _, err := peer.conn.Write([]byte{2}); err != nil {
			t.Fatal(err)
		}
		seen[local] = true
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if conn, err := dial(t.Context()); conn != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatal("closed fixture accepted a dial", err)
	}
	if conn, err := listener.Accept(); conn != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatal("accepted after close", err)
	}
}
