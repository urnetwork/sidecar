//go:build js && sidecar_page

// Worker fixtures keep the actual HTTP and TLS handlers but pass connections
// over net.Pipe. A browser page can neither reach these services nor act as
// the transport for a failed dial.
package computetest

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
)

// A connection number, local to one fixture. FakeWeb associates the
// address of each request with the address previously checked at dial.
type fakePipeAddress uint64

// A pipe never represents an IP route.
func (self fakePipeAddress) Network() string { return "pipe" }

// Distinguish the client's end of each synthetic connection.
func (self fakePipeAddress) String() string { return "fixture-" + strconv.FormatUint(uint64(self), 10) }

// The server's RemoteAddr must match the client's LocalAddr.
type fakePipeConnection struct {
	net.Conn
	local, remote fakePipeAddress
}

// The address attached to this end.
func (self *fakePipeConnection) LocalAddr() net.Addr { return self.local }

// The address attached to the peer.
func (self *fakePipeConnection) RemoteAddr() net.Addr { return self.remote }

// A synchronous handoff. A canceled dial cannot strand a connection in a queue.
type fakePipeListener struct {
	next     chan net.Conn
	closed   chan struct{}
	stop     sync.Once
	sequence atomic.Uint64
}

// The standard test server still supplies all TLS policy and request accounting.
func newFakeServiceServer(handler http.Handler) (*httptest.Server, fakeServiceDial) {
	listener := &fakePipeListener{next: make(chan net.Conn), closed: make(chan struct{})}
	return &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}, listener.dial
}

// Hand one pair to the server or close both ends on failure.
func (self *fakePipeListener) dial(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	id := fakePipeAddress(self.sequence.Add(1))
	var err error
	select {
	case self.next <- &fakePipeConnection{Conn: server, remote: id}:
		return &fakePipeConnection{Conn: client, local: id}, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-self.closed:
		err = net.ErrClosed
	}
	client.Close()
	server.Close()
	return nil, err
}

// A listener belongs to a single test server.
func (self *fakePipeListener) Addr() net.Addr { return fakePipeAddress(0) }

// End the server's accept loop as soon as the fixture is closed.
func (self *fakePipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-self.next:
		return conn, nil
	case <-self.closed:
		return nil, net.ErrClosed
	}
}

// Release pending accepts and dials.
func (self *fakePipeListener) Close() error {
	self.stop.Do(func() { close(self.closed) })
	return nil
}
