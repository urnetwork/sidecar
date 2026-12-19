//go:build !ios_extension && !sidecar_http && (!js || !sidecar_page)

// The native synthetic API retains the loopback test listener.
package sidecar_test

import (
	"context"
	"net"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A loopback listener on a port the system picks, which every fake dial reaches whatever address it was asked for. TCP
// buffers both handshake flights even when the caller aborts while the server writes.
type testServiceListener struct {
	net.Listener
}

// Bind just this fixture.
func newTestServiceListener(t *testing.T) *testServiceListener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &testServiceListener{Listener: listener}
}

// A new connection to the listener.
func (self *testServiceListener) dial(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", self.Addr().String())
}

// Native fixtures exercise the complete desktop flow.
func newTestPageServiceCalls(t *testing.T) *testServiceCalls {
	t.Helper()
	return newTestServiceCalls(t, nil)
}

// A real synthetic desktop flow binds the platform-specific client.
func testPageGoogleGrant(t *testing.T, connect *testConnect, desktop *sidecar.ConnectDeviceForTest) sidecar.Id {
	t.Helper()
	return connect.connectGoogle(desktop, "personal").Entry.RepoId
}
