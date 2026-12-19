//go:build !js || !sidecar_page

// The native fakes dial only their own HTTP test server.
package computetest

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
)

// Keep all network endpoints local to the fixture.
func newFakeServiceServer(handler http.Handler) (*httptest.Server, fakeServiceDial) {
	server := httptest.NewUnstartedServer(handler)
	return server, func(ctx context.Context) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
}
