//go:build js && sidecar_page && !ios_extension && !sidecar_http

// The Worker has no socket listener, even in the OAuth fixtures.
package sidecar_test

import (
	"context"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"net"
	"testing"
)

// Bind all production HTTP and TLS handling to the synthetic endpoint.
type testServiceListener struct {
	net.Listener
	dial func(context.Context) (net.Conn, error)
}

// Give every service its own route. Never send a browser request.
func newTestServiceListener(t *testing.T) *testServiceListener {
	t.Helper()
	listener, dial := computetest.NewWorkerServiceListener()
	return &testServiceListener{Listener: listener, dial: dial}
}
