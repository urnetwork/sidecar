//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The sidecar_testhooks seam for a stood-in support workspace: a test reads a whole device as its person has it, the
// phone's app, ur daemon and every agent on one support client, while the workspace is a party of the test's own. Only
// how the client reaches the policy's host changes, never the host, the token, the disclosure or a check. Only the
// sidecar_testhooks build has it (§22.4), and make check fails a release leg built with that tag.

package sidecar

import (
	"net/http"
	"sync/atomic"
	"testing"
)

// What each Sidecar's support client posts and reads through, nil for its own transport.
var supportServiceClientForTest atomic.Pointer[http.Client]

// Has each Sidecar that starts from here on reach support through client, until t ends.
func UseSupportServiceClientForTest(t testing.TB, client *http.Client) {
	t.Helper()
	if !testing.Testing() {
		panic("UseSupportServiceClientForTest runs only in a test binary")
	}
	if client == nil || !supportServiceClientForTest.CompareAndSwap(nil, client) {
		t.Fatal("one support workspace stands in at a time")
	}
	t.Cleanup(func() { supportServiceClientForTest.CompareAndSwap(client, nil) })
}

// The stood-in workspace's client, nil for none.
func supportServiceClient() *http.Client {
	return supportServiceClientForTest.Load()
}
