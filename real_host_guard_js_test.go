// The tests that watch the browser's fetch, under legs_test.go's Worker harness.
package sidecar

import (
	"net/http"
	"syscall/js"
	"testing"
)

// The harness's record of every fetch, emptied here so that each test reads only its own.
//
// net/http leaves fetch alone while its default transport has a dialer, which real_host_guard_test.go gives it. For t's
// time it has none, as in the product. Nothing leaves the program meanwhile: the harness's fetch sends nothing.
func WorkerFetchCallsForTest(t *testing.T) js.Value {
	t.Helper()
	calls := js.Global().Get("workerFetchCalls")
	if calls.IsUndefined() {
		t.Skip("no Worker harness: net/http does not call fetch under node")
	}
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatalf("the default transport is a %T", http.DefaultTransport)
	}
	dial := transport.DialContext
	transport.DialContext = nil
	t.Cleanup(func() { transport.DialContext = dial })
	calls.Set("length", 0)
	return calls
}
