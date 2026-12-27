// The bounded wait for a value that this package's tests share. It carries no build tag, so every leg's tests have it.

package sidecar

import (
	"testing"
	"time"
)

// How long a test waits for something it expects before it fails, so a broken product fails with a
// message instead of hanging. No outcome depends on it.
var testSubprotocolAwaitTimeout = testScaled(30 * time.Second)

// Waits for one value, failing the test after testSubprotocolAwaitTimeout.
func testAwait[T any](t testing.TB, values <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-time.After(testSubprotocolAwaitTimeout):
		t.Fatalf("no %s", what)
		var zero T
		return zero
	}
}
