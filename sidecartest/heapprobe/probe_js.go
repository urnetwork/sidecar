//go:build js

// js has no processes to run a stopped-world child in, so a working-set test skips there (§22.5), and a test that
// imports this package still builds on the leg.

package heapprobe

import (
	"testing"
)

// Skips t: js runs no working-set test.
func run(t *testing.T, name string, fn func(), limit uint64, settings *Settings) *childResult {
	t.Helper()
	t.Skipf("heapprobe: case %q: js has no processes to run a stopped-world child in", name)
	return nil
}

// Nothing measures on js.
func sampleActive() {
}
