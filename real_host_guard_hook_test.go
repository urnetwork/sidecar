// The root's own tests may import nothing of sidecartest (check/layering_test.go), so real_host_guard_test.go, whose
// package is in the same test program, hands the guard's check over here.

package sidecar

import "testing"

// StandInsOnlyForTest fails a test at its end for each real host that a client asked for since. It is
// sidecartest/realhosts' StandInsOnly.
var StandInsOnlyForTest func(t testing.TB)

// The shared worlds of the cloud, enclave, plan and provider tests call it as they are made.
func testStandInsOnly(t testing.TB) {
	t.Helper()
	StandInsOnlyForTest(t)
}
