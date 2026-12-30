// Keeps this package's tests off the network (`go help test` runs both of its packages, sidecar and sidecar_test, in one
// program): sidecartest/realhosts says what its guard holds.

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/realhosts"
)

func init() {
	sidecar.StandInsOnlyForTest = realhosts.StandInsOnly
}

// TestNoTestReachesACloud has the names of real hosts.
func TestNoTestReachesARealHost(t *testing.T) {
	realhosts.Check(t)
}
