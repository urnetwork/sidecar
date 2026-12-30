package cli

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/realhosts"
)

// Keeps this package's tests off the network: sidecartest/realhosts says what its guard holds.
func TestNoTestReachesARealHost(t *testing.T) {
	realhosts.Check(t)
}
