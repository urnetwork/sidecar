//go:build ios_extension

package sidecar

import "testing"

// A forwarding delegation cannot confirm a lost network.
func requireConfirmationAfterRotation(t *testing.T, err error) {
	t.Helper()
	requireError(t, err, ErrSidecarStartOverStore)
}
