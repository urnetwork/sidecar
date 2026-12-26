//go:build !ios_extension

// What config_share_renewal_writer_test.go needs of this package's own tests: the config repo's key of a generation, and
// a share's keyring. Tests only.

package sidecar

import "testing"

// The config repo's key of generation, which seals a statement's body and opens it.
func TestingConfigSealKey(generation uint64) *EvsRepoKey {
	return testConfigSealKey(generation)
}

// A keyring over a store in memory, whose clock stands still.
func TestingBridgeShareKeyring(t testing.TB) *BridgeShareKeyring {
	return newTestBridgeShareKeys(t).keyring
}
