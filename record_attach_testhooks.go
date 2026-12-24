//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// A device's record as its daemon runs it, for the end-to-end tests that bind the record themselves.

package sidecar

import "testing"

// Runs record, which is bound to follower's network, for the rest of the device's life: its writer, its vault's filer
// and the watch that activates the grants this device's approvals give (attachRecord).
func AttachRecordForTest(t testing.TB, follower *SidecarConfigFollower, record *SidecarRecord) {
	t.Helper()
	if _, err := follower.attachRecord(record); err != nil {
		t.Fatalf("run the device's record: %v", err)
	}
}
