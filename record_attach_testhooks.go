//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// A device's record as its daemon runs it, for the end-to-end tests that bind the record themselves.

package sidecar

import "testing"

// Runs record, which is bound to follower's network, for the rest of the device's life: its writer, its vault's filer
// and the watch that activates the grants this device's approvals give (attachRecord). evs is the device's own client,
// which the record is bound to; a daemon's follower names it itself (SidecarConfigFollowerArgs.RecordEvs).
func AttachRecordForTest(t testing.TB, follower *SidecarConfigFollower, record *SidecarRecord, evs *EvsClient) {
	t.Helper()
	attach, err := follower.attachRecord(record, follower.Client(), evs)
	if err == nil {
		_, err = attach()
	}
	if err != nil {
		t.Fatalf("run the device's record: %v", err)
	}
}
