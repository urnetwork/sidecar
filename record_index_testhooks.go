//go:build sidecar_testhooks && !ios_extension && !js

package sidecar

import (
	"testing"
)

// Pushes record's index files through evs until the test ends, as the config follower of a daemon does for the record
// it binds (record_replica.go's bindRecord). A test's device that binds its record itself has no follower to do it.
func (self *Sidecar) PushRecordIndexForTest(t testing.TB, record *SidecarRecord, evs *EvsClient) {
	t.Helper()
	stop, err := self.bindRecordIndex(t.Context(), record, evs)
	if err != nil {
		t.Fatalf("push the record's index files: %v", err)
	}
	t.Cleanup(stop)
}
