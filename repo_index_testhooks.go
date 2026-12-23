//go:build sidecar_testhooks && !ios_extension && !js

package sidecar

import "testing"

// Keeps the index files of the general repos this device writes through evs until the test ends, as the config follower of
// a daemon or an app does (record_replica.go's bindRecord). A test's device that binds its record itself has no follower
// to do it.
func (self *Sidecar) KeepRepoIndexesForTest(t testing.TB, evs *EvsClient) {
	t.Helper()
	stop, err := self.bindRepoIndex(t.Context(), evs)
	if err != nil {
		t.Fatalf("keep the repos' index files: %v", err)
	}
	t.Cleanup(stop)
}
