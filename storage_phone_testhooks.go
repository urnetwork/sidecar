//go:build sidecar_testhooks

// A hosted test's phone (HOME-11): its app runs in a Linux test binary, whose leg is no phone's, so the test says that
// this sidecar's host is one. Only the sidecar_testhooks build has it, which no release leg is (§22.4).

package sidecar

import "testing"

// Has this sidecar's island take the phone's backup switch, as a phone's build does.
func (self *Sidecar) StandForPhoneForTest(t testing.TB) {
	t.Helper()
	func() {
		self.storage.stateLock.Lock()
		defer self.storage.stateLock.Unlock()
		self.storage.phoneHost = true
	}()
	self.StorageChanged()
}
