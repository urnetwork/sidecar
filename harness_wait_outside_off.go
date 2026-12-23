//go:build ios_extension || sidecar_http

package sidecar

// The iPhone's network extension and the browser's http worker hold no register of the waits: neither runs an agent, and
// the app or the page beside them tells of what this device waits for (harness_wait_outside.go).

// See harness_wait_outside.go.
func (self *Sidecar) noteUpgradeWait() {}

// See harness_wait_outside.go.
func (self *Sidecar) noteReachWait() {}

// See harness_wait_outside.go.
func redactionWaitOn(names string) string {
	return names
}

// See harness_wait_outside.go.
func noteStoreWait(log Logger, clock Clock) {}
