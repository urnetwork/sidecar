//go:build !ios_extension && sidecar_http

package sidecar

// The browser's http worker holds no register of the waits: it runs no agent, and the page Worker beside it tells of
// what this device waits for (harness_wait_outside.go).
func (self *Sidecar) noteUpgradeWait() {}

// See noteUpgradeWait.
func (self *Sidecar) noteReachWait() {}
