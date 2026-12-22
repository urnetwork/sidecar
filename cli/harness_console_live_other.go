//go:build !darwin && !linux

package main

import "github.com/urnetwork/sidecar"

// None: with no console to answer in, a call that needs the person's own input is refused at once and names a device
// that can (DESIGN-COMPUTE §37.15), rather than wait for a screen that never opens.
func newUrHumanInputs(daemon *sidecar.Daemon, clock sidecar.Clock) *sidecar.DaemonHumanInputs {
	return nil
}

// Only the Unix transport currently supports full-screen display ownership.
func (self *urCli) liveHarnessConsole() *urHarnessConsole {
	return nil
}
