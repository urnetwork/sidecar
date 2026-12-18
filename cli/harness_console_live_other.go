//go:build !darwin && !linux

package main

// Only the Unix transport currently supports full-screen display ownership.
func (self *urCli) liveHarnessConsole() *urHarnessConsole {
	return nil
}
