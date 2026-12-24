//go:build !darwin && !linux

package cli

// Only the Unix transport currently supports full-screen display ownership.
func (self *urCli) liveHarnessConsole() *urHarnessConsole {
	return nil
}
