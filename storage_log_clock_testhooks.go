//go:build sidecar_testhooks

package sidecar

// Gives the log of every store opened with these settings its own clock: the entries' times and the recovery windows
// judged by them. A case moves it past a window as time would, without moving the device's clock, whose tokens and
// signed requests other services hold to theirs. Set it before the Sidecar is made.
func (self *SidecarStorageSettings) SetLogClockForTest(clock Clock) {
	self.logClock = clock
}
