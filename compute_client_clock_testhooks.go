//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

// Gives the compute client of a Sidecar built with these settings its own clock, so a case can pass the day a Not now
// lasts without moving the device's, whose signed writes and tokens the servers hold to theirs. Set it before the
// Sidecar is made.
func (self *ComputeClientSettings) SetClockForTest(clock Clock) {
	self.clock = clock
}
