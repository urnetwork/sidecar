//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

// Gives the agents client of a Sidecar built with these settings its own clock, and with it the device's attached
// sessions, whose offers and working notices go by it. A case can then let half an hour pass on a device without moving
// the clock of its signed writes and tokens, which the servers hold to theirs. Set it before the Sidecar is made.
func (self *SkillSettings) SetClockForTest(clock Clock) {
	self.clock = clock
}
