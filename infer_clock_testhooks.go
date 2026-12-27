//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

// Gives the model calls of a Sidecar built with these settings their own clock, so a case can move the time a machine's
// first token, its evidence and its cache are measured by without moving the device's, whose signed writes and tokens the
// servers hold to theirs. Set it before the Sidecar is made.
func (self *InferSettings) SetClockForTest(clock Clock) {
	self.clock = clock
}
