//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

// Gives a Sidecar's program schedules the clock its Harness runs on in a test (HarnessSettings.SetClockForTest), so a
// scheduled run is due and started by one clock while the device's signed writes keep the servers' time. Set it before
// the Sidecar is made.
func (self *ProgramSettings) SetScheduleClockForTest(clock Clock) {
	self.scheduleClock = clock
}
