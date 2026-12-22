//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// A test's own meter and agents' container for one device's Harness. Both
// are set before the Sidecar builds the Harness, and the scheduler, the
// attach link and the member's vault then treat them as this machine's.

package sidecar

// What a scripted device implements in place of the platform's counters.
type HarnessHostMeterForTest = harnessHostMeter

// Take every capacity report of this device from meter.
func (self *HarnessSettings) SetHostMeterForTest(meter HarnessHostMeterForTest) {
	self.hostMeter = meter
}

// Run this device's Harness, its waits, deadlines and samples on clock. Its
// Sidecar, and everything it seals or pushes, stays on the Sidecar's clock.
func (self *HarnessSettings) SetClockForTest(clock Clock) {
	self.runClock = clock
}

// Serve the enclave profile through container, as a measured boot does
// with ReserveEnclaveProfile. No attested role comes with it.
func (self *HarnessSettings) SetContainerForTest(container HarnessContainer) {
	self.container = container
}
