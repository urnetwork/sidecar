//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// A test's own meter for one device's Harness. It is set before the Sidecar
// builds the Harness, and the scheduler, the attach link and the member's
// vault then treat it as this machine's.

package sidecar

// What a scripted device implements in place of the platform's counters.
type HarnessHostMeterForTest = harnessHostMeter

// Take every capacity report of this device from meter.
func (self *HarnessSettings) SetHostMeterForTest(meter HarnessHostMeterForTest) {
	self.hostMeter = meter
}
