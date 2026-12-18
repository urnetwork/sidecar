//go:build !ios_extension && !sidecar_http && !js && !linux && (!darwin || ios) && !windows

package sidecar

import "errors"

// A platform without authorized native counters cannot offer placement.
func (self *harnessNativeMeter) read(sample *HarnessHostSample, parent string) error {
	return errors.New("no platform host counters")
}

// Other platforms only report pressure alongside their periodic sample.
func openHarnessPressure(notify func()) *harnessPressureWatch { return nil }
