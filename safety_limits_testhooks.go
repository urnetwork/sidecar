//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// Lets a test pass §27.8's minute and day without moving the device's own clock, whose session claims end within a
// jump of a minute (QD-2094) and whose signed statements the services refuse once it runs ahead.

package sidecar

import (
	"testing"
)

// Counts this device's automatic approvals by clock until the test ends. The device's clock stays every other part's.
func UseSafetyLimitsClockForTest(t testing.TB, component *SafetyComponent, clock Clock) {
	t.Helper()
	limits := component.limits
	set := func(clock Clock) Clock {
		limits.takeLock.Lock()
		defer limits.takeLock.Unlock()
		previous := limits.clock
		limits.clock = clockOrReal(clock)
		return previous
	}
	previous := set(clock)
	t.Cleanup(func() { set(previous) })
}
