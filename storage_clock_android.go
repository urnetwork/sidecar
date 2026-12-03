//go:build android && !sidecar_http && !sidecar_page && !ios_extension

// Android's clocks for a holder's deletion view (storage_clock.go; QD-1550). Android gives an app no time
// synchronization state, and asking the kernel for it ends the app: the seccomp filter on every app's process answers
// adjtimex, a call that may set the clock, with SIGSYS, which Go's runtime takes for a crash, rather than with an error.
// So nothing here asks, and the view takes the step check alone, over CLOCK_REALTIME beside CLOCK_BOOTTIME, which runs
// through suspend, so a sleep never reads as a step.

package sidecar

import (
	"time"

	"golang.org/x/sys/unix"
)

// See the file header.
type storageOsClockAndroid struct{}

// Android's clocks.
func newStorageOsClock() StorageOsClock {
	return storageOsClockAndroid{}
}

// One reading: the wall and boot clocks, and no synchronization state.
func (self storageOsClockAndroid) Read() StorageOsClockReading {
	reading := StorageOsClockReading{}
	var wall, boot unix.Timespec
	if unix.ClockGettime(unix.CLOCK_REALTIME, &wall) == nil && unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) == nil {
		reading.WallKnown = true
		reading.Wall = time.Unix(wall.Unix())
		reading.Monotonic = time.Duration(boot.Nano())
	}
	return reading
}
