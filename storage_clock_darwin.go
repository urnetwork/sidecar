//go:build darwin && !sidecar_http && !sidecar_page && !ios_extension

// macOS's and iOS's clocks for a holder's deletion view (storage_clock.go; QD-1550): neither gives an app its time
// synchronization state, so the view takes the step check alone, over CLOCK_REALTIME beside CLOCK_MONOTONIC, which on
// darwin keeps counting while the system sleeps (clock_gettime(3)), so a sleep never reads as a step. Go's own
// monotonic reading is mach_absolute_time's, which stops in sleep, so this reads the two clocks directly.

package sidecar

import (
	"time"

	"golang.org/x/sys/unix"
)

// See the file header.
type storageOsClockDarwin struct{}

// darwin's clocks.
func newStorageOsClock() StorageOsClock {
	return storageOsClockDarwin{}
}

// One reading: the wall and monotonic clocks, and no synchronization state.
func (self storageOsClockDarwin) Read() StorageOsClockReading {
	reading := StorageOsClockReading{}
	var wall, monotonic unix.Timespec
	if unix.ClockGettime(unix.CLOCK_REALTIME, &wall) == nil && unix.ClockGettime(unix.CLOCK_MONOTONIC, &monotonic) == nil {
		reading.WallKnown = true
		reading.Wall = time.Unix(wall.Unix())
		reading.Monotonic = time.Duration(monotonic.Nano())
	}
	return reading
}
