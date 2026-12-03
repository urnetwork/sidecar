//go:build linux && !sidecar_http && !sidecar_page && !ios_extension

// Linux's clocks for a holder's deletion view (storage_clock.go; QD-1550), Android's among them: adjtimex's state,
// which a time daemon keeps (STA_UNSYNC clear and not TIME_ERROR while it syncs, maxerror its bound in µs), read with
// no change (modes 0); and CLOCK_REALTIME beside CLOCK_BOOTTIME, which runs through suspend, for the step check where
// adjtimex is refused, as an app's seccomp filter may refuse it.

package sidecar

import (
	"time"

	"golang.org/x/sys/unix"
)

type storageOsClockLinux struct{}

func newStorageOsClock() StorageOsClock {
	return storageOsClockLinux{}
}

// One reading: adjtimex's state where the kernel answers it, and the wall and boot clocks.
func (self storageOsClockLinux) Read() StorageOsClockReading {
	reading := StorageOsClockReading{}
	timex := unix.Timex{}
	if state, err := unix.Adjtimex(&timex); err == nil {
		reading.SyncKnown = true
		reading.Synced = state != unix.TIME_ERROR && timex.Status&unix.STA_UNSYNC == 0
		reading.MaxError = time.Duration(int64(timex.Maxerror)) * time.Microsecond
	}
	var wall, boot unix.Timespec
	if unix.ClockGettime(unix.CLOCK_REALTIME, &wall) == nil && unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) == nil {
		reading.WallKnown = true
		reading.Wall = time.Unix(wall.Unix())
		reading.Monotonic = time.Duration(boot.Nano())
	}
	return reading
}
