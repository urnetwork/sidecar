//go:build linux && !sidecar_http && !sidecar_page && !ios_extension

// Linux's clocks for a holder's deletion view (storage_clock.go; QD-1550, QD-1715), Android's among them: adjtimex's
// state, which a time daemon keeps, read with no change (modes 0), whose STA_UNSYNC or TIME_ERROR says the clock is
// not synchronized at all and whose maxerror the view reports; and CLOCK_REALTIME beside CLOCK_BOOTTIME, which runs
// through suspend, for the step check that judges the view on every OS. Where adjtimex is refused, as an app's seccomp
// filter may refuse it, the step check judges alone.

package sidecar

import (
	"time"

	"golang.org/x/sys/unix"
)

// See the file header.
type storageOsClockLinux struct{}

// Linux's clocks.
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
