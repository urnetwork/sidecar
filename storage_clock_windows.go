//go:build windows && !sidecar_http && !sidecar_page && !ios_extension

// Windows's clocks for a holder's deletion view (storage_clock.go; QD-1550): an app reads no time synchronization
// state, so the view takes the step check alone, over one time.Now, whose wall reading and monotonic reading are taken
// together. Go's monotonic clock on Windows is the interrupt time, taken here to count while the system sleeps, so a
// sleep reads as no step; were it to stop, a sleep would read as a step and hold deletions, the closed direction.
// check's clock rule lists this file's time.Now.

package sidecar

import (
	"time"
)

// See the file header.
type storageOsClockWindows struct {
	// the monotonic readings' origin
	origin time.Time
}

// Windows's clocks, their monotonic origin read now.
func newStorageOsClock() StorageOsClock {
	return &storageOsClockWindows{origin: time.Now()}
}

// One reading: the wall and monotonic clocks of one time.Now, and no synchronization state.
func (self *storageOsClockWindows) Read() StorageOsClockReading {
	now := time.Now()
	return StorageOsClockReading{
		WallKnown: true,
		// Round(0) drops the monotonic reading, so the wall clock alone is compared
		Wall:      now.Round(0),
		Monotonic: now.Sub(self.origin),
	}
}
