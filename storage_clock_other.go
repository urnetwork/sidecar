//go:build !linux && !darwin && !windows && !sidecar_http && !sidecar_page && !ios_extension

// Every other OS's clocks for a holder's deletion view (storage_clock.go; QD-1550): no time synchronization state is
// read, so the view takes the step check alone, over one time.Now's wall and monotonic readings. Whether Go's
// monotonic clock counts through sleep varies by OS; where it does not, a sleep reads as a step and holds deletions,
// the closed direction. check's clock rule lists this file's time.Now.

package sidecar

import (
	"time"
)

// See the file header.
type storageOsClockOther struct {
	// the monotonic readings' origin
	origin time.Time
}

// This OS's clocks, their monotonic origin read now.
func newStorageOsClock() StorageOsClock {
	return &storageOsClockOther{origin: time.Now()}
}

// One reading: the wall and monotonic clocks of one time.Now, and no synchronization state.
func (self *storageOsClockOther) Read() StorageOsClockReading {
	now := time.Now()
	return StorageOsClockReading{
		WallKnown: true,
		// Round(0) drops the monotonic reading, so the wall clock alone is compared
		Wall:      now.Round(0),
		Monotonic: now.Sub(self.origin),
	}
}
