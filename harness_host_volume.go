//go:build !ios_extension && !sidecar_http

// Observe completed transfers without adding a probe file or exporting paths.
package sidecar

import (
	"math"
	"sync"
	"time"
)

// A Harness samples one workspace root at a time. Changing it discards the
// previous measurement, including a pending interval for the old volume.
type harnessVolumeRate struct {
	stateLock sync.Mutex
	parent    string
	bytes     float64
	seconds   float64
	last      int64
}

// Only successful transfers with a positive measured duration contribute.
func (self *harnessVolumeRate) observe(parent string, bytes int64, elapsed time.Duration) {
	if self == nil || bytes <= 0 || elapsed <= 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if parent != self.parent {
		self.parent = parent
		self.bytes, self.seconds, self.last = 0, 0, 0
	}
	self.bytes += float64(bytes)
	self.seconds += elapsed.Seconds()
}

// Aggregate by elapsed time within one sample window. Reporting an idle
// window preserves the last known rate for the next admission.
func (self *harnessVolumeRate) sample(parent string) int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.parent != parent {
		return 0
	}
	if self.seconds > 0 {
		speed := self.bytes / self.seconds
		if speed >= math.MaxInt64 {
			self.last = math.MaxInt64
		} else {
			self.last = max(1, int64(speed))
		}
		self.bytes, self.seconds = 0, 0
	}
	return self.last
}

// A copy can span several samples. Reserve at most a full volume's
// throughput for it, so a large copy can proceed by itself. An explicit
// minimum, such as a cache warmup, still has to fit.
func (self harnessHostWork) transferRate(capacity int64, interval time.Duration) int64 {
	if !self.writer || self.bytes == 0 || capacity == 0 || interval <= 0 {
		return self.bandwidth
	}
	need := math.Ceil(float64(self.bytes) / interval.Seconds())
	if need >= float64(capacity) {
		return max(self.bandwidth, capacity)
	}
	return max(self.bandwidth, int64(need))
}

// Each workspace keeps the directory and clock of its original host.
type harnessVolumeObserver struct {
	rate   *harnessVolumeRate
	clock  Clock
	parent string
}

// Workspaces opened outside a measured Harness have no sampler.
func (self harnessVolumeObserver) begin() time.Time {
	if self.clock == nil || self.rate == nil {
		return time.Time{}
	}
	return self.clock.Now()
}

// A workspace reports only the bytes that passed its own operation.
func (self harnessVolumeObserver) end(start time.Time, count int64) {
	if self.clock != nil && self.rate != nil {
		self.rate.observe(self.parent, count, self.clock.Now().Sub(start))
	}
}
