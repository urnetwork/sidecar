//go:build !ios_extension && !sidecar_http && !js

// Shared counter differencing. Read-only native metrics never start a
// process on a person's device or inspect any workspace contents.
package sidecar

import "sync"

// Keep separate counters for each daemon. The first observation uses
// the cumulative fraction since boot and each next the actual interval.
type harnessNativeMeter struct {
	stateLock sync.Mutex
	idle      uint64
	total     uint64
}

// CPU accounting is monotonic except for wraps and restarts.
func (self *harnessNativeMeter) load(idle, total uint64) float64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	previousIdle, previousTotal := self.idle, self.total
	self.idle, self.total = idle, total
	if idle >= previousIdle && total > previousTotal {
		idle -= previousIdle
		total -= previousTotal
	}
	if total == 0 {
		return 0
	}
	return 1 - float64(min(idle, total))/float64(total)
}
