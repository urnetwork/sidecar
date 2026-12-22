//go:build !ios_extension && !sidecar_http

// Only the native worker thread can lower its priority. Controller,
// approval and terminal goroutines keep their original scheduling class.
package sidecar

import (
	"context"
	"runtime"
	"sync"
	"time"
)

// The caller's own class, the first pass below a person, and idle work.
type harnessWorkPriority int

const (
	harnessFullSpeed harnessWorkPriority = iota
	harnessUtility
	harnessBackground
)

// A missing activity counter on a desktop never assumes the person left.
// Enclave capacity and the mobile foreground rules remain independent.
func (self HarnessHostSample) priority(source HarnessHostSource, rank harnessHostRank, at time.Time, idle time.Duration) harnessWorkPriority {
	if source.Phone || source.Enclave || !source.Local {
		return harnessFullSpeed
	}
	if rank >= harnessHostLater {
		return harnessBackground
	}
	if self.Screen || self.LastInput.IsZero() || at.Sub(self.LastInput) < idle {
		return harnessUtility
	}
	return harnessFullSpeed
}

// Snapshot under the scheduler lock. No platform callback runs under it.
func (self *harnessHostLease) priority() harnessWorkPriority {
	if self == nil {
		return harnessFullSpeed
	}
	self.pool.stateLock.Lock()
	defer self.pool.stateLock.Unlock()
	return self.host.sample.priority(self.host.source, self.request.work.rank, self.pool.clock.Now(), self.pool.settings.PersonIdle)
}

// Run one synchronous invocation. A locked thread exits with its worker,
// even after a panic. Returning it to the Go runtime would leak its lowered
// class to unrelated callers and on Linux raising it may be forbidden. Only
// the process's main thread never exits, so no call is lowered on that one.
func harnessPriorityWorker(priority harnessWorkPriority, call func()) {
	if priority == harnessFullSpeed || runtime.GOOS == "js" {
		call()
		return
	}
	var worker sync.WaitGroup
	var fault any
	lowered := func() {
		defer func() { fault = recover() }()
		harnessInstallPriority(priority)
		call()
	}
	worker.Go(func() {
		runtime.LockOSThread()
		if !harnessMainThread() {
			lowered()
			return
		}
		// Held here, the main thread runs nothing else, so this one is another.
		defer runtime.UnlockOSThread()
		var other sync.WaitGroup
		other.Go(func() {
			runtime.LockOSThread()
			lowered()
		})
		other.Wait()
	})
	worker.Wait()
	if fault != nil {
		panic(fault)
	}
}

// A return to an idle device interrupts only harmless read work. A
// restart uses the ordinary lease path and picks up the new utility class.
func (self *harnessHost) yieldOnReturnWithLock(previous HarnessHostSample, at time.Time, idle time.Duration) []context.CancelFunc {
	if previous.priority(self.source, harnessHostFirst, at, idle) != harnessFullSpeed ||
		self.sample.priority(self.source, harnessHostFirst, at, idle) != harnessUtility {
		return nil
	}
	var stop []context.CancelFunc
	for lease := range self.active {
		work := lease.request.work
		if work.restartable && !lease.stopped && work.rank < harnessHostLater {
			lease.stopped = true
			stop = append(stop, lease.cancel)
		}
	}
	return stop
}

// Record only the time of an authenticated person's input. This never
// writes input content or sends attendance information to another host.
func (self *HarnessHostPool) personActive() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	at := self.clock.Now()
	var stop []context.CancelFunc
	for _, host := range self.hosts {
		if !host.source.Local || host.source.Phone || host.source.Enclave {
			continue
		}
		previous := host.sample
		host.sample.LastInput = at
		stop = host.yieldOnReturnWithLock(previous, at, self.settings.PersonIdle)
		self.changedWithLock()
	}
	self.stateLock.Unlock()
	for _, cancel := range stop {
		cancel()
	}
}
