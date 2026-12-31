//go:build !ios_extension && !sidecar_http

// Only the native worker thread can lower its priority. Controller,
// approval and terminal goroutines keep their original scheduling class.
package sidecar

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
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
	if rank.yields() {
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

// The thread of one lowered call, for whoever comes to wait for its end. At
// the lowest priority a single read stands behind all else a busy device
// reads, up to most of a minute on a Mac, so the wait lifts the thread first.
type harnessPriorityLift struct {
	stateLock sync.Mutex
	// Somebody waits for the call. The lowered thread reads it without the
	// lock: what that thread holds, whoever waits for it would wait for too.
	asked atomic.Bool
	// The lowered thread while it runs the call, zero otherwise.
	thread uintptr
	// Ends the lift of that thread, on the thread itself.
	settle func()
	// Lowers the calling thread, nil for harnessInstallPriority.
	install func(harnessWorkPriority)
}

// From here on the call runs at the priority of whoever waits for it, also
// where it hasn't begun. Once it is over there is nothing to lift.
func (self *harnessPriorityLift) lift() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked.Store(true)
	if self.thread != 0 && self.settle == nil {
		self.settle = harnessLiftThread(self.thread)
	}
}

// Lowers the calling thread, unless the call is already waited for. The
// thread is named first, at its own priority, and lowered outside the lock.
func (self *harnessPriorityLift) enter(priority harnessWorkPriority) {
	if !self.name(harnessCurrentThread()) {
		return
	}
	install := self.install
	if install == nil {
		install = harnessInstallPriority
	}
	install(priority)
	// The lowering may have undone a lift that came just before it.
	if self.asked.Load() {
		harnessRaiseThread()
	}
}

// Names the thread for a lift, unless the call is already waited for.
func (self *harnessPriorityLift) name(thread uintptr) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.asked.Load() {
		return false
	}
	self.thread = thread
	return true
}

// The call is over and its thread about to exit: no lift may name it now. The
// thread raises itself before it takes the lock.
func (self *harnessPriorityLift) leave() {
	harnessRaiseThread()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.thread = 0
	if self.settle != nil {
		self.settle()
		self.settle = nil
	}
}

// Run one synchronous invocation that nobody lifts.
func harnessPriorityWorker(priority harnessWorkPriority, call func()) {
	(&harnessPriorityLift{}).run(priority, call)
}

// Run one synchronous invocation. A locked thread exits with its worker,
// even after a panic. Returning it to the Go runtime would leak its lowered
// class to unrelated callers and on Linux raising it may be forbidden. Only
// the process's main thread never exits, so no call is lowered on that one.
func (self *harnessPriorityLift) run(priority harnessWorkPriority, call func()) {
	if priority == harnessFullSpeed || runtime.GOOS == "js" {
		call()
		return
	}
	var worker sync.WaitGroup
	var fault any
	lowered := func() {
		defer func() { fault = recover() }()
		defer self.leave()
		self.enter(priority)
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
		if work.restartable && !lease.stopped && !work.rank.yields() {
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
