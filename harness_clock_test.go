//go:build !ios_extension && !sidecar_http

// The Harness tests' clock: a Clock a test moves, whose timers fire only when the test advances past them, on the
// test's goroutine, in time order, so no Harness test waits on real time (§22.4).

package sidecar

import (
	"context"
	"slices"
	"sync"
	"time"
)

// A wait for a time is set for that time itself (clock_at.go). Without this it is set by a timeout from a reading of the
// clock, and a step of the test between the two sets it late by the step, for a test that then waits for it forever.
var _ ClockAt = (*harnessTestClock)(nil)

// One timer, armed until its time.
type harnessTestTimer struct {
	at   time.Time
	seq  uint64
	fire func(at time.Time)
	// something waits for it on a channel, as a loop does between two of its steps; what limits a step calls a function
	isAwaited bool
}

// A clock a test moves.
type harnessTestClock struct {
	stateLock sync.Mutex
	now       time.Time
	timerSeq  uint64
	timers    []*harnessTestTimer
	// closed and replaced whenever a timer is armed
	armed chan struct{}
}

// A clock at a fixed date, so a test repeats.
func newHarnessTestClock() *harnessTestClock {
	return &harnessTestClock{
		now:   time.Date(2026, time.November, 24, 12, 0, 0, 0, time.UTC),
		armed: make(chan struct{}),
	}
}

func (self *harnessTestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *harnessTestClock) arm(at time.Time, fire func(at time.Time)) *harnessTestTimer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.armWithLock(at, fire)
}

func (self *harnessTestClock) armWithLock(at time.Time, fire func(at time.Time)) *harnessTestTimer {
	self.timerSeq += 1
	timer := &harnessTestTimer{at: at, seq: self.timerSeq, fire: fire}
	self.timers = append(self.timers, timer)
	close(self.armed)
	self.armed = make(chan struct{})
	return timer
}

// Arms a timer for at, or answers nil where the clock is there already.
func (self *harnessTestClock) armAt(at time.Time, fire func(at time.Time)) *harnessTestTimer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	timeout := at.Sub(self.now)
	if timeout <= 0 {
		return nil
	}
	return self.armWithLock(self.now.Add(timeout), fire)
}

// Takes timer back, false once it fired or was taken back.
func (self *harnessTestClock) disarm(timer *harnessTestTimer) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	index := slices.Index(self.timers, timer)
	if index < 0 {
		return false
	}
	self.timers = slices.Delete(self.timers, index, index+1)
	return true
}

func (self *harnessTestClock) After(timeout time.Duration) <-chan time.Time {
	fired := make(chan time.Time, 1)
	if timeout <= 0 {
		fired <- self.Now()
		return fired
	}
	self.arm(self.Now().Add(timeout), func(at time.Time) {
		fired <- at
	})
	return fired
}

func (self *harnessTestClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	if timeout <= 0 {
		go function()
		return func() bool { return false }
	}
	timer := self.arm(self.Now().Add(timeout), func(at time.Time) {
		function()
	})
	return func() bool { return self.disarm(timer) }
}

// See ClockAt: an Advance as the wait is set never sets it late.
func (self *harnessTestClock) AfterAt(at time.Time) <-chan time.Time {
	fired := make(chan time.Time, 1)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.now.Before(at) {
		fired <- self.now
		return fired
	}
	self.armWithLock(at, func(at time.Time) {
		fired <- at
	}).isAwaited = true
	return fired
}

// See ClockAt.
func (self *harnessTestClock) AfterFuncAt(at time.Time, function func()) (stop func() bool) {
	timer := self.armAt(at, func(time.Time) { function() })
	if timer == nil {
		go function()
		return func() bool { return false }
	}
	return func() bool { return self.disarm(timer) }
}

// Moves the clock forward by, firing each timer it passes in time order on this goroutine.
func (self *harnessTestClock) Advance(by time.Duration) {
	target := self.Now().Add(by)
	for {
		var next *harnessTestTimer
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			for _, timer := range self.timers {
				if timer.at.After(target) {
					continue
				}
				if next == nil || timer.at.Before(next.at) || (timer.at.Equal(next.at) && timer.seq < next.seq) {
					next = timer
				}
			}
			if next == nil {
				self.now = target
				return
			}
			index := slices.Index(self.timers, next)
			self.timers = slices.Delete(self.timers, index, index+1)
			self.now = next.at
		}()
		if next == nil {
			return
		}
		next.fire(next.at)
	}
}

// Moves the clock forward by, where a timer fires within that time. A wait for work of other goroutines asks again and again, and the
// clock doesn't run away under it.
func (self *harnessTestClock) advanceIfDue(by time.Duration) {
	isDue := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.ContainsFunc(self.timers, func(timer *harnessTestTimer) bool { return !timer.at.After(self.now.Add(by)) })
	}()
	if isDue {
		self.Advance(by)
	}
}

// Whether something waits on AfterAt's channel for exactly at.
func (self *harnessTestClock) isAwaitedAt(at time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.timers, func(timer *harnessTestTimer) bool { return timer.isAwaited && timer.at.Equal(at) })
}

// Moves the clock forward by with no timer fired: a device that slept, before its timers catch up.
func (self *harnessTestClock) Sleep(by time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(by)
}

// Returns once count timers are armed, or ctx ends.
func (self *harnessTestClock) AwaitTimers(ctx context.Context, count int) error {
	for {
		armed, enough := func() (chan struct{}, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.armed, count <= len(self.timers)
		}()
		if enough {
			return nil
		}
		select {
		case <-armed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Returns once a timer is armed for at, or ctx ends.
func (self *harnessTestClock) AwaitTimerAt(ctx context.Context, at time.Time) error {
	return self.AwaitTimersAt(ctx, at, 1)
}

// AwaitTimerAt for count timers at the same moment: one that something else gave up stands there until its time.
func (self *harnessTestClock) AwaitTimersAt(ctx context.Context, at time.Time, count int) error {
	for {
		armed, found := func() (chan struct{}, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			armedCount := 0
			for _, timer := range self.timers {
				if timer.at.Equal(at) {
					armedCount += 1
				}
			}
			return self.armed, count <= armedCount
		}()
		if found {
			return nil
		}
		select {
		case <-armed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// How many timers are armed.
func (self *harnessTestClock) TimerCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.timers)
}
