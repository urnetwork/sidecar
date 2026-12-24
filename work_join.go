//go:build !ios_extension

// Identical work in flight, done once (DESIGN-THIRD-PASS §53.4; R-MANY-2, R-MANY-3): WorkJoin, by key.
//
//	first   the first caller of a key starts its work, on a goroutine of its own
//	others  a caller of a key in flight waits for the same work, and gets the same value or the same error
//	gone    a caller whose context ends leaves at once, the first caller too. The work goes on while anyone waits for
//	        it, and is canceled when the last has left
//	own     with NewWorkJoinWithin, what a caller would have had of work of its own it has beside another's. It joins
//	        only work that was heard of (workHeard) within joinTimeout, leaves it once nothing was for that long, and
//	        takes no failure of it but one sharesError names. It then does the work itself, once and whole, with its
//	        own context's values and as many tries as they give; callers that come later join that. The work it left
//	        goes on for the callers that wait for it
//	after   nothing is kept: once the work has ended, or everyone has left it, the next caller starts it again
//
// Sharing work never shares trust (R-MANY-3): the value is what was read and no more. Each caller holds it to its own
// policy, taint, marks and receipts, before its first byte. A value goes to every caller at once, so nobody changes it.
// It must need no closing, since a value nobody is left to take is dropped.
//
// The work runs on a context with the first caller's values and none of its ends, so it sets its own time limit. A
// panic in it is every caller's, as if each had done the work itself. Safe for concurrent use: stateLock is never held
// across the work or a wait.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"
)

// Work that ended its goroutine without answering.
var errWorkJoinUnanswered = errors.New("work join: the work ended without an answer")

// See the file header.
type WorkJoin[K comparable, V any] struct {
	// the header's own row; a nil clock waits for any work, and shares every failure
	clock       Clock
	joinTimeout time.Duration
	sharesError func(err error) bool

	stateLock sync.Mutex
	// the newest work of each key
	keyWorks map[K]*joinedWork[V]
}

// One piece of work in flight. The answer is written once, before done is closed, and only read after it.
type joinedWork[V any] struct {
	// the callers waiting for it, under the join's stateLock
	callerCount int
	// when it was last heard of, its start included, under the join's stateLock; zero with no clock
	heardTime time.Time
	cancel    context.CancelFunc
	done      chan struct{}

	value V
	err   error
	// a panic's value and stack, nil for none
	fault error
}

// A join with nothing in flight.
func NewWorkJoin[K comparable, V any]() *WorkJoin[K, V] {
	return &WorkJoin[K, V]{keyWorks: map[K]*joinedWork[V]{}}
}

// NewWorkJoin's, where a caller loses nothing by waiting for another's work: see the header's own row.
func NewWorkJoinWithin[K comparable, V any](clock Clock, joinTimeout time.Duration, sharesError func(err error) bool) *WorkJoin[K, V] {
	return &WorkJoin[K, V]{clock: clock, joinTimeout: joinTimeout, sharesError: sharesError, keyWorks: map[K]*joinedWork[V]{}}
}

// The key of the function that says work was heard of.
type workHeardKey struct{}

// What work calls, with the context it was given, whenever it gets something of its answer. Never nil.
func workHeard(ctx context.Context) func() {
	if heard, ok := ctx.Value(workHeardKey{}).(func()); ok {
		return heard
	}
	return func() {}
}

// The answer of key's work: the one in flight, else work, which is then started. first says work was started, so what
// it uses is in use until it ends, which may be after a caller that gives up has returned; where first is false it
// never runs. An ended ctx is its error, and starts nothing.
func (self *WorkJoin[K, V]) Do(ctx context.Context, key K, work func(ctx context.Context) (V, error)) (value V, first bool, err error) {
	if err := ctx.Err(); err != nil {
		return value, false, err
	}
	current, first := self.join(ctx, key, work)
	answered := self.await(ctx, key, current, first)
	if !first && ctx.Err() == nil && (!answered || !self.shares(current)) {
		// another's work, silent or failed
		current, first = self.begin(ctx, key, work), true
		answered = self.await(ctx, key, current, first)
	}
	if !answered {
		return value, first, ctx.Err()
	}
	if current.fault != nil {
		panic(current.fault)
	}
	return current.value, first, current.err
}

// Counts the caller into key's work in flight, started here where there is none to wait for, which first says.
func (self *WorkJoin[K, V]) join(ctx context.Context, key K, work func(ctx context.Context) (V, error)) (current *joinedWork[V], first bool) {
	now := self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if current := self.keyWorks[key]; current != nil && (self.clock == nil || now.Sub(current.heardTime) < self.joinTimeout) {
		current.callerCount += 1
		return current, false
	}
	return self.beginWithLock(ctx, key, now, work), true
}

// Starts the caller's own work, which later callers of key join from here on.
func (self *WorkJoin[K, V]) begin(ctx context.Context, key K, work func(ctx context.Context) (V, error)) *joinedWork[V] {
	now := self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.beginWithLock(ctx, key, now, work)
}

// Registers the caller's work as the one later callers of key join, and starts it. The state lock is held.
func (self *WorkJoin[K, V]) beginWithLock(ctx context.Context, key K, now time.Time, work func(ctx context.Context) (V, error)) *joinedWork[V] {
	workCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	current := &joinedWork[V]{callerCount: 1, heardTime: now, cancel: cancel, done: make(chan struct{})}
	if self.clock != nil {
		workCtx = context.WithValue(workCtx, workHeardKey{}, func() { self.hear(current) })
	}
	self.keyWorks[key] = current
	go self.run(workCtx, key, current, work)
	return current
}

// The clock's time, zero with no clock.
func (self *WorkJoin[K, V]) now() time.Time {
	if self.clock == nil {
		return time.Time{}
	}
	return self.clock.Now()
}

// Notes that current was heard of.
func (self *WorkJoin[K, V]) hear(current *joinedWork[V]) {
	now := self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	current.heardTime = now
}

// How much longer another caller waits for current if it stays silent.
func (self *WorkJoin[K, V]) hearTimeout(current *joinedWork[V]) time.Duration {
	now := self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return min(self.joinTimeout-now.Sub(current.heardTime), self.joinTimeout)
}

// Whether every caller takes current's answer, once it has one.
func (self *WorkJoin[K, V]) shares(current *joinedWork[V]) bool {
	return self.clock == nil || current.fault != nil || current.err == nil || self.sharesError(current.err)
}

// Waits for current's answer, false where the caller has left without it: its ctx ended or, for a caller that did not
// start it, it was silent for joinTimeout.
func (self *WorkJoin[K, V]) await(ctx context.Context, key K, current *joinedWork[V], first bool) bool {
	for {
		var silent chan struct{}
		stop := func() bool { return false }
		if !first && self.clock != nil {
			silent = make(chan struct{})
			stop = self.clock.AfterFunc(self.hearTimeout(current), func() { close(silent) })
		}
		select {
		case <-current.done:
			stop()
			return true
		case <-silent:
			if 0 < self.hearTimeout(current) {
				continue
			}
		case <-ctx.Done():
			stop()
		}
		// false where the answer came first
		return !self.leave(key, current)
	}
}

// Takes one caller off current, false where its answer has come. The last to leave cancels the work, which nobody
// joins from then on.
func (self *WorkJoin[K, V]) leave(key K, current *joinedWork[V]) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	select {
	case <-current.done:
		return false
	default:
	}
	current.callerCount -= 1
	if current.callerCount == 0 {
		self.forgetWithLock(key, current)
		current.cancel()
	}
	return true
}

// Does the work and answers everyone waiting for it.
func (self *WorkJoin[K, V]) run(ctx context.Context, key K, current *joinedWork[V], work func(ctx context.Context) (V, error)) {
	defer current.cancel()
	value, err := *new(V), errWorkJoinUnanswered
	// deferred, so work that panics or ends its goroutine still answers
	defer func() {
		var fault error
		if recovered := recover(); recovered != nil {
			fault = fmt.Errorf("work join: %v\n%s", recovered, debug.Stack())
		}
		if !self.answer(key, current, value, err, fault) && fault != nil {
			// nobody is left to raise it
			panic(fault)
		}
	}()
	value, err = work(ctx)
}

// Sets current's answer, false where every caller has left it. The key is free before anyone wakes.
func (self *WorkJoin[K, V]) answer(key K, current *joinedWork[V], value V, err error, fault error) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.forgetWithLock(key, current)
	current.value, current.err, current.fault = value, err, fault
	close(current.done)
	return 0 < current.callerCount
}

// Frees key where it still names current: later work may hold it by now.
func (self *WorkJoin[K, V]) forgetWithLock(key K, current *joinedWork[V]) {
	if self.keyWorks[key] == current {
		delete(self.keyWorks, key)
	}
}
