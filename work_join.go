//go:build !ios_extension

// Identical work in flight, done once (DESIGN-THIRD-PASS §53.4; R-MANY-2, R-MANY-3): WorkJoin, by key.
//
//	first   the first caller of a key starts its work, on a goroutine of its own
//	others  a caller of a key in flight waits for the same work, and gets the same value or the same error
//	gone    a caller whose context ends leaves at once, the first caller too. The work goes on while anyone waits for
//	        it, and is canceled when the last has left
//	own     with NewWorkJoinWithin, what a caller would have had of work of its own it has beside another's. It leaves
//	        work that nothing was heard of (workHeard) for JoinTimeout, and takes no failure but one SharesError names.
//	        It then does the work itself, once and whole, with its own context's values and as many tries as they give.
//	        The work it left goes on for the callers that wait for it
//	chain   a caller that leaves silent work first joins newer work of the key. Of the many that leave at one moment one
//	        works and the others join it, so slow work is done once more for each JoinTimeout it is silent, and not once
//	        for each caller. A value goes to the callers of the key's newer works too, where Stands still lets them take
//	        it. A caller that has waited WaitTimeout in all does the work itself, at once where nothing was heard of the
//	        work it waits for, else once that is silent
//	step    leaving silent work and waiting for newer is one step, so a caller has the answer that comes at that moment,
//	        of the work it leaves or of the one it goes on to, and starts none for having missed it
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
	"slices"
	"sync"
	"time"
)

// Work that ended its goroutine without answering.
var errWorkJoinUnanswered = errors.New("work join: the work ended without an answer")

// See the file header.
type WorkJoin[K comparable, V any] struct {
	// the header's own and chain rows; nil waits for any work, and shares every failure
	within *WorkJoinWithin[K, V]

	stateLock sync.Mutex
	// each key's works in flight, oldest first
	keyWorks map[K][]*joinedWork[V]
	// how many works have begun
	workCount uint64
}

// How long and for what a caller waits for another's work: see the header's own and chain rows.
type WorkJoinWithin[K comparable, V any] struct {
	Clock Clock
	// how long the work may be silent
	JoinTimeout time.Duration
	// how long a caller waits in all for work that nothing was heard of
	WaitTimeout time.Duration
	// whether every caller takes a failure
	SharesError func(err error) bool
	// whether a caller of newer work may take the value of work begun before it, as things stand now
	Stands func(key K, value V) bool
}

// One piece of work in flight. The answer is written once, before done is closed, and only read after it.
type joinedWork[V any] struct {
	// its place among the works the join began, from 1
	order uint64
	// the callers waiting for it, under the join's stateLock
	callerCount int
	// when it was last heard of, its start included, and whether it was since, under the join's stateLock
	heardTime time.Time
	isHeard   bool
	cancel    context.CancelFunc
	done      chan struct{}

	value V
	err   error
	// a panic's value and stack, nil for none
	fault error
}

// A join with nothing in flight.
func NewWorkJoin[K comparable, V any]() *WorkJoin[K, V] {
	return NewWorkJoinWithin[K, V](nil)
}

// NewWorkJoin's, where a caller loses nothing by waiting for another's work: see the header's own row.
func NewWorkJoinWithin[K comparable, V any](within *WorkJoinWithin[K, V]) *WorkJoin[K, V] {
	return &WorkJoin[K, V]{within: within, keyWorks: map[K][]*joinedWork[V]{}}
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
// it uses is in use until it ends, which may be after a caller that gives up, or that older work answered, has returned;
// where first is false it never runs. An ended ctx is its error, and starts nothing.
func (self *WorkJoin[K, V]) Do(ctx context.Context, key K, work func(ctx context.Context) (V, error)) (value V, first bool, err error) {
	if err := ctx.Err(); err != nil {
		return value, false, err
	}
	startTime := self.now()
	current, first := self.join(ctx, key, work)
	for {
		answered, silent := self.await(ctx, key, current, first, startTime)
		if silent {
			if next, begun, moved := self.move(ctx, key, current, startTime, work); moved {
				current, first = next, begun
				continue
			}
			answered = true
		}
		if !answered {
			return value, first, ctx.Err()
		}
		if first || ctx.Err() != nil || self.shares(current) {
			break
		}
		// another's failure
		current, first = self.begin(ctx, key, work), true
	}
	if current.fault != nil {
		panic(current.fault)
	}
	return current.value, first, current.err
}

// Counts the caller into key's newest work in flight, started here where there is none. first says it was started.
func (self *WorkJoin[K, V]) join(ctx context.Context, key K, work func(ctx context.Context) (V, error)) (current *joinedWork[V], first bool) {
	now := self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.joinWithLock(ctx, key, nil, now, work)
}

// Takes the caller, which came at startTime, off current, silent for too long, and counts it into what it waits for next:
// its own work where it has waited WaitTimeout in all, else key's newest one, started here where none is newer than
// current. begun says it was started. moved is false where current's answer has come, and the caller then takes that.
func (self *WorkJoin[K, V]) move(ctx context.Context, key K, current *joinedWork[V], startTime time.Time, work func(ctx context.Context) (V, error)) (next *joinedWork[V], begun bool, moved bool) {
	now := self.now()
	// held for both halves: an answer that comes between them would find the caller in no work, and it would start one
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.leaveWithLock(key, current) {
		return nil, false, false
	}
	if self.within.WaitTimeout <= now.Sub(startTime) {
		// the chain's end
		return self.beginWithLock(ctx, key, now, work), true, true
	}
	next, begun = self.joinWithLock(ctx, key, current, now, work)
	return next, begun, true
}

// join for a caller that has left left, nil for none, and turns to no work begun before it. The state lock is held.
func (self *WorkJoin[K, V]) joinWithLock(ctx context.Context, key K, left *joinedWork[V], now time.Time, work func(ctx context.Context) (V, error)) (current *joinedWork[V], first bool) {
	if works := self.keyWorks[key]; 0 < len(works) {
		if current := works[len(works)-1]; left == nil || left.order < current.order {
			current.callerCount += 1
			return current, false
		}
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
	self.workCount += 1
	current := &joinedWork[V]{order: self.workCount, callerCount: 1, heardTime: now, cancel: cancel, done: make(chan struct{})}
	if self.within != nil {
		workCtx = context.WithValue(workCtx, workHeardKey{}, func() { self.hear(current) })
	}
	self.keyWorks[key] = append(self.keyWorks[key], current)
	go self.run(workCtx, key, current, work)
	return current
}

// The clock's time, zero with no clock.
func (self *WorkJoin[K, V]) now() time.Time {
	if self.within == nil {
		return time.Time{}
	}
	return self.within.Clock.Now()
}

// Notes that current was heard of.
func (self *WorkJoin[K, V]) hear(current *joinedWork[V]) {
	now := self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	current.heardTime, current.isHeard = now, true
}

// How much longer a caller that came at startTime waits for another's current if it stays silent.
func (self *WorkJoin[K, V]) hearTimeout(current *joinedWork[V], startTime time.Time) time.Duration {
	now := self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	timeout := min(self.within.JoinTimeout-now.Sub(current.heardTime), self.within.JoinTimeout)
	if !current.isHeard {
		timeout = min(timeout, self.within.WaitTimeout-now.Sub(startTime))
	}
	return timeout
}

// Whether every caller takes current's answer, once it has one.
func (self *WorkJoin[K, V]) shares(current *joinedWork[V]) bool {
	return self.within == nil || current.fault != nil || current.err == nil || self.within.SharesError(current.err)
}

// Waits for current's answer. answered is false where the caller, which came at startTime, has left without it, its ctx
// ended. silent says that it has no answer and is still counted in work that was silent for hearTimeout, which it did not
// start: it moves on (move).
func (self *WorkJoin[K, V]) await(ctx context.Context, key K, current *joinedWork[V], first bool, startTime time.Time) (answered bool, silent bool) {
	for {
		var timedOut chan struct{}
		stop := func() bool { return false }
		if !first && self.within != nil {
			timeout := self.hearTimeout(current, startTime)
			if timeout <= 0 {
				if ctx.Err() != nil {
					return !self.leave(key, current), false
				}
				return false, true
			}
			timedOut = make(chan struct{})
			stop = self.within.Clock.AfterFunc(timeout, func() { close(timedOut) })
		}
		select {
		case <-current.done:
			stop()
			return true, false
		case <-timedOut:
			// unless it was heard of since
		case <-ctx.Done():
			stop()
			// false where the answer came first
			return !self.leave(key, current), false
		}
	}
}

// Takes one caller off current, false where its answer has come. The last to leave cancels the work, which nobody
// joins from then on.
func (self *WorkJoin[K, V]) leave(key K, current *joinedWork[V]) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.leaveWithLock(key, current)
}

// The same with the state lock held.
func (self *WorkJoin[K, V]) leaveWithLock(key K, current *joinedWork[V]) bool {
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

// Sets current's answer, and a value that still stands as newer works' too, which end. False where no caller of
// current's takes it: every one has left, or older work answered them. The key is free of the works before anyone wakes.
func (self *WorkJoin[K, V]) answer(key K, current *joinedWork[V], value V, err error, fault error) bool {
	// whether the value stands is asked with no lock held, and only once newer work is there, which may begin meanwhile
	stands, judged := false, err != nil || fault != nil
	for {
		taken, ended := func() (bool, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			select {
			case <-current.done:
				return false, true
			default:
			}
			answered, newer := []*joinedWork[V]{current}, self.newerWithLock(key, current)
			if !judged && 0 < len(newer) {
				return false, false
			}
			if stands {
				answered = append(answered, newer...)
			}
			for _, work := range answered {
				self.forgetWithLock(key, work)
				work.value, work.err, work.fault = value, err, fault
				close(work.done)
				work.cancel()
			}
			return 0 < current.callerCount, true
		}()
		if ended {
			return taken
		}
		stands, judged = self.within.Stands(key, value), true
	}
}

// key's works in flight that began after current, none where current is not in flight. The state lock is held.
func (self *WorkJoin[K, V]) newerWithLock(key K, current *joinedWork[V]) []*joinedWork[V] {
	works := self.keyWorks[key]
	index := slices.Index(works, current)
	if index < 0 {
		return nil
	}
	return slices.Clone(works[index+1:])
}

// Takes current out of key's works in flight.
func (self *WorkJoin[K, V]) forgetWithLock(key K, current *joinedWork[V]) {
	works := slices.DeleteFunc(self.keyWorks[key], func(work *joinedWork[V]) bool { return work == current })
	if len(works) == 0 {
		delete(self.keyWorks, key)
		return
	}
	self.keyWorks[key] = works
}
