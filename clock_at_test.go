//go:build !sidecar_http && !js

// clock_at.go's waits for a time (QD-1425): a ClockAt sets the wait for the time itself, and any other clock, the
// real one among them, for the timeout to the time from a reading of it, as before. Built where testAwait is.

package sidecar

import (
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A ClockAt over a testEnvelopeClock that fires its waits, recording what it is asked: the times its waits for a time
// are set for, and how many waits are set by a timeout instead. Its waits are the test clock's, for the timeout to the
// time, which nothing here moves the clock beside.
type testClockAt struct {
	clock *testEnvelopeClock

	stateLock    sync.Mutex
	atTimes      []time.Time
	timeoutCount int
}

var _ ClockAt = (*testClockAt)(nil)

func newTestClockAt() *testClockAt {
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	return &testClockAt{clock: clock}
}

// The times waits for a time were set for, in order, and the count of waits set by a timeout.
func (self *testClockAt) asked() ([]time.Time, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.atTimes), self.timeoutCount
}

func (self *testClockAt) Now() time.Time {
	return self.clock.Now()
}

func (self *testClockAt) After(timeout time.Duration) <-chan time.Time {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.timeoutCount += 1
	}()
	return self.clock.After(timeout)
}

func (self *testClockAt) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.timeoutCount += 1
	}()
	return self.clock.AfterFunc(timeout, function)
}

func (self *testClockAt) AfterAt(at time.Time) <-chan time.Time {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.atTimes = append(self.atTimes, at)
	}()
	return self.clock.After(at.Sub(self.clock.Now()))
}

func (self *testClockAt) AfterFuncAt(at time.Time, function func()) (stop func() bool) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.atTimes = append(self.atTimes, at)
	}()
	return self.clock.AfterFunc(at.Sub(self.clock.Now()), function)
}

// On a ClockAt, both helpers set the wait for the time itself, and set none by a timeout; each fires once the clock
// reaches its time.
func TestClockAfterAtSetsAClockAtsWaitForTheTime(t *testing.T) {
	clock := newTestClockAt()
	at := clock.Now().Add(time.Second)
	later := at.Add(time.Second)
	fired := ClockAfterAt(clock, at)
	called := make(chan struct{})
	ClockAfterFuncAt(clock, later, func() {
		close(called)
	})
	if times, timeoutCount := clock.asked(); !slices.EqualFunc(times, []time.Time{at, later}, time.Time.Equal) || timeoutCount != 0 {
		t.Fatalf("waits for a time set for %v, %d set by a timeout", times, timeoutCount)
	}
	clock.clock.Advance(2 * time.Second)
	testAwait(t, fired, "the wait for the time")
	testAwait(t, called, "the call at the time")
}

// On a clock that is no ClockAt, both helpers set the wait for the timeout to the time from a reading of the clock, so
// with nothing moving the clock beside them the wait ends at the time itself.
func TestClockAfterAtTimesAnotherClockFromAReading(t *testing.T) {
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	waits := clock.waitCount.Value()
	at := clock.Now().Add(time.Second)
	fired := ClockAfterAt(clock, at)
	if set, _ := clock.waitAt(waits, at); !set {
		t.Fatal("no wait set for the timeout to the time")
	}
	called := make(chan struct{})
	ClockAfterFuncAt(clock, at, func() {
		close(called)
	})
	clock.Advance(time.Second)
	testAwait(t, fired, "the wait for the time")
	testAwait(t, called, "the call at the time")
}

// A clock whose timers count elapsed time, as the real one's do, beside a wall clock that its keeper steps. The test
// ends each timer by hand.
type testSteppedClock struct {
	stateLock sync.Mutex
	now       time.Time
	timeouts  []time.Duration
	functions []func()
	stopCount int
}

// The wall clock's time, as the test last stepped it.
func (self *testSteppedClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

// A wait that never ends.
func (self *testSteppedClock) After(timeout time.Duration) <-chan time.Time {
	return make(chan time.Time)
}

// Notes the timer, which the test ends itself.
func (self *testSteppedClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.timeouts = append(self.timeouts, timeout)
	self.functions = append(self.functions, function)
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.stopCount += 1
		return true
	}
}

// The wall clock shows the timeout of the last timer set less stepBack as that timer ends.
func (self *testSteppedClock) endTimer(stepBack time.Duration) {
	self.stateLock.Lock()
	last := len(self.timeouts) - 1
	self.now = self.now.Add(self.timeouts[last] - stepBack)
	function := self.functions[last]
	self.stateLock.Unlock()
	function()
}

// A function set for a time of the real clock is not called before the wall clock shows it, though the wall clock was
// set back while the timer ran: the wait goes on for what is left, and once only.
func TestClockAfterFuncReachedOutlastsAStepBack(t *testing.T) {
	clock := &testSteppedClock{now: time.Date(2026, time.November, 8, 9, 10, 11, 0, time.UTC)}
	at := clock.Now().Add(2 * time.Minute)
	calls := 0
	stop := clockAfterFuncReached(clock, at, func() { calls += 1 })
	clock.endTimer(15 * time.Millisecond)
	if calls != 0 {
		t.Fatalf("called %s before its time", at.Sub(clock.Now()))
	}
	if !slices.Equal(clock.timeouts, []time.Duration{2 * time.Minute, 15 * time.Millisecond}) {
		t.Fatalf("timers of %v", clock.timeouts)
	}
	clock.endTimer(0)
	if calls != 1 || len(clock.timeouts) != 2 {
		t.Fatalf("%d calls at the time, timers of %v", calls, clock.timeouts)
	}
	if stop() {
		t.Error("stopped a wait whose function was called")
	}

	// one stopped as it waits on is not called, and stops the timer set last
	stop = clockAfterFuncReached(clock, clock.Now().Add(time.Minute), func() { calls += 1 })
	clock.endTimer(time.Second)
	if !stop() || stop() || clock.stopCount != 1 {
		t.Errorf("a wait stopped as it waits on stopped %d timers", clock.stopCount)
	}
	clock.endTimer(0)
	if calls != 1 || len(clock.timeouts) != 4 {
		t.Errorf("%d calls after a stop, timers of %v", calls, clock.timeouts)
	}
}

// On the real clock, which is no ClockAt, a time already passed fires at once, as its timeout, not positive, does.
func TestClockAfterAtOnTheRealClockFiresAPassedTimeAtOnce(t *testing.T) {
	clock := RealClock{}
	passed := clock.Now().Add(-time.Second)
	testAwait(t, ClockAfterAt(clock, passed), "the wait for a passed time")
	called := make(chan struct{})
	ClockAfterFuncAt(clock, passed, func() {
		close(called)
	})
	testAwait(t, called, "the call at a passed time")
}

// The real clock's timer calls a function set for a time through the wait that reads the wall clock again
// (TestClockAfterFuncReachedOutlastsAStepBack has that wait on a wall clock set back), and a clock that only builds on the
// real one, which keeps a time of its own, does not.
func TestClockAfterFuncAtWaitsOnTheRealClockForItsTime(t *testing.T) {
	for _, step := range []struct {
		clock Clock
		waits bool
	}{{clock: RealClock{}, waits: true}, {clock: &sleepingTestClock{}}} {
		called := make(chan string, 1)
		ClockAfterFuncAt(step.clock, step.clock.Now(), func() {
			stack := make([]byte, 64*1024)
			called <- string(stack[:runtime.Stack(stack, false)])
		})
		stack := testAwait(t, called, "the call at the time")
		if waits := strings.Contains(stack, "(*clockReachedWait).timerEnded("); waits != step.waits {
			t.Errorf("%T: called by the wait that reads the clock again %v, want %v:\n%s", step.clock, waits, step.waits, stack)
		}
	}
}
