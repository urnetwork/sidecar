// The clock a whole world shares (INTEGRATION.md 10.2 and 10.8 item 14): real time and an offset the case moves, so 72
// hours, 30 days or a year pass by the step while TLS, tokens and waits under way still see time run. A FakeClock
// stands still between steps, which a world of real services cannot live on.
//
// Every(name, interval, run) gives the clock a worker's pass, which AdvanceTo runs at each of its own times on the way,
// in time order: a grace that ends in 90 days sees the hourly pass at each hour, and a warning due on day 60 is sent on
// day 60. What it does not move is a clock nobody gave it: Postgres' now() and the kernel's.

package sidecartest

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

type CaseClockSettings struct {
	// The furthest one AdvanceTo goes, so a mistaken date fails at once in place of running a million passes.
	MaxAdvance time.Duration
	// The most passes one AdvanceTo runs, all workers together.
	MaxPassCount int
}

func DefaultCaseClockSettings() *CaseClockSettings {
	return &CaseClockSettings{
		MaxAdvance:   2 * 365 * 24 * time.Hour,
		MaxPassCount: 50000,
	}
}

// One pass of a worker, at now on the clock.
type CaseClockPass func(ctx context.Context, now time.Time) error

type caseClockWorker struct {
	name     string
	interval time.Duration
	// on the world's clock, whatever part's clock registered it
	next   time.Time
	run    CaseClockPass
	passes int
}

// What waits for a time on the clock: an After or an AfterFunc.
type caseClockTimer struct {
	at    time.Time
	fire  func(now time.Time)
	timer *time.Timer
}

// The shared clock itself. The zero offset is real time.
type caseClockBase struct {
	settings *CaseClockSettings
	log      *CaseLog

	// one AdvanceTo at a time
	advanceLock sync.Mutex

	stateLock sync.Mutex
	offset    time.Duration
	workers   []*caseClockWorker
	timers    map[*caseClockTimer]*CaseClock
}

// A sidecar.Clock over the world's time: the world's own, or one part's that is wrong by a skew. Safe for concurrent
// use.
type CaseClock struct {
	base *caseClockBase
	name string
	// under base's stateLock
	skew time.Duration
}

var _ sidecar.Clock = (*CaseClock)(nil)

// The world's clock, at real time. log nil keeps its own; settings nil takes the defaults.
func NewCaseClock(log *CaseLog, settings *CaseClockSettings) *CaseClock {
	if log == nil {
		log = NewCaseLog()
	}
	if settings == nil {
		settings = DefaultCaseClockSettings()
	}
	return &CaseClock{
		name: "world",
		base: &caseClockBase{settings: settings, log: log, timers: map[*caseClockTimer]*CaseClock{}},
	}
}

// The world's time, with no part's skew.
func (self *caseClockBase) nowWithLock() time.Time {
	return time.Now().Add(self.offset)
}

func (self *CaseClock) nowWithLock() time.Time {
	return self.base.nowWithLock().Add(self.skew)
}

func (self *CaseClock) Now() time.Time {
	self.base.stateLock.Lock()
	defer self.base.stateLock.Unlock()
	return self.nowWithLock()
}

// Fires at now plus timeout on this clock, whether time runs there or a step passes it.
func (self *CaseClock) After(timeout time.Duration) <-chan time.Time {
	fired := make(chan time.Time, 1)
	self.start(timeout, func(now time.Time) { fired <- now })
	return fired
}

func (self *CaseClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	return self.start(timeout, func(time.Time) { go function() })
}

func (self *CaseClock) start(timeout time.Duration, fire func(now time.Time)) (stop func() bool) {
	timer := &caseClockTimer{fire: fire}
	func() {
		self.base.stateLock.Lock()
		defer self.base.stateLock.Unlock()
		timer.at = self.nowWithLock().Add(timeout)
		self.base.timers[timer] = self
		self.armWithLock(timer)
	}()
	return func() bool {
		self.base.stateLock.Lock()
		defer self.base.stateLock.Unlock()
		if self.base.timers[timer] == nil {
			return false
		}
		delete(self.base.timers, timer)
		timer.timer.Stop()
		return true
	}
}

// Sets timer for what is left on this clock now.
func (self *CaseClock) armWithLock(timer *caseClockTimer) {
	if timer.timer != nil {
		timer.timer.Stop()
	}
	timer.timer = time.AfterFunc(max(timer.at.Sub(self.nowWithLock()), 0), func() {
		now, due := func() (time.Time, bool) {
			self.base.stateLock.Lock()
			defer self.base.stateLock.Unlock()
			now := self.nowWithLock()
			if self.base.timers[timer] == nil {
				return now, false
			}
			if now.Before(timer.at) {
				// the clock went back since this was set
				self.armWithLock(timer)
				return now, false
			}
			delete(self.base.timers, timer)
			return now, true
		}()
		if due {
			timer.fire(now)
		}
	})
}

func (self *caseClockBase) rearmWithLock() {
	for timer, clock := range self.timers {
		clock.armWithLock(timer)
	}
}

// Gives the clock a worker's pass, run at interval from now on each time AdvanceTo passes. Time that merely runs does
// not run it: a case that wants a pass now steps to it.
func (self *CaseClock) Every(name string, interval time.Duration, run CaseClockPass) error {
	err := func() error {
		self.base.stateLock.Lock()
		defer self.base.stateLock.Unlock()
		if name == "" || interval <= 0 || run == nil {
			return &CaseUnscriptedError{Piece: "clock", Call: "every", Why: "a pass needs a name, an interval and something to run"}
		}
		if slices.ContainsFunc(self.base.workers, func(worker *caseClockWorker) bool { return worker.name == name }) {
			return &CaseUnscriptedError{Piece: "clock", Call: "every " + name, Why: "the clock already runs a pass of that name"}
		}
		self.base.workers = append(self.base.workers, &caseClockWorker{name: name, interval: interval, next: self.base.nowWithLock().Add(interval), run: run})
		return nil
	}()
	self.base.log.Add("clock", "every", fmt.Sprintf("%s %s", name, interval), err)
	return err
}

// How often name's pass has run, 0 for one the clock does not know.
func (self *CaseClock) PassCount(name string) int {
	self.base.stateLock.Lock()
	defer self.base.stateLock.Unlock()
	for _, worker := range self.base.workers {
		if worker.name == name {
			return worker.passes
		}
	}
	return 0
}

// AdvanceTo by a length of time.
func (self *CaseClock) Advance(ctx context.Context, length time.Duration) error {
	return self.AdvanceTo(ctx, self.Now().Add(length))
}

// Steps this clock, and every clock of its world with it, to at: each worker's pass runs at each of its times on the
// way, and each wait due by then fires. It ends at the first pass that fails, at that pass's time. A time already past
// is refused, since a world whose clock goes back is a fault: Skew sets one part's wrong.
func (self *CaseClock) AdvanceTo(ctx context.Context, at time.Time) error {
	self.base.advanceLock.Lock()
	defer self.base.advanceLock.Unlock()
	start := self.Now()
	passCount := 0
	err := func() error {
		if at.Before(start) {
			return &CaseUnscriptedError{Piece: "clock", Call: "advance", Why: fmt.Sprintf("%s is already past at %s", at.UTC(), start.UTC())}
		}
		if self.base.settings.MaxAdvance < at.Sub(start) {
			return &CaseUnscriptedError{Piece: "clock", Call: "advance", Why: fmt.Sprintf("%s is over the most one step goes, %s", at.Sub(start), self.base.settings.MaxAdvance)}
		}
		for {
			run, name, workerTime := self.nextPass(at)
			if run == nil {
				break
			}
			if passCount == self.base.settings.MaxPassCount {
				return &CaseUnscriptedError{Piece: "clock", Call: "advance", Why: fmt.Sprintf("the step runs over %d passes", passCount)}
			}
			passCount += 1
			self.stepTo(workerTime)
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := run(ctx, workerTime); err != nil {
				return fmt.Errorf("%s's pass at %s: %w", name, workerTime.UTC(), err)
			}
		}
		self.stepTo(at)
		return nil
	}()
	self.base.log.Add("clock", "advance", fmt.Sprintf("from %s to %s, %d passes", start.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339), passCount), err)
	return err
}

// The earliest pass due once this clock reads at, counted as run, with what this clock reads at its time. nil: none is
// due.
func (self *CaseClock) nextPass(at time.Time) (run CaseClockPass, name string, workerTime time.Time) {
	self.base.stateLock.Lock()
	defer self.base.stateLock.Unlock()
	var earliest *caseClockWorker
	for _, worker := range self.base.workers {
		if !at.Add(-self.skew).Before(worker.next) && (earliest == nil || worker.next.Before(earliest.next)) {
			earliest = worker
		}
	}
	if earliest == nil {
		return nil, "", time.Time{}
	}
	workerTime = earliest.next.Add(self.skew)
	earliest.next = earliest.next.Add(earliest.interval)
	earliest.passes += 1
	return earliest.run, earliest.name, workerTime
}

// Moves the world's offset so this clock reads at, unless time has already run past it.
func (self *CaseClock) stepTo(at time.Time) {
	self.base.stateLock.Lock()
	defer self.base.stateLock.Unlock()
	if step := at.Sub(self.nowWithLock()); 0 < step {
		self.base.offset += step
		self.base.rearmWithLock()
	}
}

// A clock of one part of the world that is wrong by skew: a device two hours off, a server that drifts. It moves with
// the world, and SetSkew puts it right.
func (self *CaseClock) Skewed(name string, skew time.Duration) *CaseClock {
	clock := &CaseClock{base: self.base, name: name}
	clock.SetSkew(skew)
	return clock
}

func (self *CaseClock) SetSkew(skew time.Duration) {
	func() {
		self.base.stateLock.Lock()
		defer self.base.stateLock.Unlock()
		self.skew = skew
		self.base.rearmWithLock()
	}()
	self.base.log.Add("clock", "skew", fmt.Sprintf("%s by %s", self.name, skew), nil)
}
