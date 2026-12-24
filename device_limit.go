//go:build !ios_extension && !sidecar_http

// The limits a device holds its agents' calls to, which a call waits at before it is refused (DESIGN-THIRD-PASS §53.6;
// R-MANY-4, D-MANY-3, Q-MANY-6): DeviceLimit is a rate, so many calls a window, or a room, so many at once. The rates
// of fetches, searches, connected services and calendars are each one, and so is the egress's room for windows.
//
//	line     a call that finds no place waits. The agents with a call waiting take turns, and each one's calls go in
//	         the order they came, so one agent's burst never stands before another agent's single call
//	until    the deadline the caller gives, half its call's own timeout (DeviceLimitSettings.waitUntil)
//	refused  a *DeviceLimitError that says when to try again, a later time for each call refused, so calls that were
//	         refused together don't come back together
//	back     DevicePlace.GiveBack ends a room's place, and undoes a rate's where its call was refused after all: a
//	         refused call uses nothing
//	seen     a Harness call's wait is the register's K-143, through Harness.Wait, so its run shows it and its cause
//
// Safe for concurrent use: stateLock is never held across a wait.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// How a device's limits make a call wait.
type DeviceLimitSettings struct {
	// A call waits at most its own timeout over this at the device's limits, all of them together: 2, half
	// (Q-MANY-6), so 10 s for a fetch, which leaves as long to do the work. 0 or less waits at none.
	WaitTimeoutDivisor int
	// A room's place comes free when a call ends, which nothing foretells, so a refused call is told to try again this
	// long after the call refused before it: 500 ms, a reading.
	RoomRetryInterval time.Duration
}

// The defaults, the only place one is set.
func DefaultDeviceLimitSettings() *DeviceLimitSettings {
	return &DeviceLimitSettings{
		WaitTimeoutDivisor: 2,
		RoomRetryInterval:  500 * time.Millisecond,
	}
}

// Until when a call that began at now and has timeout may wait. Nil settings read the defaults.
func (self *DeviceLimitSettings) waitUntil(now time.Time, timeout time.Duration) time.Time {
	settings := self
	if settings == nil {
		settings = DefaultDeviceLimitSettings()
	}
	if settings.WaitTimeoutDivisor <= 0 {
		return now
	}
	return now.Add(timeout / time.Duration(settings.WaitTimeoutDivisor))
}

// What newDeviceCall builds on.
type DeviceCallArgs struct {
	// Whose turn it takes. The zero Id is the person's own.
	AgentId Id
	// The run whose fetches share a window with its own; the zero Id for a call of no run, which shares none.
	RunId Id
	// The call's own timeout, of which a part may go to waiting (DeviceLimitSettings.WaitTimeoutDivisor).
	Timeout time.Duration
	// Nil reads the defaults.
	Settings *DeviceLimitSettings
	// Nil reads real time.
	Clock Clock
}

// One call as the device's limits see it, carried by its context through the parts that each hold a limit: whose it is,
// until when it may wait in all, and what was taken for it, which goes back where a limit refused it before anything
// left for it. Safe for concurrent use.
type DeviceCall struct {
	AgentId Id
	RunId   Id
	// When it began, and until when it may wait.
	Began time.Time
	Until time.Time

	stateLock sync.Mutex
	// what gives back each allowance and place taken for it
	giveBacks []func()
	// it holds its place in the device's rate of its kind of call (FetchClient.Turn, WebSearchClient.Turn)
	turn bool
	// a window was opened for it, or one that is kept carried it; a limit refused it
	windowOpened bool
	refused      bool
	// how long it waited for windows
	windowWaited time.Duration
}

// A call that begins now.
func newDeviceCall(args *DeviceCallArgs) *DeviceCall {
	now := clockOrReal(args.Clock).Now()
	return &DeviceCall{AgentId: args.AgentId, RunId: args.RunId, Began: now, Until: args.Settings.waitUntil(now, args.Timeout)}
}

// The context key a DeviceCall rides under.
type deviceCallContextKey struct{}

// ctx carrying the call.
func (self *DeviceCall) context(ctx context.Context) context.Context {
	return context.WithValue(ctx, deviceCallContextKey{}, self)
}

// The call ctx carries, and false with a new one of args where it carries none, its agent and run the Harness call's
// where ctx carries that: the caller that made one ends it.
func deviceCallOf(ctx context.Context, args *DeviceCallArgs) (*DeviceCall, bool) {
	if call, ok := ctx.Value(deviceCallContextKey{}).(*DeviceCall); ok && call != nil {
		return call, true
	}
	call := newDeviceCall(args)
	if harnessCall, ok := HarnessCallFromContext(ctx); ok {
		call.AgentId = harnessCall.AgentId()
		if run := harnessCall.Run(); run != nil {
			call.RunId = run.Id()
		}
	}
	return call, false
}

// Whom a window opened by ctx's call is kept for, its run's fetches (SidecarEgressSessionArgs.Keep): nil for a call of no
// run.
func deviceCallKeep(ctx context.Context) *Id {
	call, ok := ctx.Value(deviceCallContextKey{}).(*DeviceCall)
	if !ok || call == nil || call.RunId == (Id{}) {
		return nil
	}
	runId := call.RunId
	return &runId
}

// Keeps giveBack, which gives back what was just taken for the call.
func (self *DeviceCall) took(giveBack func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.giveBacks = append(self.giveBacks, giveBack)
}

// Whether the call holds its place in the device's rate of its kind.
func (self *DeviceCall) holdsTurn() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.turn
}

// Keeps place, the call's in the device's rate of its kind.
func (self *DeviceCall) tookTurn(place *DevicePlace) {
	self.took(place.GiveBack)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.turn = true
}

// Notes how the call's asking for a window went, having waited for waited: it holds one, or was refused at a limit.
func (self *DeviceCall) noteWindow(err error, waited time.Duration) {
	_, limited := deviceLimitErrorOf(err)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.windowOpened = self.windowOpened || err == nil
	self.refused = self.refused || limited
	self.windowWaited += waited
}

// How long the call has waited for windows so far.
func (self *DeviceCall) windowWait() time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.windowWaited
}

// Gives back everything taken for the call, once.
func (self *DeviceCall) giveBack() {
	giveBacks := func() []func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		giveBacks := self.giveBacks
		self.giveBacks, self.turn = nil, false
		return giveBacks
	}()
	for _, giveBack := range slices.Backward(giveBacks) {
		giveBack()
	}
}

// Ends the call: where a limit refused it and no window carried it, what was taken for it is given back, so a refused
// call uses nothing (R-MANY-4).
func (self *DeviceCall) end() {
	unused := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.refused && !self.windowOpened
	}()
	if unused {
		self.giveBack()
	}
}

// A call that got no place at a device's limit: refused once it had waited as long as it may, or ended by its own
// context as it waited. It used nothing, so its caller gives back what it had taken for it.
type DeviceLimitError struct {
	// The limit, as DeviceLimitArgs.On.
	On string
	// How long until a place may be free, no two refused calls' the same moment; 0 where the call's context ended it.
	RetryAfter time.Duration
	// The context's error where it ended the wait, nil for a refusal.
	Err error

	limit *DeviceLimit
}

// The limit, in words. When to try again is RetryAfter, which the caller's own refusal says.
func (self *DeviceLimitError) Error() string {
	if self.Err != nil {
		return fmt.Sprintf("the call ended waiting at this device's limit of %s: %s", self.On, self.Err)
	}
	return "this device is at its limit of " + self.On
}

// The context's error, nil for a refusal.
func (self *DeviceLimitError) Unwrap() error {
	return self.Err
}

// The refusal as another caller of the same work is told it, with its own time to try again.
func (self *DeviceLimitError) again() *DeviceLimitError {
	if self.Err != nil || self.limit == nil {
		return self
	}
	return self.limit.refusal()
}

// err's device limit, and whether it names one: its call used nothing.
func deviceLimitErrorOf(err error) (*DeviceLimitError, bool) {
	limitErr := (*DeviceLimitError)(nil)
	limited := errors.As(err, &limitErr)
	return limitErr, limited
}

// Whether err is a device limit's refusal, a call that ended waiting aside.
func deviceLimitRefuses(err error) bool {
	limitErr, ok := deviceLimitErrorOf(err)
	return ok && limitErr.Err == nil
}

// times without one that is at: how a count kept as the times of its calls takes one back.
func withoutTime(times []time.Time, at time.Time) []time.Time {
	index := slices.IndexFunc(times, at.Equal)
	if index < 0 {
		return times
	}
	return slices.Concat(times[:index], times[index+1:])
}

// What NewDeviceLimit builds on.
type DeviceLimitArgs struct {
	// What the limit counts, in words, for a wait's event and a refusal: "5 web fetches a second".
	On string
	// The places. A limit of 0 or less refuses every call at once.
	MaxCount int
	// A rate's window, each place its call's for this long; 0 for a room, each place its call's until it is given back.
	Window time.Duration
	// The limit's life: its waits end with it. Nil never ends.
	Ctx context.Context
	// Called, with no lock held, by each call that finds no place, for a room whose holder may free one it keeps for
	// nobody; nil for none.
	OnWait func()
	// Nil reads the defaults.
	Settings *DeviceLimitSettings
	// Nil reads real time.
	Clock Clock
}

// See the file header.
type DeviceLimit struct {
	ctx      context.Context
	on       string
	maxCount int
	window   time.Duration
	onWait   func()
	settings *DeviceLimitSettings
	clock    Clock

	stateLock sync.Mutex
	// the places taken: a rate's within its window, oldest first; a room's until given back
	places []*DevicePlace
	// the agents with a call waiting, the next turn's first, and each one's calls in the order they came
	agentTurns     []Id
	agentIdWaiters map[Id][]*deviceWaiter
	waiterCount    int
	// a rate's next place is being waited for on the clock
	armed bool
	// the time the last refused call was told
	retryAt time.Time
}

// One call waiting for a place.
type deviceWaiter struct {
	agentId Id
	// closed with place set
	ready chan struct{}
	place *DevicePlace
}

// A place a call took.
type DevicePlace struct {
	limit *DeviceLimit
	// when it was taken
	at time.Time
}

// A limit over args with every place free.
func NewDeviceLimit(args *DeviceLimitArgs) *DeviceLimit {
	settings := args.Settings
	if settings == nil {
		settings = DefaultDeviceLimitSettings()
	}
	ctx := args.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return &DeviceLimit{
		ctx:            ctx,
		on:             args.On,
		maxCount:       args.MaxCount,
		window:         args.Window,
		onWait:         args.OnWait,
		settings:       settings,
		clock:          clockOrReal(args.Clock),
		agentIdWaiters: map[Id][]*deviceWaiter{},
	}
}

// A place for call, waiting for one until its Until; a time that has come waits for none. A call that gets none is
// answered a *DeviceLimitError, one whose context or whose limit's ended with that end as its Err.
func (self *DeviceLimit) Take(ctx context.Context, call *DeviceCall) (*DevicePlace, error) {
	if err := cmp.Or(ctx.Err(), self.ctx.Err()); err != nil {
		return nil, &DeviceLimitError{On: self.on, Err: err, limit: self}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.ctx, cancel)
	defer stop()
	waiter := self.join(call.AgentId)
	err := self.wait(ctx, waiter, call.Until)
	if err == nil {
		return waiter.place, nil
	}
	place := self.leave(waiter)
	switch {
	case ctx.Err() != nil:
		if place != nil {
			place.GiveBack()
		}
		return nil, &DeviceLimitError{On: self.on, Err: ctx.Err(), limit: self}
	case place != nil:
		// the place came with the deadline
		return place, nil
	case !errors.Is(err, ErrHarnessWaitDeadline):
		return nil, err
	}
	return nil, self.refusal()
}

// Take for a place among windows, or sessions like them, noted on call.
func (self *DeviceLimit) takeWindow(ctx context.Context, call *DeviceCall) (*DevicePlace, error) {
	start := self.clock.Now()
	place, err := self.Take(ctx, call)
	call.noteWindow(err, self.clock.Now().Sub(start))
	return place, err
}

// How many calls wait for a place.
func (self *DeviceLimit) WaiterCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.waiterCount
}

// Puts a call of agentId in line, its place given at once where one is free.
func (self *DeviceLimit) join(agentId Id) *deviceWaiter {
	now := self.clock.Now()
	waiter := &deviceWaiter{agentId: agentId, ready: make(chan struct{})}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.agentIdWaiters[agentId]) == 0 {
		self.agentTurns = append(self.agentTurns, agentId)
	}
	self.agentIdWaiters[agentId] = append(self.agentIdWaiters[agentId], waiter)
	self.waiterCount += 1
	self.serveWithLock(now)
	return waiter
}

// Waits for waiter's place: nil once it has it, ErrHarnessWaitDeadline at until, ctx's error where ctx ends first, and
// Harness.Wait's own for a wait it refuses.
func (self *DeviceLimit) wait(ctx context.Context, waiter *deviceWaiter, until time.Time) error {
	placed := func() bool {
		select {
		case <-waiter.ready:
			return true
		default:
			return false
		}
	}
	if placed() {
		return nil
	}
	if self.onWait != nil {
		self.onWait()
		if placed() {
			return nil
		}
	}
	if self.maxCount <= 0 || !self.clock.Now().Before(until) {
		return ErrHarnessWaitDeadline
	}
	if call, ok := HarnessCallFromContext(ctx); ok && call.run != nil && call.run.harness != nil {
		return call.run.harness.Wait(ctx, &HarnessWait{Row: "K-143", Cause: HarnessWaitHost, On: "this device's limit of " + self.on, Holds: HarnessWaitHoldsCall,
			Deadline: until, RunId: call.run.Id(), AgentId: call.AgentId(), CallId: call.ToolCallId()}, waiter.ready, nil)
	}
	expired := make(chan struct{})
	stop := ClockAfterFuncAt(self.clock, until, func() { close(expired) })
	defer stop()
	select {
	case <-waiter.ready:
		return nil
	case <-expired:
		return ErrHarnessWaitDeadline
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Takes waiter out of line: its place where it was given one meanwhile, else nil. A rate's places that have come free by
// now are given out first, whether or not the clock has said so yet, so no call is refused beside a free place.
func (self *DeviceLimit) leave(waiter *deviceWaiter) *DevicePlace {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.serveWithLock(now)
	if waiter.place != nil {
		return waiter.place
	}
	waiters := self.agentIdWaiters[waiter.agentId]
	if index := slices.Index(waiters, waiter); 0 <= index {
		self.agentIdWaiters[waiter.agentId] = slices.Delete(waiters, index, index+1)
		self.waiterCount -= 1
	}
	if len(self.agentIdWaiters[waiter.agentId]) == 0 {
		delete(self.agentIdWaiters, waiter.agentId)
		self.agentTurns = slices.DeleteFunc(self.agentTurns, func(agentId Id) bool { return agentId == waiter.agentId })
	}
	return nil
}

// When a call refused at now may try again: once the places ahead of it, the waiting calls' and those told to earlier
// refusals, have come.
func (self *DeviceLimit) retryWithLock(now time.Time) time.Time {
	interval := self.settings.RoomRetryInterval
	at := now.Add(interval)
	if 0 < self.window {
		interval = max(1, self.window/time.Duration(max(1, self.maxCount)))
		self.expireWithLock(now)
		at = now.Add(self.window)
		if 0 < len(self.places) {
			at = self.places[0].at.Add(self.window)
		}
		at = at.Add(time.Duration(self.waiterCount) * interval)
	}
	if next := self.retryAt.Add(interval); at.Before(next) {
		at = next
	}
	self.retryAt = at
	return at
}

// A refusal at now, with a time to try again of its own.
func (self *DeviceLimit) refusal() *DeviceLimitError {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &DeviceLimitError{On: self.on, RetryAfter: self.retryWithLock(now).Sub(now), limit: self}
}

// Gives the free places to the calls waiting, an agent a turn, and waits on the clock for a rate's next where calls
// still wait.
func (self *DeviceLimit) serveWithLock(now time.Time) {
	self.expireWithLock(now)
	for 0 < self.waiterCount && len(self.places) < self.maxCount {
		agentId := self.agentTurns[0]
		self.agentTurns = self.agentTurns[1:]
		waiters := self.agentIdWaiters[agentId]
		waiter := waiters[0]
		if len(waiters) == 1 {
			delete(self.agentIdWaiters, agentId)
		} else {
			self.agentIdWaiters[agentId] = waiters[1:]
			self.agentTurns = append(self.agentTurns, agentId)
		}
		self.waiterCount -= 1
		waiter.place = &DevicePlace{limit: self, at: now}
		self.places = append(self.places, waiter.place)
		close(waiter.ready)
	}
	if 0 < self.waiterCount && 0 < self.window && 0 < len(self.places) && !self.armed {
		self.armed = true
		ClockAfterFuncAtAsync(self.clock, self.places[0].at.Add(self.window), self.serve)
	}
}

// The clock reached a rate's next place.
func (self *DeviceLimit) serve() {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.armed = false
	self.serveWithLock(now)
}

// Frees a rate's places whose window has passed.
func (self *DeviceLimit) expireWithLock(now time.Time) {
	if self.window <= 0 {
		return
	}
	count := 0
	for count < len(self.places) && !now.Before(self.places[count].at.Add(self.window)) {
		count += 1
	}
	self.places = self.places[count:]
}

// Gives the place to the next call waiting: a room's as its call ends, a rate's where its call was refused after all.
// Later calls, and a rate's place whose window has passed, do nothing.
func (self *DevicePlace) GiveBack() {
	limit := self.limit
	now := limit.clock.Now()
	limit.stateLock.Lock()
	defer limit.stateLock.Unlock()
	if index := slices.Index(limit.places, self); 0 <= index {
		limit.places = slices.Delete(limit.places, index, index+1)
		limit.serveWithLock(now)
	}
}
