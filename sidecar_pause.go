//go:build !ios_extension

// The app role's lifecycle (§18.4, AN-3, AN-45): end a foreground-only client's generation at an item boundary,
// retaining its open instance and enrollment. Only app reports and OS grants let it run. The forwarding leg carries
// neither these settings nor the grant implementation.

package sidecar

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

// The OS grants the app role accepts.
const (
	SidecarWindowBackgroundSync = "background_sync"
	SidecarWindowWake           = "wake"
	SidecarWindowFill           = "fill"
	SidecarWindowPicker         = "picker"
	// for as long as a mail outside the network is being sent (MailClient.OutsideSending)
	SidecarWindowSend = "send"
	// for as long as a session of the person's is at work (Harness.SessionsAtWork)
	SidecarWindowWork = "work"
)

// The one-network app lifecycle methods in the control protocol.
const (
	DaemonMethodSidecarForeground = "sidecar.foreground"
	DaemonMethodSidecarPaused     = "sidecar.paused"
	DaemonMethodSidecarRunWindow  = "sidecar.run_window"
)

// The selected network and the inputs shared by the lifecycle methods. A foreground report requires On.
type SidecarForegroundParams struct {
	Network      string `json:"network,omitempty"`
	On           *bool  `json:"on,omitempty"`
	Kind         string `json:"kind,omitempty"`
	BudgetMillis int64  `json:"budget_millis,omitempty"`
}

// The admission read. A reader distinguishes an absent value from a continuous role's false.
type SidecarForegroundReply struct {
	Paused *bool `json:"paused"`
}

var (
	// A window kind outside the app lifecycle contract.
	ErrSidecarWindowKind = errors.New("invalid sidecar window kind")
	// A budget must be positive and fit in a time.Duration.
	ErrSidecarWindowBudget = errors.New("sidecar window budget is out of range")
)

// The app role's startup and pause policy. Hosts that do not report this policy run continuously.
type SidecarForegroundSettings struct {
	// iOS or Android app role, whose running time the host reports.
	ForegroundOnly bool
	// A cold open for an OS grant, such as an autofill service, can start with no foreground time.
	InitiallyPaused bool
	// How long an app leaving the foreground can keep its role up while a system picker takes focus.
	PauseGrace time.Duration
}

// Optional on an app host, which holds one policy throughout the Sidecar's lifetime.
type SidecarForegroundHost interface {
	SidecarForegroundSettings() SidecarForegroundSettings
}

// The storage join's foreground hook, installed only on a leg that runs discovery.
var sidecarStorageForeground func(*Sidecar)

// The storage component's hook at each foreground and background, which starts and pauses the held store's jobs;
// installed only on a leg that can hold a store.
var sidecarStorageAppOpen func(*Sidecar)

// The models' hook at each report of an app role that runs only while its host lets it (infer_background.go); installed
// only on a leg that calls models.
var sidecarInferForeground func(sidecar *Sidecar, on bool)

// A grant in the lifecycle. The private grace grant has an empty kind.
type sidecarForegroundWindow struct {
	kind   string
	until  time.Time
	ctx    context.Context
	cancel context.CancelFunc
	stop   func() bool
}

// A foreground-only Sidecar's admission and timers. The run loop alone stops or restarts its generation.
type sidecarForeground struct {
	core     *Sidecar
	settings SidecarForegroundSettings

	stateLock  sync.Mutex
	foreground bool
	closed     bool
	stopping   bool
	itemCount  int
	windows    map[*sidecarForegroundWindow]struct{}
	release    func()
}

// Initializes the optional policy before the first app report or generation. No lifecycle is installed on other hosts.
func (self *Sidecar) foregroundOf() *sidecarForeground {
	host, ok := self.host.(SidecarForegroundHost)
	if !ok {
		return nil
	}
	settings := host.SidecarForegroundSettings()
	if !settings.ForegroundOnly {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.ctx == nil || self.ctx.Err() != nil {
		return nil
	}
	if current, ok := self.workBoundary.(*sidecarForeground); ok {
		return current
	}
	current := &sidecarForeground{
		core:       self,
		settings:   settings,
		foreground: !settings.InitiallyPaused,
		windows:    map[*sidecarForegroundWindow]struct{}{},
	}
	if settings.InitiallyPaused {
		current.release = self.instance.Hold()
	}
	self.workBoundary = current
	return current
}

// Reports the app's visibility. A return from a picker ends its grant and any remaining grace.
func (self *Sidecar) SetForeground(on bool) {
	if sidecarInferForeground != nil && self.foregroundOnly() {
		// before a run that waits for the app goes on
		sidecarInferForeground(self, on)
	}
	if foreground := self.foregroundOf(); foreground != nil {
		foreground.setForeground(on)
	}
	if sidecarStorageAppOpen != nil {
		sidecarStorageAppOpen(self)
	}
	if on && sidecarStorageForeground != nil {
		sidecarStorageForeground(self)
	}
}

// Whether this Sidecar is an app role that runs only while its host lets it.
func (self *Sidecar) foregroundOnly() bool {
	host, ok := self.host.(SidecarForegroundHost)
	return ok && host.SidecarForegroundSettings().ForegroundOnly
}

// Whether the person has the app in front: the host's last report on an app role, where an OS grant does not count, and
// always true on a host with no foreground policy.
func (self *Sidecar) appInFront() bool {
	if !self.foregroundOnly() {
		return true
	}
	foreground := self.foregroundOf()
	return foreground != nil && foreground.inFront()
}

// Whether this app role runs for a wake alone (§18.7): the person doesn't have it in front, and wakes are all that let it
// run. It then reads, receives and shows; what a person or this device left to do waits for them.
func (self *Sidecar) onlyWoken() bool {
	if !self.foregroundOnly() {
		return false
	}
	foreground := self.foregroundOf()
	return foreground != nil && foreground.onlyWoken()
}

// Whether the app role admits new work. An item already admitted may still be finishing.
func (self *Sidecar) ForegroundPaused() bool {
	if foreground := self.foregroundOf(); foreground != nil {
		return !foreground.allowsItem()
	}
	return self.ctx == nil || self.ctx.Err() != nil
}

// Opens one app-reported OS grant. Its done channel closes at expiry or when the grant ends early. The returned
// function releases just that grant and is safe to call again. Continuous hosts return nil for both.
func (self *Sidecar) OpenForegroundWindow(kind string, budgetMillis int64) (<-chan struct{}, func(), error) {
	switch kind {
	case SidecarWindowBackgroundSync, SidecarWindowWake, SidecarWindowFill, SidecarWindowPicker, SidecarWindowSend, SidecarWindowWork:
	default:
		return nil, nil, ErrSidecarWindowKind
	}
	if budgetMillis <= 0 || math.MaxInt64/int64(time.Millisecond) < budgetMillis {
		return nil, nil, ErrSidecarWindowBudget
	}
	foreground := self.foregroundOf()
	if self.ctx == nil || self.ctx.Err() != nil {
		return nil, nil, ErrSidecarClosed
	}
	if foreground == nil {
		return nil, nil, nil
	}
	return foreground.openWindow(kind, time.Duration(budgetMillis)*time.Millisecond)
}

// Updates the app report and its hold on an already unlocked instance. Repeated background reports do not extend grace.
func (self *sidecarForeground) setForeground(on bool) {
	// an app that leaves pushes the index files its record owes first, as one more admitted item, which the pause waits
	// for (15.2.9's when row)
	flush := false
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.foreground == on {
			return false
		}
		if flush = !on && self.allowedWithLock(); flush {
			self.itemCount++
		}
		self.foreground = on
		if on {
			for window := range self.windows {
				if window.kind == "" || window.kind == SidecarWindowPicker {
					self.endWithLock(window)
				}
			}
			self.release()
			self.release = nil
		} else {
			self.release = self.core.instance.Hold()
			if 0 < self.settings.PauseGrace {
				self.grantWithLock("", self.settings.PauseGrace)
			}
		}
		return true
	}()
	if flush {
		go func() {
			defer self.endItem()
			self.core.flushRecord(self.core.ctx)
		}()
	}
	if changed {
		self.core.wake()
	}
}

// Each grant keeps its own deadline, so ending one cannot take time away from another.
func (self *sidecarForeground) openWindow(kind string, budget time.Duration) (<-chan struct{}, func(), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.core.ctx.Err() != nil {
		return nil, nil, ErrSidecarClosed
	}
	window := self.grantWithLock(kind, budget)
	self.core.wake()
	return window.ctx.Done(), func() { self.end(window) }, nil
}

// Arms a grant while stateLock protects its publication. The timer may block on this lock on its own goroutine.
func (self *sidecarForeground) grantWithLock(kind string, budget time.Duration) *sidecarForegroundWindow {
	ctx, cancel := context.WithCancel(self.core.ctx)
	window := &sidecarForegroundWindow{kind: kind, until: self.core.clock.Now().Add(budget), ctx: ctx, cancel: cancel}
	self.windows[window] = struct{}{}
	window.stop = ClockAfterFuncAtAsync(self.core.clock, window.until, func() { self.end(window) })
	return window
}

// Ends one grant and wakes the generation loop if its running time changed.
func (self *sidecarForeground) end(window *sidecarForegroundWindow) {
	removed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.endWithLock(window)
	}()
	if removed {
		self.core.wake()
	}
}

// Removes a grant before publishing its end to the caller.
func (self *sidecarForeground) endWithLock(window *sidecarForegroundWindow) bool {
	if _, exists := self.windows[window]; !exists {
		return false
	}
	delete(self.windows, window)
	window.stop()
	window.cancel()
	return true
}

// Captures the earliest active fill and whether a call with no fill can read. Both come from one admission snapshot.
func (self *sidecarForeground) fillReadWindow() (*sidecarForegroundWindow, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.core.clock.Now()
	var fill *sidecarForegroundWindow
	open := self.foreground
	for window := range self.windows {
		if !now.Before(window.until) {
			continue
		}
		open = true
		if window.kind == SidecarWindowFill && (fill == nil || window.until.Before(fill.until)) {
			fill = window
		}
	}
	if fill != nil || !self.settings.InitiallyPaused {
		return fill, true
	}
	return nil, open && !self.closed && !self.stopping && self.core.ctx.Err() == nil
}

// Checks time at every admission, including if an OS timer has yet to run after a process wake.
func (self *sidecarForeground) allowedWithLock() bool {
	if self.closed || self.stopping || self.core.ctx.Err() != nil {
		return false
	}
	if self.foreground {
		return true
	}
	now := self.core.clock.Now()
	for window := range self.windows {
		if now.Before(window.until) {
			return true
		}
	}
	return false
}

// The host's last report, false once closed.
func (self *sidecarForeground) inFront() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.foreground && !self.closed
}

// See Sidecar.onlyWoken. True with no grant left too, so work that a wake let begin doesn't take its end for a return.
func (self *sidecarForeground) onlyWoken() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.foreground {
		return false
	}
	now := self.core.clock.Now()
	for window := range self.windows {
		if window.kind != SidecarWindowWake && now.Before(window.until) {
			return false
		}
	}
	return true
}

// Whether a component can offer another queue item.
func (self *sidecarForeground) allowsItem() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.allowedWithLock()
}

// Commits to ending the generation only at its item boundary. A concurrent app return may request a new
// generation, but it cannot admit another item to the one the run loop has committed to stopping.
func (self *sidecarForeground) pauseGeneration() (allowed bool, stop bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.allowedWithLock() {
		return true, false
	}
	if self.itemCount != 0 {
		return false, false
	}
	self.stopping = true
	return false, true
}

// Lets the run loop reconsider a foreground return or grant after the old generation is joined.
func (self *sidecarForeground) generationStopped() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stopping = false
	if self.allowedWithLock() {
		self.core.wake()
	}
}

// Admits one queue item before the pause or the grant's expiry. Its release wakes a waiting teardown.
func (self *sidecarForeground) beginItem() (func(), bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.allowedWithLock() {
		return nil, false
	}
	self.itemCount++
	return self.endItem, true
}

// A component work item reached its next boundary.
func (self *sidecarForeground) endItem() {
	wake := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.itemCount--
		return self.itemCount == 0 && !self.allowedWithLock()
	}()
	if wake {
		self.core.wake()
	}
}

// Waits until work this device starts of its own accord and that files statements may run: as awaitWorkItem, and not
// within an autofill's grant, whose read is refused once the network's state moves under it. The work holds no item, so
// it ends with its generation.
func (self *Sidecar) awaitFiling(ctx context.Context) error {
	for {
		_, wake := self.wakes.Get()
		release, err := self.awaitWorkItem(ctx)
		if err != nil {
			return err
		}
		release()
		foreground := self.foregroundOf()
		if foreground == nil {
			return ctx.Err()
		}
		if fill, _ := foreground.fillReadWindow(); fill == nil {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.ctx.Done():
			return ErrSidecarClosed
		case <-wake:
		}
	}
}

// Drops every grant and releases the instance's hold at Sidecar teardown.
func (self *sidecarForeground) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	for window := range self.windows {
		self.endWithLock(window)
	}
	if self.release != nil {
		self.release()
		self.release = nil
	}
}
