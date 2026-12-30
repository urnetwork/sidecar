//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// §16.4's bounds on one session, from SidecarMcpSettings: at most SessionCallCount calls in flight, a ninth waiting
// for a slot rather than being refused; W calls at SessionWriteRate, one past it refused at once; and each call ended
// at CallTimeout, under Codex's 60 s tool_timeout_sec. A call awaiting a person returns pending at once, so it never
// holds a slot (§16.4). An import's call, which only its waiting invocation may run once the person approves it
// (DESIGN-COMPUTE §43.11, K-126), waits in place: it gives its slot back and its time stands still until they decide,
// its request's not_after being that wait's limit. So does a call that holds a stand-in for a private input (§37.15),
// for as long as its dialog may stand. Search's own session limits, inside these, are session_search.go's.
//
// Time is the server's Clock, so a test moves it and never sleeps. A call holds its slot until its handler returns,
// even past its timeout, so the bound is on work that actually runs; the timeout cancels the handler's context, and
// the caller is answered at once. Safe for concurrent use.

package mcp

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// One session's limits.
type mcpSessionLimits struct {
	settings *sidecar.SidecarMcpSettings
	clock    sidecar.Clock
	// a token held per call in flight
	slots chan struct{}
	// called when a call finds every slot held, before it waits: a test's seam, nil otherwise
	waitHook func()

	stateLock sync.Mutex
	// W tokens left, refilled at SessionWriteRate up to its burst
	writeTokens float64
	// when writeTokens was last refilled
	writeRefillTime time.Time
}

// A session's limits, its write bucket full.
func newMcpSessionLimits(settings *sidecar.SidecarMcpSettings, clock sidecar.Clock) *mcpSessionLimits {
	return &mcpSessionLimits{
		settings:        settings,
		clock:           clock,
		slots:           make(chan struct{}, settings.SessionCallCount),
		writeTokens:     float64(settings.SessionWriteRate.Burst),
		writeRefillTime: clock.Now(),
	}
}

// Takes a slot, waiting while every one is held, until ctx ends. The answer releases it.
func (self *mcpSessionLimits) acquire(ctx context.Context) (func(), error) {
	var once sync.Once
	release := func() {
		once.Do(func() {
			<-self.slots
		})
	}
	select {
	case self.slots <- struct{}{}:
		return release, nil
	default:
	}
	if self.waitHook != nil {
		self.waitHook()
	}
	select {
	case self.slots <- struct{}{}:
		return release, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Calls in flight now.
func (self *mcpSessionLimits) inFlightCount() int {
	return len(self.slots)
}

// Takes one W token, false past the rate: a token bucket of SessionWriteRate.Burst, refilled at Count an Interval.
func (self *mcpSessionLimits) admitWrite() bool {
	rate := self.settings.SessionWriteRate
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	if elapsed := now.Sub(self.writeRefillTime); 0 < elapsed {
		self.writeTokens += float64(rate.Count) * float64(elapsed) / float64(rate.Interval)
		if float64(rate.Burst) < self.writeTokens {
			self.writeTokens = float64(rate.Burst)
		}
		self.writeRefillTime = now
	}
	if self.writeTokens < 1 {
		return false
	}
	self.writeTokens -= 1
	return true
}

// One call's time and slot. Safe for concurrent use.
type mcpCallTime struct {
	limits *mcpSessionLimits
	// ends the call at its timeout
	expire func()

	stateLock sync.Mutex
	// stops the timer that runs, nil while a person decides and once the call ended
	stop func() bool
	// gives back the slot, once
	release func()
}

// The context key of a call's time.
type mcpCallTimeKey struct{}

// Starts the call's time and takes it a slot, waiting for one until ctx ends.
func (self *mcpCallTime) start(ctx context.Context) error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.stop = self.limits.clock.AfterFunc(self.limits.settings.CallTimeout, self.expire)
	}()
	release, err := self.limits.acquire(ctx)
	if err != nil {
		self.end()
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.release = release
	return nil
}

// Stops the call's time. False where none runs: it stands still already, or it ended the call.
func (self *mcpCallTime) end() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stop := self.stop
	self.stop = nil
	return stop != nil && stop()
}

// Gives back the call's slot.
func (self *mcpCallTime) free() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.release != nil {
		self.release()
	}
}

// Lets a call wait for its person: its time stands still and others may take its slot, until resume gives it a whole
// CallTimeout and a slot again. resume acts once, and its error is why the call may not go on.
func (self *mcpCallTime) pause(ctx context.Context) (resume func() error) {
	if self == nil || !self.end() {
		return ctx.Err
	}
	self.free()
	return sync.OnceValue(func() error {
		if err := self.start(ctx); err != nil {
			return err
		}
		return ctx.Err()
	})
}

// The time of the call ctx runs, nil outside one.
func mcpCallTimeOf(ctx context.Context) *mcpCallTime {
	held, _ := ctx.Value(mcpCallTimeKey{}).(*mcpCallTime)
	return held
}

// Runs call under the session's bounds: a slot, then the call on its own goroutine under CallTimeout on the clock.
// The answer is the call's, or a timeout error at once when the clock passes the timeout first; the call's context
// ends then too, and its slot frees when it returns.
func (self *mcpSessionLimits) run(ctx context.Context, call func(ctx context.Context) (any, error)) (any, error) {
	callCtx, cancel := context.WithCancel(ctx)
	timedOut := make(chan struct{})
	held := &mcpCallTime{limits: self, expire: func() {
		close(timedOut)
		cancel()
	}}
	if err := held.start(callCtx); err != nil {
		cancel()
		select {
		case <-timedOut:
			return nil, errMcpTimeout()
		default:
		}
		return nil, err
	}
	type outcome struct {
		result any
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		defer held.free()
		defer cancel()
		result, err := call(context.WithValue(callCtx, mcpCallTimeKey{}, held))
		done <- outcome{result: result, err: err}
	}()
	select {
	case finished := <-done:
		held.end()
		return finished.result, finished.err
	case <-timedOut:
		return nil, errMcpTimeout()
	}
}

// The timeout's refusal.
func errMcpTimeout() error {
	return newMcpError(McpCodeTimeout, "the call ran past its time limit", true)
}

// The W rate's refusal.
func errMcpRateLimited() error {
	return newMcpError(McpCodeRateLimited, "too many write calls in this session: wait and send it again", true)
}
