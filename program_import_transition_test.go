//go:build !ios_extension && !sidecar_http

// A reentrant provider can report progress during wake and stop. It cannot
// admit a second turn until the first transition finishes.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// The embedded clock supplies a fixed reading. No timers or goroutines are needed.
type importTransitionFixture struct {
	Clock
	t            *testing.T
	session      *ProgramImportSession
	events       []string
	denied       bool
	stopErr      error
	cancel       func(string)
	charges      *ProgramImportCharges
	afterRestore func()
	// a provider call is being observed, which takes the session lock itself beside the wake's wait
	observing atomic.Bool
}

// No transition may call the clock with the session lock held.
func (self *importTransitionFixture) Now() time.Time {
	if self.observing.Load() {
		return time.Unix(1, 0)
	}
	if !self.session.stateLock.TryLock() {
		self.t.Fatal("locked clock call")
	}
	self.session.stateLock.Unlock()
	return time.Unix(1, 0)
}

// A wake sets its deadline (K-123) as it starts the VM. None of these wakes reaches it.
func (self *importTransitionFixture) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	self.Now()
	return func() bool { return true }
}

// Observe a stable intermediate phase from every provider call. A second message
// must stop before it can make any provider call of its own.
func (self *importTransitionFixture) observe(ctx context.Context, event, phase string) {
	if !self.session.stateLock.TryLock() {
		self.t.Fatal("locked provider call", event)
	}
	self.session.stateLock.Unlock()
	self.events = append(self.events, event)
	self.observing.Store(true)
	defer self.observing.Store(false)
	if self.cancel != nil {
		self.cancel(event)
	}
	if self.session.Phase() != phase || self.session.Begin(ctx, true) == nil || self.session.StopIdle(ctx) != nil {
		self.t.Fatal(event, self.session.Phase())
	}
}

// A synthetic approved installation and its enrolled billing identity.
func (self *importTransitionFixture) stopped() *ProgramImportSession {
	s := &ProgramImportSession{id: NewId(), snapshot: ProgramSha256{1}, approved: 1_000_000_000, clock: self, runtime: self, limits: DefaultEnclaveTierLimits(), wakeTimeout: time.Minute, phase: "stopped"}
	self.session = s
	self.charges = &ProgramImportCharges{
		MemberId: NewId(), ProgramId: NewId(), BillingAgentId: NewId(), EnclaveId: s.id, Snapshot: s.snapshot,
		Period: "1970-01", RunningNanoUsd: new(uint64), ModelNanoUsd: new(uint64), MayRaise: true,
	}
	return s
}

// No meter callback can run under the transition lock.
func (self *importTransitionFixture) ImportCharges(ctx context.Context, id Id, snapshot ProgramSha256) (*ProgramImportCharges, error) {
	if !self.session.stateLock.TryLock() {
		self.t.Fatal("locked meter")
	}
	self.session.stateLock.Unlock()
	return self.charges, ctx.Err()
}

// A refusal never starts an incarnation.
func (self *importTransitionFixture) ApproveWake(ctx context.Context, id Id) error {
	self.observe(ctx, "approve", "waking")
	if self.denied {
		return ErrProgramConfirmationRequired
	}
	return nil
}

// There is capacity for this request.
func (self *importTransitionFixture) Capacity(ctx context.Context, id Id) (*ProgramImportCapacity, error) {
	self.observe(ctx, "capacity", "waking")
	return &ProgramImportCapacity{}, nil
}

// The VM has started but cannot accept messages yet.
func (self *importTransitionFixture) Start(ctx context.Context, id Id) error {
	self.observe(ctx, "start", "waking")
	return nil
}

// Keep the verified snapshot unchanged.
func (self *importTransitionFixture) Restore(ctx context.Context, id Id, expected ProgramSha256) (ProgramSha256, error) {
	self.observe(ctx, "restore", "waking")
	if self.afterRestore != nil {
		self.afterRestore()
	}
	return expected, nil
}

// A failed stop leaves the VM's state uncertain.
func (self *importTransitionFixture) Stop(ctx context.Context, id Id) error {
	self.observe(ctx, "stop", "stopping")
	return self.stopErr
}

// Callback reentry is deterministic, including a denied wake and an uncertain stop.
func TestProgramImportSessionTransitions(t *testing.T) {
	ctx := t.Context()
	f := &importTransitionFixture{t: t, denied: true}
	s := f.stopped()
	if err := s.Begin(ctx, false); !errors.Is(err, ErrProgramConfirmationRequired) || s.Phase() != "stopped" {
		t.Fatal(err, s.Phase())
	}
	f.denied = false
	if err := s.Begin(ctx, false); err != nil || s.Phase() != "running" {
		t.Fatal(err, s.Phase())
	}
	s.Finish()
	f.stopErr = errors.New("stop status unknown")
	if err := s.StopIdle(ctx); !errors.Is(err, f.stopErr) || s.Phase() != "failed" || s.Begin(ctx, true) == nil {
		t.Fatal(err, s.Phase())
	}
	if !slices.Equal(f.events, []string{"approve", "approve", "capacity", "start", "restore", "stop"}) {
		t.Fatal(f.events)
	}
}

// No wake may cross a later cancellation. An already started incarnation is
// stopped even when its restore reports success after the request ended.
func TestProgramImportCancelledWake(t *testing.T) {
	for _, tc := range []struct {
		at     string
		events []string
	}{
		{at: "before", events: nil},
		{at: "approve", events: []string{"approve"}},
		{at: "capacity", events: []string{"approve", "capacity"}},
		{at: "start", events: []string{"approve", "capacity", "start", "stop"}},
		{at: "restore", events: []string{"approve", "capacity", "start", "restore", "stop"}},
	} {
		testProgramImportCancelledWake(t, tc.at, tc.events)
	}
}

// Cancel this request before observing another wake.
func testProgramImportCancelledWake(t *testing.T, at string, events []string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := &importTransitionFixture{t: t, cancel: func(event string) {
		if event == at {
			cancel()
		}
	}}
	s := f.stopped()
	f.cancel("before")
	if err := s.Begin(ctx, false); !errors.Is(err, context.Canceled) || s.Phase() != "stopped" || !slices.Equal(f.events, events) {
		t.Fatalf("cancelled at %s, got phase %s, events %v, error %v", at, s.Phase(), f.events, err)
	}
}
