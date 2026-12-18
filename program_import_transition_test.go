//go:build !ios_extension && !sidecar_http

// A reentrant provider can report progress during wake and stop. It cannot
// admit a second turn until the first transition finishes.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// The embedded clock supplies a fixed reading. No timers or goroutines are needed.
type importTransitionFixture struct {
	Clock
	t       *testing.T
	session *ProgramImportSession
	events  []string
	denied  bool
	stopErr error
	cancel  func(string)
}

// No transition may call the clock with the session lock held.
func (self *importTransitionFixture) Now() time.Time {
	if !self.session.stateLock.TryLock() {
		self.t.Fatal("locked clock call")
	}
	self.session.stateLock.Unlock()
	return time.Unix(1, 0)
}

// Observe a stable intermediate phase from every provider call. A second message
// must stop before it can make any provider call of its own.
func (self *importTransitionFixture) observe(ctx context.Context, event, phase string) {
	if !self.session.stateLock.TryLock() {
		self.t.Fatal("locked provider call", event)
	}
	self.session.stateLock.Unlock()
	self.events = append(self.events, event)
	if self.cancel != nil {
		self.cancel(event)
	}
	if self.session.Phase() != phase || self.session.Begin(ctx, true) == nil || self.session.StopIdle(ctx) != nil {
		self.t.Fatal(event, self.session.Phase())
	}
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
	s := &ProgramImportSession{clock: f, runtime: f, limits: DefaultEnclaveTierLimits(), phase: "stopped"}
	f.session = s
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
		{"before", nil},
		{"approve", []string{"approve"}},
		{"capacity", []string{"approve", "capacity"}},
		{"start", []string{"approve", "capacity", "start", "stop"}},
		{"restore", []string{"approve", "capacity", "start", "restore", "stop"}},
	} {
		t.Run(tc.at, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := &importTransitionFixture{t: t, cancel: func(event string) {
				if event == tc.at {
					cancel()
				}
			}}
			s := &ProgramImportSession{clock: f, runtime: f, limits: DefaultEnclaveTierLimits(), phase: "stopped"}
			f.session = s
			f.cancel("before")
			if err := s.Begin(ctx, false); !errors.Is(err, context.Canceled) || s.Phase() != "stopped" || !slices.Equal(f.events, tc.events) {
				t.Fatalf("cancelled at %s, got phase %s, events %v, error %v", tc.at, s.Phase(), f.events, err)
			}
		})
	}
}
