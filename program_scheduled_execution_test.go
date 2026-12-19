//go:build !ios_extension && !sidecar_http

// A claimed occurrence owns its execution window and all outstanding native work.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A local claim on a simulated clock. No Harness, provider or disk.
func testScheduledExecution(t *testing.T) (*ProgramScheduledStart, *programScheduledRun, *harnessTestClock) {
	t.Helper()
	clock := newHarnessTestClock()
	start := testScheduledOrigin()
	start.Approval.Schedule.PauseLimitMinutes = 60
	start.Version = &ProgramVersion{EntryId: NewId()}
	start.Deadline = clock.Now().Add(4 * time.Hour)
	origin := start.origin()
	origin.clock = clock
	return start, origin, clock
}

// A public start object cannot invent a claim. The original context
// admits it once, with no wider deadline or substituted program.
func TestScheduledExecutionRequiresClaim(t *testing.T) {
	start, origin, _ := testScheduledExecution(t)
	runner := &ProgramRun{settings: *DefaultProgramSettings()}
	if err := runner.StartScheduled(t.Context(), start); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal(err)
	}
	changed := *start
	changed.Deadline = changed.Deadline.Add(time.Minute)
	if err := origin.begin(&changed, &runner.settings); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal(err)
	}
	changed = *start
	changed.RunId = NewId()
	if err := origin.begin(&changed, &runner.settings); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal(err)
	}
	if err := origin.begin(start, &runner.settings); err != nil {
		t.Fatal(err)
	}
	if err := origin.begin(start, &runner.settings); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal(err)
	}
}

// The deadline on the wake clock includes the time spent in startup.
// An already expired window never starts an agent or leaves a timer.
func TestScheduledWindowEndsOnRunnerClock(t *testing.T) {
	start, origin, clock := testScheduledExecution(t)
	run := &HarnessRun{schedule: origin}
	if !run.ScheduledDeadline().Equal(start.Deadline) || !(&HarnessRun{}).ScheduledDeadline().IsZero() {
		t.Fatal("wrong due time handed to the Harness")
	}
	clock.Advance(4*time.Hour - time.Millisecond)
	if err := origin.checkWindow(t.Context()); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Millisecond)
	runner := &ProgramRun{settings: *DefaultProgramSettings()}
	if err := runner.StartScheduled(origin.bind(t.Context()), start); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if clock.TimerCount() != 0 {
		t.Fatal("left a timer armed")
	}
}

// The entry can finish while two children wait on decisions. An earlier
// approval expiry does not end the occurrence. K-86 ends it after its
// remaining work, and no late return message may start another prompt.
func TestScheduledPauseOutcomeWaitsForWork(t *testing.T) {
	start, origin, clock := testScheduledExecution(t)
	if err := origin.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := origin.enter(); err != nil {
			t.Fatal(err)
		}
	}
	origin.leave(nil)
	clock.Advance(time.Minute)
	origin.leave(nil)
	if err := origin.enter(); err != nil {
		t.Fatal("work was closed by the first approval", err)
	}
	clock.Advance(origin.pauseLimit - time.Minute)
	origin.leave(ErrProgramSchedulePausedTimeout)
	origin.leave(nil)
	if err := origin.wait(t.Context()); !errors.Is(err, ErrProgramSchedulePausedTimeout) {
		t.Fatal(err)
	}
	if err := origin.enter(); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal("reopened a terminal occurrence", err)
	}
}

// Stop requests and model failures cannot be reported as success just
// because the entry prompt has already settled.
func TestScheduledExecutionReportsChildStopAndCancellation(t *testing.T) {
	start, origin, _ := testScheduledExecution(t)
	if err := origin.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	if err := origin.enter(); err != nil {
		t.Fatal(err)
	}
	origin.leave(ErrProgramScheduledStopped)
	if err := origin.wait(t.Context()); !errors.Is(err, ErrProgramScheduledStopped) {
		t.Fatal(err)
	}
	start, origin, clock := testScheduledExecution(t)
	if err := origin.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	if err := origin.enter(); err != nil {
		t.Fatal(err)
	}
	active, cancel := context.WithCancel(t.Context())
	cancel()
	if err := origin.wait(active); !errors.Is(err, context.Canceled) || clock.TimerCount() != 0 {
		t.Fatal(err, clock.TimerCount())
	}
}
