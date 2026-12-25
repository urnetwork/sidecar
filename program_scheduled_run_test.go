//go:build !ios_extension && !sidecar_http

// Exercise catch-up, skipped occurrences and recovery against the signed journal.
package sidecar_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// An actual kind 29 review and kind 59 activation on the synthetic record
// streams. No runtime, real mailbox or external provider is involved.
type testProgramRunner struct {
	world     *testStandingWorld
	scheduler *sidecar.ProgramScheduler
	schedule  sidecar.Id
	activated time.Time
	calls     atomic.Int32
	// what the person allowed before the approval that the gate has now, by its id
	decided map[sidecar.Id][]byte
}

// The clock is set to the exact activation header, independent of how long
// the review and synthetic log took to write.
func newTestProgramRunner(t *testing.T, catchUp time.Duration) *testProgramRunner {
	t.Helper()
	w := newTestStandingWorld(t)
	request := w.request()
	request.Trigger = "every 1h"
	request.Zone = "Etc/UTC"
	request.CatchUp = &catchUp
	review := w.review(request)
	filed := w.approve(review)
	entry, _ := w.schedule(filed.ScheduleId)
	activated := time.UnixMilli(entry.Header.Header.GetTimeMillis())
	runner := &testProgramRunner{world: w, schedule: filed.ScheduleId, activated: activated}
	runner.scheduler = &sidecar.ProgramScheduler{
		Standing: w.standing, Clock: w.records.clock, RunnerId: w.device.sidecarId,
		Eligible: func(ctx context.Context, device sidecar.Id) error {
			if device != w.device.sidecarId {
				return sidecar.ErrProgramScheduleRefused
			}
			return ctx.Err()
		},
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) {
			if id != w.gate.approvalId {
				return nil, sidecar.ErrProgramScheduleRefused
			}
			return review.Action.Bytes, ctx.Err()
		},
		Run: func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
			if start.RunId == (sidecar.Id{}) || start.ApprovalId != w.gate.approvalId || start.Approval.Schedule.ProgramId != w.program.Id ||
				len(start.Approval.Agents) == 0 || start.Approval.Agents[0].Model == "" || start.Version.Program.Id != w.program.Id {
				return sidecar.ErrProgramScheduleRefused
			}
			runner.calls.Add(1)
			return ctx.Err()
		},
	}
	return runner
}

// Compare the exact persisted time, not a wake time or the daemon start.
func (self *testProgramRunner) at(after time.Duration) *sidecar.ProgramScheduleResult {
	t := self.world.t
	t.Helper()
	self.world.records.clock.AdvanceTo(self.activated.Add(after))
	result, err := self.scheduler.RunDue(t.Context(), self.schedule)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// At the edge of the window run only the latest occurrence.
func TestSchedulerCatchUpWithinWindow(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	result := r.at(3*time.Hour + 30*time.Minute)
	if !result.Missed || !result.Due.Equal(r.activated.Add(3*time.Hour)) || !result.Next.Equal(r.activated.Add(4*time.Hour)) ||
		result.Outcome != sidecar.ProgramScheduleCompleted || r.calls.Load() != 1 {
		t.Fatal(result, r.calls.Load())
	}
}

// An expired fire is noted. Zero window still permits the next on-time one.
func TestSchedulerSkipsPastWindowAndNotes(t *testing.T) {
	r := newTestProgramRunner(t, 0)
	result := r.at(time.Hour + time.Millisecond)
	if result.Outcome != sidecar.ProgramScheduleSkippedLate || r.calls.Load() != 0 {
		t.Fatal(result)
	}
	bodies := r.world.schedules(r.schedule)
	found := false
	for _, body := range bodies {
		if body.GetLastTimeMillis() == r.activated.Add(time.Hour).UnixMilli() && body.GetLastOutcome() == result.Outcome {
			found = true
		}
	}
	if !found || len(bodies) != 2 {
		t.Fatal(bodies)
	}
	if result := r.at(2 * time.Hour); result.Outcome != sidecar.ProgramScheduleCompleted || r.calls.Load() != 1 {
		t.Fatal(result)
	}
}

// A program's page says which time its schedule passed over, and why, until a
// later one has another outcome.
func TestScheduleListSaysWhichTimeWasSkipped(t *testing.T) {
	r := newTestProgramRunner(t, 0)
	sheet := sidecar.NewProgramSchedules(r.world.standing, r.world.records.clock, nil, nil)
	last := func() (string, time.Time) {
		t.Helper()
		rows, err := sheet.List(t.Context())
		if err != nil || len(rows) != 1 {
			t.Fatalf("%+v, %v", rows, err)
		}
		return rows[0].LastOutcome, rows[0].LastTime
	}
	if outcome, at := last(); outcome != "" || !at.IsZero() {
		t.Fatal("before the first time", outcome, at)
	}
	r.at(time.Hour + 20*time.Minute)
	if outcome, at := last(); outcome != sidecar.ProgramScheduleSkippedLate || !at.Equal(r.activated.Add(time.Hour)) {
		t.Fatal("a time it passed over", outcome, at)
	}
	r.at(2 * time.Hour)
	if outcome, at := last(); outcome != sidecar.ProgramScheduleCompleted || !at.Equal(r.activated.Add(2*time.Hour)) {
		t.Fatal("the run after it", outcome, at)
	}
}

// The pending journal survives restarting even without waiting for a push.
// Neither a rollback nor the original fire may consume the same time twice.
func TestSchedulerRestartNeverFiresTwice(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	if result := r.at(time.Hour); result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatal(result)
	}
	r.world.open()
	r.scheduler.Standing = r.world.standing
	r.scheduler.Clock = r.world.records.clock.WithOffset(-10 * time.Minute)
	result, err := r.scheduler.RunDue(t.Context(), r.schedule)
	if err != nil || result.Outcome != "" || !result.Next.Equal(r.activated.Add(2*time.Hour)) {
		t.Fatal(result, err)
	}
	r.scheduler.Clock = r.world.records.clock
	if result := r.at(time.Hour); result.Outcome != "" || r.calls.Load() != 1 {
		t.Fatal(result)
	}
}

// Competing wakeups can inspect the same schedule, but exactly one may
// cross the writer's durable claim and enter the execution callback.
func TestSchedulerSimultaneousClaims(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	start := make(chan struct{})
	done := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			_, err := r.scheduler.RunDue(t.Context(), r.schedule)
			done <- err
		}()
	}
	close(start)
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if r.calls.Load() != 1 {
		t.Fatal("starts", r.calls.Load())
	}
}

// A second fire cannot overtake an earlier run. Its skipped time remains
// the high-water mark after the first run finishes.
func TestSchedulerSkipsWhilePreviousRuns(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	start := r.scheduler.Run
	r.scheduler.Run = func(ctx context.Context, plan *sidecar.ProgramScheduledStart) error {
		if r.calls.Load() != 0 {
			return sidecar.ErrProgramScheduleRefused
		}
		if err := start(ctx, plan); err != nil {
			return err
		}
		if skipped := r.at(2 * time.Hour); skipped.Outcome != sidecar.ProgramScheduleSkippedBusy {
			t.Fatal(skipped)
		}
		return nil
	}
	if result := r.at(time.Hour); result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatal(result)
	}
	if result := r.at(2 * time.Hour); result.Outcome != "" || r.calls.Load() != 1 {
		t.Fatal(result)
	}
}

// A changed or unauthorized decision cannot consume this occurrence.
func TestSchedulerArmsOnlyItsRunner(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	r.scheduler.RunnerId = sidecar.NewId()
	if _, err := r.scheduler.RunDue(t.Context(), r.schedule); !errors.Is(err, sidecar.ErrProgramScheduleRefused) {
		t.Fatal(err)
	}
	r.scheduler.RunnerId = r.world.device.sidecarId
	r.scheduler.Decision = func(context.Context, sidecar.Id) ([]byte, error) { return []byte("different"), nil }
	if _, err := r.scheduler.RunDue(t.Context(), r.schedule); !errors.Is(err, sidecar.ErrProgramScheduleRefused) {
		t.Fatal(err)
	}
	if r.calls.Load() != 0 || len(r.world.schedules(r.schedule)) != 1 {
		t.Fatal("consumed an unauthorized occurrence")
	}
}

// A plan refusal is a terminal, person-visible error. The next wake does
// not retry an already consumed occurrence.
func TestSchedulerPlanRefusalStopsWithoutRetry(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	ended := errors.New("the chosen model is no longer available")
	r.scheduler.Run = func(context.Context, *sidecar.ProgramScheduledStart) error { r.calls.Add(1); return ended }
	result, err := r.scheduler.RunDue(t.Context(), r.schedule)
	if !errors.Is(err, ended) || result.Outcome != sidecar.ProgramScheduleStopped {
		t.Fatal(result, err)
	}
	if again := r.at(time.Hour); again.Outcome != "" || r.calls.Load() != 1 {
		t.Fatal(again)
	}
}
