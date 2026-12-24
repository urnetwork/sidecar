//go:build !ios_extension && !sidecar_http

// A synthetic runner clock drives single wakes, overlap handling and disarm.
package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The injected clock owns the due timer. Closing the watch must disarm
// the next timer and not create another occurrence on a later advance.
func TestSchedulerWakesOnceAndDisarms(t *testing.T) {
	r := newTestProgramRunner(t, time.Hour)
	clock := r.world.records.clock
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	changes := make(chan struct{})
	done := make(chan error, 1)
	outcomes := make(chan sidecar.ProgramScheduleResult, 2)
	go func() {
		done <- r.scheduler.WatchSchedule(ctx, r.schedule, changes, func(result sidecar.ProgramScheduleResult) { outcomes <- result })
	}()
	watch := func(at time.Time) {
		t.Helper()
		for {
			pending, added := clock.WatchTimers()
			if slices.ContainsFunc(pending, at.Equal) {
				return
			}
			select {
			case err := <-done:
				t.Fatal(err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-added:
			}
		}
	}
	first := r.activated.Add(time.Hour)
	watch(first)
	clock.AdvanceTo(first)
	select {
	case outcome := <-outcomes:
		if outcome.Outcome != sidecar.ProgramScheduleCompleted || !outcome.Due.Equal(first) {
			t.Fatal(outcome)
		}
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	next := first.Add(time.Hour)
	watch(next)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if slices.ContainsFunc(clock.PendingTimers(), next.Equal) {
		t.Fatal("scheduled wake remained after cancellation")
	}
	clock.AdvanceTo(next)
	if r.calls.Load() != 1 {
		t.Fatal(r.calls.Load())
	}
}

// The caller may be busy until after the next timer would have fired.
// Returning to the watch must not immediately replay an overlapped start.
func TestSchedulerLongRunSkipsOverlappedWakes(t *testing.T) {
	r := newTestProgramRunner(t, time.Hour)
	run := r.scheduler.Run
	r.scheduler.Run = func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
		r.world.records.clock.Advance(2*time.Hour + 5*time.Minute)
		return run(ctx, start)
	}
	result := r.at(time.Hour)
	if !result.Missed || !result.Next.Equal(r.activated.Add(4*time.Hour)) || result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatal(result)
	}
	if next := r.at(3*time.Hour + 5*time.Minute); next.Outcome != "" || r.calls.Load() != 1 {
		t.Fatal(next)
	}
}

// A device watcher discovers the active schedule on its own and follows
// the journal even before a publication reaches the holder. The gate is
// called once for each time: a refusal ends that time alone. An unrelated
// update cannot retry it, and the next time runs (owner decision 1256). A
// schedule that is off runs no more.
func TestSchedulerWatchTerminalAndOff(t *testing.T) {
	runner := newTestProgramRunner(t, time.Hour)
	w := runner.world
	clock := w.records.clock
	first := runner.activated.Add(time.Hour)
	clock.AdvanceTo(first)
	refused := errors.New("synthetic plan has ended")
	run := runner.scheduler.Run
	runner.scheduler.Run = func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
		if err := run(ctx, start); err != nil {
			return err
		}
		return refused
	}
	// Signal each rescan after the first terminal notice. No fixed wait.
	observe := make(chan struct{})
	rescanned := make(chan struct{}, 1)
	eligible := runner.scheduler.Eligible
	runner.scheduler.Eligible = func(ctx context.Context, id sidecar.Id) error {
		select {
		case <-observe:
			select {
			case rescanned <- struct{}{}:
			default:
			}
		default:
		}
		return eligible(ctx, id)
	}
	watch := watchTestSchedules(t, runner.scheduler)
	ended := func(due time.Time) {
		t.Helper()
		event := watch.ended()
		if event.ScheduleId != runner.schedule || !errors.Is(event.Err, refused) || event.Result.Outcome != sidecar.ProgramScheduleStopped ||
			!event.Result.Due.Equal(due) || event.Result.Paused {
			t.Fatalf("terminal notice = %+v", event)
		}
	}
	ended(first)
	close(observe)
	w.edit(func(p *sidecar.Program) { p.Name = "Renamed" })
	select {
	case <-rescanned:
	case <-watch.over:
		t.Fatal(watch.err)
	}
	watch.waitsFor(first.Add(time.Hour))
	if calls := runner.calls.Load(); calls != 1 {
		t.Fatal("tried a failed time again", calls)
	}
	clock.AdvanceTo(first.Add(time.Hour))
	ended(first.Add(time.Hour))
	watch.waitsFor(first.Add(2 * time.Hour))
	sheet := sidecar.NewProgramSchedules(w.standing, clock, nil, nil)
	if _, err := sheet.Unschedule(t.Context(), w.program.Id); err != nil {
		t.Fatal(err)
	}
	clock.AdvanceTo(first.Add(3 * time.Hour))
	watch.close()
	if calls := runner.calls.Load(); calls != 2 || len(watch.outcomes) != 0 {
		t.Fatal("one run each of two times, and none once it was off", calls, len(watch.outcomes))
	}
}

// A timer fires a moment after its time, and what a claim reads first takes a
// moment more. Neither makes a run late, even without a catch-up window. The
// timer of a device that slept through the time does.
func TestSchedulerWakeIsOnTimeWithoutACatchUpWindow(t *testing.T) {
	r := newTestProgramRunner(t, 0)
	clock := r.world.records.clock
	eligible := r.scheduler.Eligible
	r.scheduler.Eligible = func(ctx context.Context, id sidecar.Id) error {
		clock.Advance(40 * time.Millisecond)
		return eligible(ctx, id)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	outcomes := make(chan sidecar.ProgramScheduleResult, 1)
	go func() {
		done <- r.scheduler.WatchSchedule(ctx, r.schedule, make(chan struct{}), func(result sidecar.ProgramScheduleResult) { outcomes <- result })
	}()
	for i, test := range []struct {
		late    time.Duration
		outcome string
	}{
		{late: 3 * time.Millisecond, outcome: sidecar.ProgramScheduleCompleted},
		{late: 30 * time.Minute, outcome: sidecar.ProgramScheduleSkippedLate},
		{late: 0, outcome: sidecar.ProgramScheduleCompleted},
	} {
		due := r.activated.Add(time.Duration(i+1) * time.Hour)
		for {
			pending, added := clock.WatchTimers()
			if slices.ContainsFunc(pending, due.Equal) {
				break
			}
			select {
			case err := <-done:
				t.Fatal(err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-added:
			}
		}
		clock.AdvanceTo(due.Add(test.late))
		select {
		case result := <-outcomes:
			if result.Outcome != test.outcome || !result.Due.Equal(due) {
				t.Fatalf("%s late: %+v", test.late, result)
			}
		case err := <-done:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if r.calls.Load() != 2 {
		t.Fatal(r.calls.Load())
	}
}
