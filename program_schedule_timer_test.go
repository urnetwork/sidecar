//go:build !ios_extension && !sidecar_http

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
