//go:build !ios_extension && !sidecar_http

// A synthetic runner clock drives single wakes, overlap handling and disarm.
package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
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
// the journal even before a publication reaches the holder. A refused
// occurrence runs once whatever else changes, the trigger's next one still
// comes due (§29.10, §41.12), and none does once the schedule is off.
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
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	notices := make(chan sidecar.ProgramScheduleNotice, 2)
	done := make(chan error, 1)
	go func() {
		done <- runner.scheduler.Watch(ctx, func(event sidecar.ProgramScheduleNotice) {
			select {
			case notices <- event:
			case <-ctx.Done():
			}
		})
	}()
	refusal := func(due time.Time) {
		t.Helper()
		select {
		case event := <-notices:
			if event.ScheduleId != runner.schedule || !errors.Is(event.Err, refused) || event.Result.Outcome != sidecar.ProgramScheduleStopped || !event.Result.Due.Equal(due) {
				t.Fatalf("terminal notice = %+v", event)
			}
		case err := <-done:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	refusal(first)
	close(observe)
	w.edit(func(p *sidecar.Program) { p.Name = "Renamed" })
	select {
	case <-rescanned:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if len(notices) != 0 || runner.calls.Load() != 1 {
		t.Fatal("terminal refusal was retried")
	}
	clock.Advance(time.Hour)
	refusal(first.Add(time.Hour))
	sheet := sidecar.NewProgramSchedules(w.standing, clock, nil, nil)
	if _, err := sheet.Unschedule(ctx, w.program.Id); err != nil {
		t.Fatal(err)
	}
	select {
	case <-rescanned:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)
	// The worker may read the withdrawal before the watch closes it, a
	// notice that names no occurrence.
	for len(notices) != 0 {
		if event := <-notices; event.Result.Outcome != "" {
			t.Fatalf("notice after the schedule was off = %+v", event)
		}
	}
	if runner.calls.Load() != 2 {
		t.Fatal("a refusal was retried or a withdrawn schedule ran")
	}
}

// Waits for the runner's timer at at.
func awaitTestScheduleTimer(t *testing.T, runner *testProgramRunner, at time.Time, done <-chan error) {
	t.Helper()
	for {
		pending, added := runner.world.records.clock.WatchTimers()
		if slices.ContainsFunc(pending, at.Equal) {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("the watch ended before its timer: %v", err)
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		case <-added:
		}
	}
}

// Fails every read of the runner's schedules while away is set, as a store out of reach does.
func (self *testProgramRunner) awayWhile(away *atomic.Bool) {
	eligible := self.scheduler.Eligible
	self.scheduler.Eligible = func(ctx context.Context, device sidecar.Id) error {
		if away.Load() {
			return errors.New("synthetic store is out of reach")
		}
		return eligible(ctx, device)
	}
}

// An occurrence that comes due while the store is out of reach runs once it answers, within the catch-up window, and
// the schedule goes on.
func TestSchedulerRunsOnceTheStoreAnswers(t *testing.T) {
	r := newTestProgramRunner(t, time.Hour)
	clock := r.world.records.clock
	retry := sidecar.DefaultProgramSettings().ScheduleReadRetryInterval
	away := &atomic.Bool{}
	r.awayWhile(away)
	done := make(chan error, 1)
	outcomes := make(chan sidecar.ProgramScheduleResult, 2)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		done <- r.scheduler.WatchSchedule(ctx, r.schedule, make(chan struct{}), func(result sidecar.ProgramScheduleResult) { outcomes <- result })
	}()
	first := r.activated.Add(time.Hour)
	awaitTestScheduleTimer(t, r, first, done)
	away.Store(true)
	clock.AdvanceTo(first)
	awaitTestScheduleTimer(t, r, first.Add(retry), done)
	if r.calls.Load() != 0 || len(outcomes) != 0 {
		t.Fatal("a run started from schedules that were not read")
	}
	away.Store(false)
	clock.Advance(retry)
	awaitTestScheduleTimer(t, r, first.Add(time.Hour), done)
	if outcome := <-outcomes; outcome.Outcome != sidecar.ProgramScheduleCompleted || !outcome.Due.Equal(first) || r.calls.Load() != 1 {
		t.Fatalf("the late occurrence came to %+v after %d runs", outcome, r.calls.Load())
	}
}

// A change read while the store is out of reach ends no schedule: the person hears of it once, the armed run starts at
// its time, and the schedules are read again by themselves.
func TestSchedulerWatchOutlivesAFailedRead(t *testing.T) {
	r := newTestProgramRunner(t, time.Hour)
	clock := r.world.records.clock
	retry := sidecar.DefaultProgramSettings().ScheduleReadRetryInterval
	away := &atomic.Bool{}
	r.awayWhile(away)
	done := make(chan error, 1)
	notices := make(chan sidecar.ProgramScheduleNotice, 4)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		done <- r.scheduler.Watch(ctx, func(event sidecar.ProgramScheduleNotice) { notices <- event })
	}()
	first := r.activated.Add(time.Hour)
	awaitTestScheduleTimer(t, r, first, done)
	away.Store(true)
	r.world.edit(func(program *sidecar.Program) { program.Name = "Renamed" })
	event := <-notices
	if event.Err == nil || event.ScheduleId != (sidecar.Id{}) {
		t.Fatalf("the failed read's notice was %+v", event)
	}
	again := clock.Now().Add(retry)
	awaitTestScheduleTimer(t, r, again, done)
	clock.Advance(retry)
	awaitTestScheduleTimer(t, r, again.Add(retry), done)
	if len(notices) != 0 {
		t.Fatal("the person heard of one outage twice")
	}
	away.Store(false)
	clock.AdvanceTo(first)
	select {
	case event := <-notices:
		if event.Err != nil || event.ScheduleId != r.schedule || event.Result.Outcome != sidecar.ProgramScheduleCompleted {
			t.Fatalf("the armed occurrence came to %+v", event)
		}
	case err := <-done:
		t.Fatalf("the watch ended with the failed read: %v", err)
	}
	if r.calls.Load() != 1 {
		t.Fatal(r.calls.Load())
	}
}

// A schedule whose approval can't be read waits and is tried again. The person hears of it once and by its own name,
// since the member's other schedules are read as before.
func TestSchedulerSaysOnceThatAScheduleWaits(t *testing.T) {
	r := newTestProgramRunner(t, time.Hour)
	clock := r.world.records.clock
	retry := sidecar.DefaultProgramSettings().ScheduleReadRetryInterval
	away := &atomic.Bool{}
	away.Store(true)
	unread := errors.New("synthetic approval is out of reach")
	decision := r.scheduler.Decision
	r.scheduler.Decision = func(ctx context.Context, id sidecar.Id) ([]byte, error) {
		if away.Load() {
			return nil, unread
		}
		return decision(ctx, id)
	}
	done := make(chan error, 1)
	notices := make(chan sidecar.ProgramScheduleNotice, 4)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		done <- r.scheduler.Watch(ctx, func(event sidecar.ProgramScheduleNotice) { notices <- event })
	}()
	select {
	case event := <-notices:
		if !errors.Is(event.Err, unread) || event.ScheduleId != r.schedule || event.Result.Outcome != "" {
			t.Fatalf("the waiting schedule's notice was %+v", event)
		}
	case err := <-done:
		t.Fatalf("the watch ended with the failed read: %v", err)
	}
	for range 2 {
		at := clock.Now().Add(retry)
		awaitTestScheduleTimer(t, r, at, done)
		clock.AdvanceTo(at)
	}
	awaitTestScheduleTimer(t, r, clock.Now().Add(retry), done)
	if len(notices) != 0 {
		t.Fatal("the person heard of one outage twice")
	}
	away.Store(false)
	clock.Advance(retry)
	awaitTestScheduleTimer(t, r, r.activated.Add(time.Hour), done)
	if r.calls.Load() != 0 {
		t.Fatal("a run started before its time")
	}
}
