//go:build !ios_extension && !sidecar_http

// A program's schedule on a computer whose app runs the Sidecar itself: it
// starts while the app is open, and what came due while it was closed is
// noted, not made up twice (§18.4; owner decision 1238).
package sidecar_test

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The app from its start to its quit: the schedules' watch, and what it told
// the person.
type testProgramApp struct {
	t       *testing.T
	cancel  context.CancelFunc
	ended   chan struct{}
	notices chan sidecar.ProgramScheduleNotice
}

func openTestProgramApp(t *testing.T, scheduler *sidecar.ProgramScheduler) *testProgramApp {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	app := &testProgramApp{t: t, cancel: cancel, ended: make(chan struct{}), notices: make(chan sidecar.ProgramScheduleNotice, 8)}
	go func() {
		defer close(app.ended)
		_ = scheduler.Watch(ctx, func(notice sidecar.ProgramScheduleNotice) { app.notices <- notice })
	}()
	t.Cleanup(app.quit)
	return app
}

func (self *testProgramApp) quit() {
	self.cancel()
	<-self.ended
}

func (self *testProgramApp) hears(outcome string, due time.Time) {
	self.t.Helper()
	select {
	case notice := <-self.notices:
		if notice.Err != nil || notice.Result.Outcome != outcome || !notice.Result.Due.Equal(due) {
			self.t.Fatalf("heard %q of %s, %v, and not %q of %s", notice.Result.Outcome, notice.Result.Due, notice.Err, outcome, due)
		}
	case <-time.After(time.Minute):
		self.t.Fatalf("never heard %q", outcome)
	}
}

// Due with the app open: one run. Due with the app closed, and later than the
// person lets it catch up: noted as skipped at the next start, with no run,
// and the time after that runs again.
func TestAppScheduleOpenThenClosed(t *testing.T) {
	r := newTestProgramRunner(t, 0)
	clock := r.world.records.clock
	app := openTestProgramApp(t, r.scheduler)
	clock.AdvanceTo(r.activated.Add(time.Hour))
	app.hears(sidecar.ProgramScheduleCompleted, r.activated.Add(time.Hour))
	if calls := r.calls.Load(); calls != 1 {
		t.Fatal("runs with the app open", calls)
	}
	app.quit()

	clock.AdvanceTo(r.activated.Add(3*time.Hour + 10*time.Minute))
	if calls := r.calls.Load(); calls != 1 {
		t.Fatal("ran with the app closed", calls)
	}
	r.world.open()
	r.scheduler.Standing = r.world.standing
	app = openTestProgramApp(t, r.scheduler)
	app.hears(sidecar.ProgramScheduleSkippedLate, r.activated.Add(3*time.Hour))
	if calls := r.calls.Load(); calls != 1 {
		t.Fatal("made up for a time that was too late", calls)
	}
	clock.AdvanceTo(r.activated.Add(4 * time.Hour))
	app.hears(sidecar.ProgramScheduleCompleted, r.activated.Add(4*time.Hour))
	if calls := r.calls.Load(); calls != 2 {
		t.Fatal("runs after the next start", calls)
	}
}

// Due with the app closed, and opened again within the time the person lets
// it catch up: one late run, and none more when it opens once again.
func TestAppScheduleCatchesUpOnce(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	clock := r.world.records.clock
	clock.AdvanceTo(r.activated.Add(time.Hour + 20*time.Minute))
	app := openTestProgramApp(t, r.scheduler)
	app.hears(sidecar.ProgramScheduleCompleted, r.activated.Add(time.Hour))
	app.quit()
	r.world.open()
	r.scheduler.Standing = r.world.standing
	app = openTestProgramApp(t, r.scheduler)
	clock.AdvanceTo(r.activated.Add(2 * time.Hour))
	app.hears(sidecar.ProgramScheduleCompleted, r.activated.Add(2*time.Hour))
	if calls := r.calls.Load(); calls != 2 {
		t.Fatal("one run each of two times", calls)
	}
}

// An installed ur beside the app is a device of its own: it watches the same
// schedules, and starts none that names the app's.
func TestAppScheduleBesideAnotherDevice(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	other := *r.scheduler
	other.RunnerId = sidecar.NewId()
	other.Eligible = func(ctx context.Context, device sidecar.Id) error { return ctx.Err() }
	ur := openTestProgramApp(t, &other)
	app := openTestProgramApp(t, r.scheduler)
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	app.hears(sidecar.ProgramScheduleCompleted, r.activated.Add(time.Hour))
	app.quit()
	ur.quit()
	if calls := r.calls.Load(); calls != 1 {
		t.Fatal("two devices ran one time", calls)
	}
	if len(ur.notices) != 0 {
		t.Fatal("the other device spoke of a schedule that isn't its own", <-ur.notices)
	}
}

// The app quits in the middle of a run. The next start records that the run
// was interrupted and doesn't start it again, and the schedule goes on: before, its
// claim kept the program busy for good.
func TestAppScheduleQuitDuringARun(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	clock := r.world.records.clock
	start, begun := r.scheduler.Run, make(chan struct{})
	r.scheduler.Run = func(ctx context.Context, plan *sidecar.ProgramScheduledStart) error {
		if err := start(ctx, plan); err != nil {
			return err
		}
		close(begun)
		<-ctx.Done()
		return ctx.Err()
	}
	app := openTestProgramApp(t, r.scheduler)
	clock.AdvanceTo(r.activated.Add(time.Hour))
	<-begun
	app.quit()
	if outcome := r.outcome(); outcome != sidecar.ProgramScheduleRunning {
		t.Fatal("the quit left another outcome than the claim's, so this test shows nothing", outcome)
	}

	clock.AdvanceTo(r.activated.Add(time.Hour + 10*time.Minute))
	r.world.open()
	r.scheduler.Standing, r.scheduler.Run = r.world.standing, start
	app = openTestProgramApp(t, r.scheduler)
	clock.AdvanceTo(r.activated.Add(2 * time.Hour))
	app.hears(sidecar.ProgramScheduleCompleted, r.activated.Add(2*time.Hour))
	if calls := r.calls.Load(); calls != 2 {
		t.Fatal("the cut run and the next one, each once", calls)
	}
	if !r.interruptedAt(r.activated.Add(time.Hour)) {
		t.Fatal("the schedule doesn't record that the run was interrupted")
	}
}

// The same with a time that passed while the app was closed: the cut run
// takes nothing from it, and it runs late, within the catch-up time.
func TestAppScheduleQuitDuringARunThenCatchesUp(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	clock := r.world.records.clock
	start, begun := r.scheduler.Run, make(chan struct{})
	r.scheduler.Run = func(ctx context.Context, plan *sidecar.ProgramScheduledStart) error {
		if err := start(ctx, plan); err != nil {
			return err
		}
		close(begun)
		<-ctx.Done()
		return ctx.Err()
	}
	app := openTestProgramApp(t, r.scheduler)
	clock.AdvanceTo(r.activated.Add(time.Hour))
	<-begun
	app.quit()
	clock.AdvanceTo(r.activated.Add(2*time.Hour + 10*time.Minute))
	r.world.open()
	r.scheduler.Standing, r.scheduler.Run = r.world.standing, start
	app = openTestProgramApp(t, r.scheduler)
	app.hears(sidecar.ProgramScheduleCompleted, r.activated.Add(2*time.Hour))
	if calls := r.calls.Load(); calls != 2 {
		t.Fatal("the cut run and the late one, each once", calls)
	}
	if !r.interruptedAt(r.activated.Add(time.Hour)) {
		t.Fatal("the schedule doesn't record that the run was interrupted")
	}
}

// The outcome that the schedule's newest version records.
func (self *testProgramRunner) outcome() string {
	self.world.t.Helper()
	last := &protocol.ProgramScheduleBody{}
	for _, body := range self.world.schedules(self.schedule) {
		if last.GetLastTimeMillis() <= body.GetLastTimeMillis() {
			last = body
		}
	}
	return last.GetLastOutcome()
}

// Whether a version records that the run of due was interrupted.
func (self *testProgramRunner) interruptedAt(due time.Time) bool {
	self.world.t.Helper()
	for _, body := range self.world.schedules(self.schedule) {
		if body.GetLastOutcome() == sidecar.ProgramScheduleInterrupted && body.GetLastTimeMillis() == due.UnixMilli() {
			return true
		}
	}
	return false
}
