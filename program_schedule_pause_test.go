//go:build !ios_extension && !sidecar_http

package sidecar_test

// A scheduled run held for its person's approval (program_schedule_pause.go).

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A followed schedule whose program changed since its approval, due hourly with a catch-up window of half an hour.
type testHeldSchedule struct {
	*testProgramRunner
	first   time.Time
	notices chan sidecar.ProgramScheduleNotice
	done    chan error

	stateLock sync.Mutex
	// the canonical bytes of each approval, by its id
	decisions map[sidecar.Id][]byte
	// the approvals its runs started under
	started []sidecar.Id
	// what happens once, as a timer begins to read its schedule
	reading func()
}

// Changes the program and follows its schedule from after its approval on.
func newTestHeldSchedule(t *testing.T, after time.Duration) *testHeldSchedule {
	t.Helper()
	held := &testHeldSchedule{testProgramRunner: newTestProgramRunner(t, 30*time.Minute), notices: make(chan sidecar.ProgramScheduleNotice, 4),
		done: make(chan error, 1), decisions: map[sidecar.Id][]byte{}}
	held.first = held.activated.Add(time.Hour)
	held.decisions[held.world.gate.approvalId] = held.world.gate.presented[0]
	held.scheduler.Decision = func(ctx context.Context, id sidecar.Id) ([]byte, error) {
		held.stateLock.Lock()
		defer held.stateLock.Unlock()
		if held.decisions[id] == nil {
			return nil, sidecar.ErrProgramScheduleRefused
		}
		return held.decisions[id], ctx.Err()
	}
	held.scheduler.Run = func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
		held.stateLock.Lock()
		defer held.stateLock.Unlock()
		held.started = append(held.started, start.ApprovalId)
		return ctx.Err()
	}
	eligible := held.scheduler.Eligible
	held.scheduler.Eligible = func(ctx context.Context, device sidecar.Id) error {
		held.stateLock.Lock()
		reading := held.reading
		held.reading = nil
		held.stateLock.Unlock()
		if reading != nil {
			reading()
		}
		return eligible(ctx, device)
	}
	held.world.edit(func(program *sidecar.Program) { program.Agents[0].Spec.Instructions = "Review a different example.\n" })
	held.world.records.clock.AdvanceTo(held.activated.Add(after))
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go func() {
		held.done <- held.scheduler.Watch(ctx, func(event sidecar.ProgramScheduleNotice) { held.notices <- event })
	}()
	return held
}

// The next notice of the schedule.
func (self *testHeldSchedule) notice(t *testing.T) sidecar.ProgramScheduleNotice {
	t.Helper()
	select {
	case event := <-self.notices:
		if event.ScheduleId != self.schedule {
			t.Fatalf("a notice of another schedule: %+v", event)
		}
		return event
	case err := <-self.done:
		t.Fatalf("the watch ended: %v", err)
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	return sidecar.ProgramScheduleNotice{}
}

// Waits until the due run is held to at, which the person hears of once.
func (self *testHeldSchedule) holds(t *testing.T, until time.Time) {
	t.Helper()
	if event := self.notice(t); event.Result.Outcome != "" || !errors.Is(event.Err, sidecar.ErrProgramScheduleRefused) ||
		!strings.Contains(event.Err.Error(), "the program changed since its approval") {
		t.Fatalf("the held run's notice is %+v", event)
	}
	awaitTestScheduleTimer(t, self.testProgramRunner, until, self.done)
}

// The person approves the program as it now is, on trigger.
func (self *testHeldSchedule) approve(trigger string) sidecar.Id {
	self.world.t.Helper()
	catchUp := 30 * time.Minute
	request := self.world.request()
	request.ScheduleId, request.Trigger, request.Zone, request.CatchUp = self.schedule, trigger, "Etc/UTC", &catchUp
	review := self.world.review(request)
	approvalId := sidecar.NewId()
	self.stateLock.Lock()
	self.decisions[approvalId] = review.Action.Bytes
	self.stateLock.Unlock()
	self.world.gate.approvalId = approvalId
	self.world.approve(review)
	return approvalId
}

// The approvals the schedule's runs started under.
func (self *testHeldSchedule) runs() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]sidecar.Id{}, self.started...)
}

// How often the schedule's record names each outcome.
func (self *testHeldSchedule) outcomes() map[string]int {
	self.world.t.Helper()
	written := map[string]int{}
	for _, body := range self.world.schedules(self.schedule) {
		written[body.GetLastOutcome()]++
	}
	return written
}

// A run due after its program changed is held at its start with nothing recorded of it, and starts once, under the new
// approval alone, when the person approves the program as it now is (K-85).
func TestSchedulerStartsAHeldRunOnceApproved(t *testing.T) {
	held := newTestHeldSchedule(t, 0)
	clock := held.world.records.clock
	awaitTestScheduleTimer(t, held.testProgramRunner, held.first, held.done)
	if len(held.notices) != 0 {
		t.Fatal("the person heard of a run that is not due")
	}
	clock.AdvanceTo(held.first)
	limit := held.first.Add(sidecar.DefaultProgramSettings().PauseLimitDefault)
	held.holds(t, limit)
	// two more come due meanwhile, and are its own
	clock.AdvanceTo(held.first.Add(2*time.Hour + time.Minute))
	if written := held.outcomes(); len(held.notices) != 0 || len(held.runs()) != 0 || len(written) != 1 || written[""] != 1 {
		t.Fatalf("while held the schedule holds %v, after %d runs", written, len(held.runs()))
	}
	approvalId := held.approve("every 1h")
	if event := held.notice(t); event.Err != nil || event.Result.Outcome != sidecar.ProgramScheduleCompleted || !event.Result.Due.Equal(held.first) {
		t.Fatalf("the approved run came to %+v", event)
	}
	if runs := held.runs(); len(runs) != 1 || runs[0] != approvalId {
		t.Fatalf("the runs started under %v, want %v", runs, approvalId)
	}
	awaitTestScheduleTimer(t, held.testProgramRunner, held.first.Add(3*time.Hour+time.Minute), held.done)
	if written := held.outcomes(); written[sidecar.ProgramScheduleRunning] != 1 || written[sidecar.ProgramScheduleCompleted] != 1 {
		t.Fatalf("the schedule holds %v", written)
	}
}

// With no approval by the pause limit the held run stops as paused_timeout, an approval after that starts nothing, and
// the next due run starts under it.
func TestSchedulerStopsAHeldRunAtThePauseLimit(t *testing.T) {
	held := newTestHeldSchedule(t, 0)
	clock := held.world.records.clock
	clock.AdvanceTo(held.first)
	limit := held.first.Add(sidecar.DefaultProgramSettings().PauseLimitDefault)
	held.holds(t, limit)
	clock.AdvanceTo(limit)
	if event := held.notice(t); event.Result.Outcome != sidecar.ProgramSchedulePausedTimeout || !errors.Is(event.Err, sidecar.ErrProgramSchedulePausedTimeout) {
		t.Fatalf("at the pause limit the held run came to %+v", event)
	}
	if written := held.outcomes(); written[sidecar.ProgramScheduleRunning] != 1 || written[sidecar.ProgramSchedulePausedTimeout] != 1 || len(held.runs()) != 0 {
		t.Fatalf("the schedule holds %v after %d runs", written, len(held.runs()))
	}
	clock.Advance(time.Minute)
	approvalId := held.approve("every 1h")
	next := limit.Add(time.Minute + time.Hour)
	awaitTestScheduleTimer(t, held.testProgramRunner, next, held.done)
	if len(held.runs()) != 0 {
		t.Fatal("an approval past the pause limit started the run that had stopped")
	}
	clock.AdvanceTo(next)
	if event := held.notice(t); event.Err != nil || event.Result.Outcome != sidecar.ProgramScheduleCompleted || !event.Result.Due.Equal(next) {
		t.Fatalf("the next run came to %+v", event)
	}
	if runs := held.runs(); len(runs) != 1 || runs[0] != approvalId {
		t.Fatalf("the runs started under %v, want %v", runs, approvalId)
	}
}

// An approval on another trigger is another schedule: the run held under the old one never starts.
func TestSchedulerDropsAHeldRunWithItsTrigger(t *testing.T) {
	held := newTestHeldSchedule(t, 0)
	held.world.records.clock.AdvanceTo(held.first)
	held.holds(t, held.first.Add(sidecar.DefaultProgramSettings().PauseLimitDefault))
	held.approve("every 2h")
	awaitTestScheduleTimer(t, held.testProgramRunner, held.first.Add(2*time.Hour), held.done)
	if len(held.notices) != 0 || len(held.runs()) != 0 {
		t.Fatalf("the replaced trigger's run started %d times", len(held.runs()))
	}
}

// An approval that arrives as the earlier one's timer reads its schedule replaces that timer, which ends without a word:
// the person hears next of the run that starts under the new approval.
func TestSchedulerReplacedApprovalEndsItsTimerQuietly(t *testing.T) {
	held := newTestHeldSchedule(t, 0)
	clock := held.world.records.clock
	awaitTestScheduleTimer(t, held.testProgramRunner, held.first, held.done)
	approved := make(chan sidecar.Id, 1)
	func() {
		held.stateLock.Lock()
		defer held.stateLock.Unlock()
		held.reading = func() { approved <- held.approve("every 1h") }
	}()
	clock.AdvanceTo(held.first)
	next := held.first.Add(time.Hour)
	awaitTestScheduleTimer(t, held.testProgramRunner, next, held.done)
	clock.AdvanceTo(next)
	if event := held.notice(t); event.Err != nil || event.Result.Outcome != sidecar.ProgramScheduleCompleted || !event.Result.Due.Equal(next) {
		t.Fatalf("after the approval was replaced the person heard %+v", event)
	}
	if runs, approvalId := held.runs(), <-approved; len(runs) != 1 || runs[0] != approvalId {
		t.Fatalf("the runs started under %v, want %v", runs, approvalId)
	}
}

// A changed program's run that came due longer ago than its catch-up window is skipped as late, as any other is, and
// holds nothing.
func TestSchedulerSkipsAChangedRunPastItsCatchUp(t *testing.T) {
	held := newTestHeldSchedule(t, time.Hour+45*time.Minute)
	if event := held.notice(t); event.Err != nil || event.Result.Outcome != sidecar.ProgramScheduleSkippedLate || !event.Result.Due.Equal(held.first) {
		t.Fatalf("the late run came to %+v", event)
	}
	awaitTestScheduleTimer(t, held.testProgramRunner, held.first.Add(time.Hour), held.done)
	if written := held.outcomes(); written[sidecar.ProgramScheduleSkippedLate] != 1 || len(held.runs()) != 0 {
		t.Fatalf("the schedule holds %v after %d runs", written, len(held.runs()))
	}
}
