//go:build !ios_extension && !sidecar_http

package sidecar_test

// A schedule whose program changed since its approval, over the whole watch (§29.10, Appendix K's K-85): the time that
// comes due ends, and the schedule is paused until its person approves the program as it now is.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A followed schedule whose program changed since its approval, due hourly with a catch-up window of half an hour.
type testChangedSchedule struct {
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
func newTestChangedSchedule(t *testing.T, after time.Duration) *testChangedSchedule {
	t.Helper()
	changed := &testChangedSchedule{testProgramRunner: newTestProgramRunner(t, 30*time.Minute), notices: make(chan sidecar.ProgramScheduleNotice, 4),
		done: make(chan error, 1), decisions: map[sidecar.Id][]byte{}}
	changed.first = changed.activated.Add(time.Hour)
	changed.decisions[changed.world.gate.approvalId] = changed.world.gate.presented[0]
	changed.scheduler.Decision = func(ctx context.Context, id sidecar.Id) ([]byte, error) {
		changed.stateLock.Lock()
		defer changed.stateLock.Unlock()
		if changed.decisions[id] == nil {
			return nil, sidecar.ErrProgramScheduleRefused
		}
		return changed.decisions[id], ctx.Err()
	}
	changed.scheduler.Run = func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
		changed.stateLock.Lock()
		defer changed.stateLock.Unlock()
		changed.started = append(changed.started, start.ApprovalId)
		return ctx.Err()
	}
	eligible := changed.scheduler.Eligible
	changed.scheduler.Eligible = func(ctx context.Context, device sidecar.Id) error {
		changed.stateLock.Lock()
		reading := changed.reading
		changed.reading = nil
		changed.stateLock.Unlock()
		if reading != nil {
			reading()
		}
		return eligible(ctx, device)
	}
	changed.world.edit(func(program *sidecar.Program) { program.Agents[0].Spec.Instructions = "Review a different example.\n" })
	changed.world.records.clock.AdvanceTo(changed.activated.Add(after))
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go func() {
		changed.done <- changed.scheduler.Watch(ctx, func(event sidecar.ProgramScheduleNotice) { changed.notices <- event })
	}()
	return changed
}

// The next notice of the schedule.
func (self *testChangedSchedule) notice(t *testing.T) sidecar.ProgramScheduleNotice {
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

// Waits until the time due has ended with nothing run, and the schedule is paused for a new approval. The person is told
// so once, beside the outcome, in either order.
func (self *testChangedSchedule) pauses(t *testing.T, due time.Time) {
	t.Helper()
	outcomes, told := 0, 0
	for outcomes+told < 2 {
		event := self.notice(t)
		result := event.Result
		if result.Outcome != sidecar.ProgramScheduleStopped || !result.Paused || result.Reason != sidecar.ProgramScheduleReasonApproval ||
			!result.Due.Equal(due) || result.RunId == (sidecar.Id{}) {
			t.Fatalf("the changed program's run came to %+v", event)
		}
		switch {
		case event.Tell == sidecar.ProgramFinishReasonSchedulePaused:
			told++
		case event.Tell == "" && errors.Is(event.Err, sidecar.ErrProgramStandingNotCovered):
			outcomes++
		default:
			t.Fatalf("the changed program's run came to %+v", event)
		}
	}
	if outcomes != 1 {
		t.Fatalf("the person was told %d times of one pause", told)
	}
}

// The person approves the program as it now is, on trigger.
func (self *testChangedSchedule) approve(trigger string) sidecar.Id {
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
func (self *testChangedSchedule) runs() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]sidecar.Id{}, self.started...)
}

// How often the schedule's record names each outcome.
func (self *testChangedSchedule) outcomes() map[string]int {
	self.world.t.Helper()
	written := map[string]int{}
	for _, body := range self.world.schedules(self.schedule) {
		written[body.GetLastOutcome()]++
	}
	return written
}

// A run due after its program changed ends with nothing run and pauses its schedule. The approval of the program as it now
// is starts nothing of the times that passed, and the next one runs once, under that approval alone (K-85).
func TestSchedulerRunsAChangedProgramOnceApproved(t *testing.T) {
	changed := newTestChangedSchedule(t, 0)
	clock := changed.world.records.clock
	awaitTestScheduleTimer(t, changed.testProgramRunner, changed.first, changed.done)
	if len(changed.notices) != 0 {
		t.Fatal("the person heard of a run that is not due")
	}
	clock.AdvanceTo(changed.first)
	changed.pauses(t, changed.first)
	// two more times pass meanwhile
	clock.AdvanceTo(changed.first.Add(2*time.Hour + time.Minute))
	if written := changed.outcomes(); len(changed.notices) != 0 || len(changed.runs()) != 0 || len(written) != 3 || written[""] != 1 ||
		written[sidecar.ProgramScheduleRunning] != 1 || written[sidecar.ProgramScheduleStopped] != 1 {
		t.Fatalf("while paused the schedule holds %v, after %d runs", written, len(changed.runs()))
	}
	approvalId := changed.approve("every 1h")
	next := changed.first.Add(3*time.Hour + time.Minute)
	awaitTestScheduleTimer(t, changed.testProgramRunner, next, changed.done)
	if len(changed.notices) != 0 || len(changed.runs()) != 0 {
		t.Fatalf("the approval started %d runs of times that had passed", len(changed.runs()))
	}
	clock.AdvanceTo(next)
	if event := changed.notice(t); event.Err != nil || event.Result.Outcome != sidecar.ProgramScheduleCompleted || !event.Result.Due.Equal(next) {
		t.Fatalf("the approved run came to %+v", event)
	}
	if runs := changed.runs(); len(runs) != 1 || runs[0] != approvalId {
		t.Fatalf("the runs started under %v, want %v", runs, approvalId)
	}
	awaitTestScheduleTimer(t, changed.testProgramRunner, next.Add(time.Hour), changed.done)
	if written := changed.outcomes(); written[sidecar.ProgramScheduleRunning] != 2 || written[sidecar.ProgramScheduleCompleted] != 1 {
		t.Fatalf("the schedule holds %v", written)
	}
}

// The schedule waits for its person however long they take: no pause limit ends what has already ended, and an approval
// after it starts nothing itself. The next due run starts under it.
func TestSchedulerKeepsAChangedScheduleWaitingPastThePauseLimit(t *testing.T) {
	changed := newTestChangedSchedule(t, 0)
	clock := changed.world.records.clock
	clock.AdvanceTo(changed.first)
	changed.pauses(t, changed.first)
	limit := changed.first.Add(sidecar.DefaultProgramSettings().PauseLimitDefault)
	clock.AdvanceTo(limit)
	if written := changed.outcomes(); len(changed.notices) != 0 || written[sidecar.ProgramSchedulePausedTimeout] != 0 ||
		written[sidecar.ProgramScheduleStopped] != 1 || len(changed.runs()) != 0 {
		t.Fatalf("at the pause limit the schedule holds %v after %d runs", written, len(changed.runs()))
	}
	clock.Advance(time.Minute)
	approvalId := changed.approve("every 1h")
	next := limit.Add(time.Minute + time.Hour)
	awaitTestScheduleTimer(t, changed.testProgramRunner, next, changed.done)
	if len(changed.runs()) != 0 {
		t.Fatal("an approval started the run that had ended")
	}
	clock.AdvanceTo(next)
	if event := changed.notice(t); event.Err != nil || event.Result.Outcome != sidecar.ProgramScheduleCompleted || !event.Result.Due.Equal(next) {
		t.Fatalf("the next run came to %+v", event)
	}
	if runs := changed.runs(); len(runs) != 1 || runs[0] != approvalId {
		t.Fatalf("the runs started under %v, want %v", runs, approvalId)
	}
}

// An approval on another trigger is another schedule: the time that ended under the old one never starts.
func TestSchedulerDropsAnEndedRunWithItsTrigger(t *testing.T) {
	changed := newTestChangedSchedule(t, 0)
	changed.world.records.clock.AdvanceTo(changed.first)
	changed.pauses(t, changed.first)
	changed.approve("every 2h")
	awaitTestScheduleTimer(t, changed.testProgramRunner, changed.first.Add(2*time.Hour), changed.done)
	if len(changed.notices) != 0 || len(changed.runs()) != 0 {
		t.Fatalf("the replaced trigger's run started %d times", len(changed.runs()))
	}
}

// An approval that arrives as the earlier one's timer reads its schedule replaces that timer, which ends without a word:
// the person hears next of the run that starts under the new approval.
func TestSchedulerReplacedApprovalEndsItsTimerQuietly(t *testing.T) {
	changed := newTestChangedSchedule(t, 0)
	clock := changed.world.records.clock
	awaitTestScheduleTimer(t, changed.testProgramRunner, changed.first, changed.done)
	approved := make(chan sidecar.Id, 1)
	func() {
		changed.stateLock.Lock()
		defer changed.stateLock.Unlock()
		changed.reading = func() { approved <- changed.approve("every 1h") }
	}()
	clock.AdvanceTo(changed.first)
	next := changed.first.Add(time.Hour)
	awaitTestScheduleTimer(t, changed.testProgramRunner, next, changed.done)
	clock.AdvanceTo(next)
	if event := changed.notice(t); event.Err != nil || event.Result.Outcome != sidecar.ProgramScheduleCompleted || !event.Result.Due.Equal(next) {
		t.Fatalf("after the approval was replaced the person heard %+v", event)
	}
	if runs, approvalId := changed.runs(), <-approved; len(runs) != 1 || runs[0] != approvalId {
		t.Fatalf("the runs started under %v, want %v", runs, approvalId)
	}
}

// A changed program's run that came due longer ago than its catch-up window is skipped as late, as any other is, and
// pauses nothing.
func TestSchedulerSkipsAChangedRunPastItsCatchUp(t *testing.T) {
	changed := newTestChangedSchedule(t, time.Hour+45*time.Minute)
	if event := changed.notice(t); event.Err != nil || event.Result.Outcome != sidecar.ProgramScheduleSkippedLate || !event.Result.Due.Equal(changed.first) {
		t.Fatalf("the late run came to %+v", event)
	}
	awaitTestScheduleTimer(t, changed.testProgramRunner, changed.first.Add(time.Hour), changed.done)
	if written := changed.outcomes(); written[sidecar.ProgramScheduleSkippedLate] != 1 || len(changed.runs()) != 0 {
		t.Fatalf("the schedule holds %v after %d runs", written, len(changed.runs()))
	}
}
