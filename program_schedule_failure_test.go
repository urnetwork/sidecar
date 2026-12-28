//go:build !ios_extension && !sidecar_http

// A scheduled run that fails ends its own time and no other, and what stays
// until a person acts pauses the schedule (§29.10; owner decision 1256).
package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device's watch of its schedules: what each time came to, what the person
// is told, and what couldn't be read for now or ended, apart.
type testScheduleWatch struct {
	t     *testing.T
	clock interface {
		WatchTimers() ([]time.Time, chan struct{})
	}
	cancel   context.CancelFunc
	over     chan struct{}
	err      error
	outcomes chan sidecar.ProgramScheduleNotice
	told     chan sidecar.ProgramScheduleNotice
	waits    chan sidecar.ProgramScheduleNotice
}

func watchTestSchedules(t *testing.T, scheduler *sidecar.ProgramScheduler) *testScheduleWatch {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	watch := &testScheduleWatch{t: t, clock: scheduler.Clock.(interface {
		WatchTimers() ([]time.Time, chan struct{})
	}), cancel: cancel,
		over: make(chan struct{}), outcomes: make(chan sidecar.ProgramScheduleNotice, 16), told: make(chan sidecar.ProgramScheduleNotice, 16),
		waits: make(chan sidecar.ProgramScheduleNotice, 16)}
	go func() {
		defer close(watch.over)
		watch.err = scheduler.Watch(ctx, func(notice sidecar.ProgramScheduleNotice) {
			switch {
			case notice.Tell != "":
				watch.told <- notice
			case notice.Result.Outcome == "":
				watch.waits <- notice
			default:
				watch.outcomes <- notice
			}
		})
	}()
	t.Cleanup(watch.close)
	return watch
}

func (self *testScheduleWatch) close() {
	self.cancel()
	<-self.over
}

func (self *testScheduleWatch) take(from chan sidecar.ProgramScheduleNotice, what string) sidecar.ProgramScheduleNotice {
	self.t.Helper()
	select {
	case notice := <-from:
		return notice
	case <-self.over:
		self.t.Fatal(what, self.err)
	case <-time.After(time.Minute):
		self.t.Fatal(what)
	}
	return sidecar.ProgramScheduleNotice{}
}

// The next time that came to an end.
func (self *testScheduleWatch) ended() sidecar.ProgramScheduleNotice {
	self.t.Helper()
	return self.take(self.outcomes, "no time ended")
}

// The next outage that a schedule waits for, which is said by its own name.
func (self *testScheduleWatch) outage() {
	self.t.Helper()
	for {
		notice := self.take(self.waits, "no outage was said")
		if notice.Err == nil {
			self.t.Fatalf("an outage without its error: %+v", notice)
		}
		// the watch's own read of all schedules may have failed too
		if notice.ScheduleId != (sidecar.Id{}) {
			return
		}
	}
}

// What the person is told next.
func (self *testScheduleWatch) tells(reason sidecar.ProgramFinishReason, due time.Time) sidecar.ProgramScheduleNotice {
	self.t.Helper()
	notice := self.take(self.told, "nothing was told")
	if notice.Tell != reason || !notice.Result.Due.Equal(due) || notice.Result.RunId == (sidecar.Id{}) || notice.ProgramId == (sidecar.Id{}) {
		self.t.Fatalf("told %+v, and not %s of %s", notice, reason, due)
	}
	return notice
}

// Until the watch waits for exactly this moment.
func (self *testScheduleWatch) waitsFor(at time.Time) {
	self.t.Helper()
	limit := time.After(time.Minute)
	for {
		pending, added := self.clock.WatchTimers()
		if slices.ContainsFunc(pending, at.Equal) {
			return
		}
		select {
		case <-added:
		case <-self.over:
			self.t.Fatal(self.err)
		case <-limit:
			self.t.Fatalf("waits for %v, and not for %s", pending, at)
		}
	}
}

// What the runner's gate answers at each time from now on.
func (self *testProgramRunner) fails(at func(due time.Time) error) {
	run := self.scheduler.Run
	self.scheduler.Run = func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
		if err := run(ctx, start); err != nil {
			return err
		}
		return at(start.Due)
	}
}

// The sheet over the runner's world, as an app opens it.
func (self *testProgramRunner) sheet() *sidecar.ProgramSchedules {
	w := self.world
	row := &bridge.SidecarRow{SidecarId: w.device.sidecarId.Bytes(), MemberId: w.records.memberId.Bytes()}
	return sidecar.NewProgramSchedules(w.standing, w.records.clock, func() (*sidecar.ProgramPageDevices, error) {
		return &sidecar.ProgramPageDevices{SidecarId: w.device.sidecarId, Devices: &sidecar.ProgramCommunityDevices{
			Ref: sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted}, MemberId: w.records.memberId, Rows: []*bridge.SidecarRow{row},
		}}, nil
	}, func(ctx context.Context, id sidecar.Id) ([]byte, error) {
		if decided, ok := self.decided[id]; ok {
			return bytes.Clone(decided), nil
		}
		if id != w.gate.approvalId || len(w.gate.presented) == 0 {
			return nil, sidecar.ErrProgramStandingHistoryUnproved
		}
		return bytes.Clone(w.gate.presented[0]), nil
	})
}

// The runner's schedule as its sheet asks for it again, unchanged.
func (self *testProgramRunner) draft() *sidecar.ProgramPageScheduleRequest {
	request, catchUp := self.world.request(), uint32(30)
	return &sidecar.ProgramPageScheduleRequest{ScheduleId: self.schedule.String(), Trigger: "every 1h", Zone: "Etc/UTC",
		Runner: self.world.device.sidecarId.String(), RunnerName: request.RunnerName, CatchUpMinutes: &catchUp, Tools: request.Tools, Scope: &request.Scope,
		RunBudgetNanoUsd: request.RunBudgetNanoUsd, MonthBudgetNanoUsd: request.MonthBudgetNanoUsd}
}

func (self *testProgramRunner) row() *sidecar.ProgramListSchedule {
	t := self.world.t
	t.Helper()
	rows, err := self.sheet().List(t.Context())
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	return rows[0]
}

var (
	// one that may be over at the next time
	errTestScheduleBusy = &sidecar.InferError{Code: sidecar.InferErrorCapacity, Message: "synthetic"}
	// one that a person has to do something about
	errTestScheduleNoAccess = &sidecar.InferError{Code: sidecar.InferErrorPlanNotAllowed, Message: "synthetic"}
)

// The first failure in a row is told, and not the ones after it. A run that
// completes starts the count again, and a pause is always told.
func TestScheduleTellsTheFirstFailureInARow(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	at := func(hours int) time.Time { return r.activated.Add(time.Duration(hours) * time.Hour) }
	r.fails(func(due time.Time) error {
		switch {
		case due.Equal(at(3)):
			return nil
		case due.Equal(at(5)):
			return errTestScheduleNoAccess
		}
		return errTestScheduleBusy
	})
	watch := watchTestSchedules(t, r.scheduler)
	for hours := 1; hours <= 5; hours++ {
		watch.waitsFor(at(hours))
		r.world.records.clock.AdvanceTo(at(hours))
		event := watch.ended()
		outcome := sidecar.ProgramScheduleStopped
		if hours == 3 {
			outcome = sidecar.ProgramScheduleCompleted
		}
		if event.Result.Outcome != outcome || !event.Result.Due.Equal(at(hours)) || event.Result.Paused != (hours == 5) {
			t.Fatalf("%d h: %+v", hours, event)
		}
		switch hours {
		case 1, 4:
			watch.tells(sidecar.ProgramFinishReasonScheduleFailed, at(hours))
		case 5:
			if notice := watch.tells(sidecar.ProgramFinishReasonSchedulePaused, at(hours)); notice.Result.Reason != sidecar.ProgramScheduleReasonModel {
				t.Fatalf("paused for %+v", notice)
			}
		}
	}
	r.world.records.clock.AdvanceTo(at(8))
	watch.close()
	if calls := r.calls.Load(); calls != 5 || len(watch.told) != 0 || len(watch.outcomes) != 0 {
		t.Fatal("runs, and what was told and came after the pause", calls, len(watch.told), len(watch.outcomes))
	}
}

// A time that failed isn't tried again by the next life of the device's
// daemon or app. The next time is.
func TestScheduleFailedTimeIsOverAfterARestart(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	clock := r.world.records.clock
	r.fails(func(time.Time) error { return errTestScheduleBusy })
	watch := watchTestSchedules(t, r.scheduler)
	clock.AdvanceTo(r.activated.Add(time.Hour))
	watch.ended()
	first := watch.tells(sidecar.ProgramFinishReasonScheduleFailed, r.activated.Add(time.Hour))
	watch.close()

	clock.Advance(10 * time.Minute)
	r.world.open()
	r.scheduler.Standing = r.world.standing
	watch = watchTestSchedules(t, r.scheduler)
	// given again, for a host that didn't live to show it: it tells each run once
	if again := watch.tells(sidecar.ProgramFinishReasonScheduleFailed, r.activated.Add(time.Hour)); again.Result.RunId != first.Result.RunId {
		t.Fatal("another run was told", again)
	}
	watch.waitsFor(r.activated.Add(2 * time.Hour))
	if calls := r.calls.Load(); calls != 1 {
		t.Fatal("the failed time was tried again", calls)
	}
	clock.AdvanceTo(r.activated.Add(2 * time.Hour))
	if event := watch.ended(); !event.Result.Due.Equal(r.activated.Add(2 * time.Hour)) {
		t.Fatal("the next time", event)
	}
	watch.close()
	if calls := r.calls.Load(); calls != 2 || len(watch.told) != 0 {
		t.Fatal("one run each of two times, and one failure told", calls, len(watch.told))
	}
}

// The page's row says which run failed, why, and that the next one still
// comes. A failure that stays pauses the schedule, and the person sets it
// going again on its sheet, with the approval it has.
func TestScheduleListSaysWhyARunFailedAndWhatPausedIt(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	ctx, clock := t.Context(), r.world.records.clock
	var failure error = errTestScheduleBusy
	r.fails(func(time.Time) error { return failure })
	at := func(hours int) time.Time { return r.activated.Add(time.Duration(hours) * time.Hour) }

	clock.AdvanceTo(at(1))
	if _, err := r.scheduler.RunDue(ctx, r.schedule); !errors.Is(err, errTestScheduleBusy) {
		t.Fatal(err)
	}
	if row := r.row(); row.State != "active" || row.Paused || row.WaitsOn != "" || row.LastReason != sidecar.ProgramScheduleReasonProvider ||
		!row.LastTime.Equal(at(1)) || !row.NextRun.Equal(at(2)) {
		t.Fatalf("after a failure: %+v", row)
	}
	failure = errTestScheduleNoAccess
	clock.AdvanceTo(at(2))
	if result, err := r.scheduler.RunDue(ctx, r.schedule); !errors.Is(err, errTestScheduleNoAccess) || !result.Paused || !result.Next.IsZero() {
		t.Fatal(result, err)
	}
	if row := r.row(); row.State != "paused" || !row.Paused || row.WaitsOn != sidecar.ProgramScheduleReasonModel || row.LastReason != row.WaitsOn ||
		!row.LastTime.Equal(at(2)) || !row.NextRun.IsZero() {
		t.Fatalf("after a failure that stays: %+v", row)
	}
	clock.AdvanceTo(at(3))
	if _, err := r.scheduler.RunDue(ctx, r.schedule); !errors.Is(err, sidecar.ErrProgramScheduleRefused) || r.calls.Load() != 2 {
		t.Fatal("ran while it was paused", err, r.calls.Load())
	}

	sheet := r.sheet()
	review, err := sheet.Review(ctx, r.world.program.Id, r.draft())
	if err != nil || !review.Narrows || !review.Unchanged {
		t.Fatalf("the same terms again: %+v, %v", review, err)
	}
	if filed, err := sheet.Schedule(ctx, review.ReviewId); err != nil || filed.State != sidecar.ProgramPageStateFiled || len(r.world.gate.presented) != 1 {
		t.Fatalf("set going again: %+v, %v", filed, err)
	}
	if row := r.row(); row.State != "active" || row.Paused || row.WaitsOn != "" || row.LastReason != "" {
		t.Fatalf("after it was set again: %+v", row)
	}
	failure = nil
	clock.AdvanceTo(at(4))
	if result, err := r.scheduler.RunDue(ctx, r.schedule); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted || r.calls.Load() != 3 {
		t.Fatal(result, err, r.calls.Load())
	}
}

// A program that changed since the person allowed its schedule doesn't run.
// The schedule pauses for the person, who may have to allow the new version.
func TestSchedulePausesWhenItsProgramChanged(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	r.world.edit(func(program *sidecar.Program) { program.Agents[0].Spec.Instructions += "And then something else.\n" })
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	result, err := r.scheduler.RunDue(t.Context(), r.schedule)
	if !errors.Is(err, sidecar.ErrProgramStandingNotCovered) || !result.Paused || result.Reason != sidecar.ProgramScheduleReasonApproval || r.calls.Load() != 0 {
		t.Fatal(result, err, r.calls.Load())
	}
	if row := r.row(); !row.Paused || row.WaitsOn != sidecar.ProgramScheduleReasonApproval {
		t.Fatalf("%+v", row)
	}

	// what they allowed was the earlier version, so this one needs an approval of its own
	w, sheet := r.world, r.sheet()
	w.records.clock.Advance(time.Minute)
	r.decided = map[sidecar.Id][]byte{w.gate.approvalId: w.gate.presented[0]}
	w.gate.approvalId, w.gate.presented = sidecar.NewId(), nil
	review, err := sheet.Review(t.Context(), w.program.Id, r.draft())
	if err != nil || review.Narrows || review.Unchanged {
		t.Fatalf("the changed program's review: %+v, %v", review, err)
	}
	filed, err := sheet.Schedule(t.Context(), review.ReviewId)
	if err != nil || filed.State != sidecar.ProgramPageStateFiled || len(w.gate.presented) != 1 {
		t.Fatalf("allowed again: %+v, %v", filed, err)
	}
	row := r.row()
	if row.State != "active" || row.WaitsOn != "" || row.LastReason != "" || row.NextRun.IsZero() {
		t.Fatalf("after it was allowed again: %+v", row)
	}
	r.scheduler.Decision = func(context.Context, sidecar.Id) ([]byte, error) { return w.gate.presented[0], nil }
	w.records.clock.AdvanceTo(row.NextRun)
	if result, err := r.scheduler.RunDue(t.Context(), r.schedule); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted || r.calls.Load() != 1 {
		t.Fatal(result, err, r.calls.Load())
	}
}

// The runner's world with a device that can be offline.
func (self *testProgramRunner) offline(t *testing.T) *atomic.Bool {
	t.Helper()
	w, away := self.world, &atomic.Bool{}
	standing, err := sidecar.NewProgramStanding(&sidecar.ProgramStandingArgs{
		Record: func() (*sidecar.SidecarRecord, error) {
			if away.Load() {
				return nil, errors.New("synthetic: no connection")
			}
			return w.record, nil
		},
		Authorize: w.gate.authorize, Models: testStandingModels{}, SupportLog: w.log, Settings: w.settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	sidecar.StandingReviewersForTest(standing)
	self.scheduler.Standing = standing
	return away
}

// A device that can't read its schedules when a time comes takes nothing from
// it, and the schedule goes on. Back within a minute, the run is on time;
// after that, the catch-up time decides.
func TestScheduleWaitsForADeviceThatIsOffline(t *testing.T) {
	r := newTestProgramRunner(t, 0)
	clock, retry := r.world.records.clock, sidecar.DefaultProgramSettings().ScheduleReadRetryInterval
	away := r.offline(t)
	watch := watchTestSchedules(t, r.scheduler)
	first := r.activated.Add(time.Hour)
	watch.waitsFor(first)
	away.Store(true)
	clock.AdvanceTo(first)
	watch.waitsFor(first.Add(retry))
	watch.outage()
	away.Store(false)
	clock.AdvanceTo(first.Add(retry))
	if event := watch.ended(); event.Result.Outcome != sidecar.ProgramScheduleCompleted || !event.Result.Due.Equal(first) {
		t.Fatal("back within a minute", event)
	}
	second := first.Add(time.Hour)
	watch.waitsFor(second)
	away.Store(true)
	clock.AdvanceTo(second)
	watch.waitsFor(second.Add(retry))
	watch.outage()
	later := second.Add(10 * time.Minute)
	clock.AdvanceTo(later)
	watch.waitsFor(later.Add(retry))
	away.Store(false)
	clock.AdvanceTo(later.Add(retry))
	if event := watch.ended(); event.Result.Outcome != sidecar.ProgramScheduleSkippedLate || !event.Result.Due.Equal(second) {
		t.Fatal("back too late", event)
	}
	watch.waitsFor(second.Add(time.Hour))
	if calls := r.calls.Load(); calls != 1 {
		t.Fatal("runs", calls)
	}
	watch.close()
	for len(watch.waits) != 0 {
		if notice := <-watch.waits; notice.ScheduleId != (sidecar.Id{}) {
			t.Fatal("one outage was said twice", notice)
		}
	}
}

// A run whose outcome can't be recorded when it ends is over all the same. The
// device records how it ended once it can, and doesn't start it again.
func TestScheduleRecordsAnOutcomeOnceItCan(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	clock, retry := r.world.records.clock, sidecar.DefaultProgramSettings().ScheduleReadRetryInterval
	away := r.offline(t)
	first := r.activated.Add(time.Hour)
	r.fails(func(due time.Time) error {
		if !due.Equal(first) {
			return nil
		}
		away.Store(true)
		return errTestScheduleBusy
	})
	watch := watchTestSchedules(t, r.scheduler)
	watch.waitsFor(first)
	clock.AdvanceTo(first)
	if event := watch.ended(); event.Result.Outcome != sidecar.ProgramScheduleStopped || !errors.Is(event.Err, errTestScheduleBusy) {
		t.Fatal(event)
	}
	watch.waitsFor(first.Add(retry))
	away.Store(false)
	clock.AdvanceTo(first.Add(retry))
	if notice := watch.tells(sidecar.ProgramFinishReasonScheduleFailed, first); notice.Result.Reason != sidecar.ProgramScheduleReasonProvider {
		t.Fatal("recorded as", notice)
	}
	watch.waitsFor(first.Add(time.Hour))
	clock.AdvanceTo(first.Add(time.Hour))
	if event := watch.ended(); event.Result.Outcome != sidecar.ProgramScheduleCompleted || r.calls.Load() != 2 {
		t.Fatal(event, r.calls.Load())
	}
}
