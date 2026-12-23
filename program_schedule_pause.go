//go:build !ios_extension && !sidecar_http

// A run whose program changed since its standing approval waits at its start (§29.10, Appendix K's K-85).
//
//	held      nothing of it has run or is claimed: the schedule reads as waiting for approval, and the runner files no
//	          request of its own, since the approval is the person's act on their schedule
//	approved  a new approval on the same trigger starts it at once, under that approval alone, its window's length
//	          counted from that start
//	limit     the pause limit from when it was held, then it is recorded as paused_timeout; an occurrence that came
//	          due meanwhile is skipped with it, as one due while a run goes on is
//	restart   the hold is this process's: a runner that comes back holds the run again within the catch-up window, and
//	          skips it past that, as any run its runner was off for
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The start waits for a new approval, since its program changed. ErrProgramScheduleRefused too, in its words.
var errProgramScheduleChanged = fmt.Errorf("%w", ErrProgramScheduleRefused)

// One run held at its start.
type programSchedulePause struct {
	due time.Time
	// the trigger and zone it came due by: an approval of another trigger starts another schedule
	trigger string
	zone    string
	// when it stops as paused_timeout
	deadline time.Time
}

// The run a schedule holds at its start, nil for none. It outlives the approval it was held under, so the one that
// ends its wait starts it.
type programScheduleHold = atomic.Pointer[programSchedulePause]

// Whether body's schedule still owes the held run: the same trigger, and no later occurrence settled.
func (self *programSchedulePause) owes(body *protocol.ProgramScheduleBody) bool {
	return self != nil && self.trigger == body.GetTrigger() && self.zone == body.GetZone() && self.due.UnixMilli() > body.GetLastTimeMillis()
}

// The run held for body's schedule. One the schedule owes no more is dropped.
func (self *ProgramScheduler) held(body *protocol.ProgramScheduleBody) *programSchedulePause {
	if self.hold == nil {
		return nil
	}
	pause := self.hold.Load()
	if pause != nil && !pause.owes(body) {
		self.hold.CompareAndSwap(pause, nil)
		return nil
	}
	return pause
}

// Holds the due run whose start refusal refused, until the person's approval replaces this one, which closes changes,
// or the pause limit, which records it. Another change of the schedule answers a nil result, to look again. waits hears
// of a run once, as it is held; where nothing is due, or it is due too long, nothing is held.
func (self *ProgramScheduler) holdStart(ctx context.Context, scheduleId Id, refusal error, changes <-chan struct{}, waits func(error)) (*ProgramScheduleResult, error) {
	record, store, err := self.openRunner()
	if err != nil {
		return nil, err
	}
	view, err := self.read(ctx, record, store)
	if err != nil {
		return nil, err
	}
	head := view.history.heads[scheduleId]
	if head == nil || head.body.GetState() != programScheduleStateActive || !bytes.Equal(head.body.GetRunnerSidecarId(), self.RunnerId.Bytes()) {
		return nil, ErrProgramScheduleRefused
	}
	activation, err := view.history.activation(head)
	if err != nil {
		return nil, err
	}
	trigger, err := ParseProgramTrigger(head.body.GetTrigger(), head.body.GetZone(), &self.Standing.program)
	if err != nil {
		return nil, err
	}
	clock := clockOrReal(self.Clock)
	now := clock.Now()
	pause := self.held(head.body)
	if pause == nil {
		times := trigger.occurrences(time.UnixMilli(activation.writtenMillis), time.UnixMilli(head.body.GetLastTimeMillis()), now)
		if times.due.IsZero() {
			return &ProgramScheduleResult{Next: times.next}, nil
		}
		catchUp, limit, err := programScheduleWindows(head.body, &self.Standing.program)
		if err != nil {
			return nil, err
		}
		outcome, err := view.history.permitted(recordIdOf(head.body.GetProgramId()), now, self.Standing.program.ScheduleRunDayMaxCount)
		if err != nil {
			return nil, err
		}
		if outcome != ProgramScheduleRunning || programScheduleLate(times.due, max(catchUp, self.Standing.program.ScheduleStartGrace), now) {
			// it would not start either way, so its skip is recorded and nothing waits
			return self.settleHeld(ctx, scheduleId, head.entryId)
		}
		pause = &programSchedulePause{due: times.due, trigger: head.body.GetTrigger(), zone: head.body.GetZone(), deadline: now.Add(limit)}
		self.hold.Store(pause)
		waits(refusal)
	}
	wait := &HarnessWait{Row: "K-85", Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsRun, On: "your approval of the program as it is now",
		Deadline: pause.deadline, Default: ProgramSchedulePausedTimeout}
	if err := WaitRegistered(ctx, clock, wait, changes, nil); !errors.Is(err, ErrHarnessWaitDeadline) {
		return nil, err
	}
	return self.settleHeld(ctx, scheduleId, head.entryId)
}

// Records the held run, which never started, as paused_timeout, or what its occurrence came to instead: skipped where it
// is late, or the day's limit is reached.
func (self *ProgramScheduler) settleHeld(ctx context.Context, scheduleId Id, expected Id) (*ProgramScheduleResult, error) {
	var result *ProgramScheduleResult
	err := programScheduleSettle(ctx, func() error {
		var err error
		result, _, err = self.claim(ctx, scheduleId, expected, true)
		return err
	})
	if err != nil || result.Outcome != ProgramScheduleRunning {
		return result, err
	}
	result.Outcome = ProgramSchedulePausedTimeout
	return result, errors.Join(ErrProgramSchedulePausedTimeout, self.finish(ctx, scheduleId, result))
}

// The catch-up window and pause limit body names, within the settings' ranges.
func programScheduleWindows(body *protocol.ProgramScheduleBody, settings *ProgramSettings) (time.Duration, time.Duration, error) {
	catchUp := time.Duration(body.GetCatchUpMinutes()) * time.Minute
	pause := time.Duration(body.GetPauseLimitMinutes()) * time.Minute
	if catchUp < settings.CatchUpMin || catchUp > settings.CatchUpMax || pause < settings.PauseLimitMin || pause > settings.PauseLimitMax {
		return 0, 0, ErrProgramScheduleRefused
	}
	return catchUp, pause, nil
}
