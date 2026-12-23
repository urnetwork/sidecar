//go:build !ios_extension && !sidecar_http

// Individual schedule timers (§29.10). A host subscribes to its member's
// schedule changes before starting WatchSchedule, and cancels the context
// when the member, device or host goes away.
package sidecar

import (
	"context"
	"errors"
	"time"
)

// Whether a failure that claimed no run may pass by itself: the store out of reach, or a view of the vault taken while
// another device's entries were arriving. A refusal stands until the person changes what it refused.
func (self *ProgramScheduler) readsAgain(ctx context.Context, err error) bool {
	return ctx.Err() == nil && 0 < self.Standing.program.ScheduleReadRetryInterval &&
		!errors.Is(err, ErrProgramScheduleRefused) && !errors.Is(err, ErrProgramScheduleLimit)
}

// When a failed read is tried again.
func (self *ProgramScheduler) readAgainAt() time.Time {
	return clockOrReal(self.Clock).Now().Add(self.Standing.program.ScheduleReadRetryInterval)
}

// Arm just this device's approved schedule. A notification invalidates
// the previous timer and triggers a fresh read. A closed subscription
// ends the watch. No wake retries a failed start, but a read that failed
// before any claim is tried again, so an occurrence due while the store was
// out of reach still runs in its catch-up window. Outcomes are reported
// outside locks, including late, overlapping and exhausted occurrences.
func (self *ProgramScheduler) WatchSchedule(ctx context.Context, scheduleId Id, changes <-chan struct{}, report func(ProgramScheduleResult)) error {
	if self == nil || changes == nil || report == nil {
		return ErrProgramScheduleRefused
	}
	return self.watchSchedule(ctx, scheduleId, changes, func(result ProgramScheduleResult, err error) bool {
		if result.Outcome != "" {
			report(result)
		}
		return err == nil
	}, func(error) {})
}

// Settles each due occurrence with settled, whose false ends the watch with
// that occurrence's error, and arms the next one after a true. waits hears
// once of a series of failed reads, since the schedule can't run meanwhile.
func (self *ProgramScheduler) watchSchedule(ctx context.Context, scheduleId Id, changes <-chan struct{}, settled func(ProgramScheduleResult, error) bool, waits func(error)) error {
	if self.hold == nil {
		watched := *self
		watched.hold = &programScheduleHold{}
		self = &watched
	}
	unread := false
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, open := <-changes:
			if !open {
				return nil
			}
		default:
		}
		result, err := self.RunDue(ctx, scheduleId)
		if errors.Is(err, errProgramScheduleChanged) {
			result, err = self.holdStart(ctx, scheduleId, err, changes, waits)
			if result == nil && err == nil {
				// its schedule changed: look again, or end with a closed subscription
				continue
			}
		}
		read := result != nil
		waited := unread
		unread = !read && self.readsAgain(ctx, err)
		if !read {
			result = &ProgramScheduleResult{}
		}
		var wake time.Time
		switch {
		case unread:
			if !waited {
				waits(err)
			}
			wake = self.readAgainAt()
		case !settled(*result, err):
			return err
		case result.Next.IsZero():
			return nil
		default:
			wake = result.Next
		}
		due := make(chan struct{})
		stop := ClockAfterFuncAt(clockOrReal(self.Clock), wake, func() { close(due) })
		select {
		case <-ctx.Done():
			stop()
			return ctx.Err()
		case _, open := <-changes:
			stop()
			if !open {
				return nil
			}
		case <-due:
		}
	}
}
