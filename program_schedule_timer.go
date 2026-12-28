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
// ends the watch, and so does a schedule that is off, paused or no longer
// this device's. Outcomes are reported outside locks, including late,
// overlapping and exhausted occurrences. A run that failed is one of them: no
// wake tries its time again, and the next time is armed. A read that failed
// before any claim is tried again, so an occurrence due while the store was
// out of reach still runs in its catch-up window.
func (self *ProgramScheduler) WatchSchedule(ctx context.Context, scheduleId Id, changes <-chan struct{}, report func(ProgramScheduleResult)) error {
	if self == nil || self.Standing == nil || changes == nil || report == nil {
		return ErrProgramScheduleRefused
	}
	return self.watchSchedule(ctx, scheduleId, changes, report, func(error) {})
}

// WatchSchedule, whose waits hears once of a series of failed reads, since the
// schedule can't run meanwhile.
func (self *ProgramScheduler) watchSchedule(ctx context.Context, scheduleId Id, changes <-chan struct{}, report func(ProgramScheduleResult), waits func(error)) error {
	clock := clockOrReal(self.Clock)
	settings := &self.Standing.program
	// when a due time this waited for came, zero for a read before it
	var woke time.Time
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
		result, err := self.runDue(ctx, scheduleId, woke)
		if result != nil && result.Outcome != "" {
			report(*result)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if errors.Is(err, errProgramScheduleOver) && result == nil {
			return nil
		}
		waited := unread
		unread = result == nil && self.readsAgain(ctx, err)
		// or the run is over and the record doesn't have its end yet
		again := unread || errors.Is(err, errProgramScheduleUnrecorded) && 0 < settings.ScheduleReadRetryInterval
		var wake time.Time
		switch {
		case again:
			if unread && !waited {
				waits(err)
			}
			wake = self.readAgainAt()
		case result == nil:
			return err
		case result.Next.IsZero():
			return nil
		default:
			wake = result.Next
		}
		due := make(chan struct{})
		stop := ClockAfterFuncAt(clock, wake, func() { close(due) })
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
		now := clock.Now()
		if again {
			// what it woke for may still be on time
			if now.After(woke.Add(settings.ScheduleStartGrace)) {
				woke = time.Time{}
			}
			continue
		}
		// a change that comes with the due time doesn't take the wake from it
		woke = time.Time{}
		if !now.Before(wake) {
			woke = now
		}
	}
}
