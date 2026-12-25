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

// Arm just this device's approved schedule. A notification invalidates
// the previous timer and triggers a fresh read. A closed subscription
// ends the watch, and so does a schedule that is off, paused or no longer
// this device's. Outcomes are reported outside locks, including late,
// overlapping and exhausted occurrences. A run that failed is one of them: no
// wake tries its time again, and the next time is armed. A schedule that
// can't be read has lost nothing: it is read again, and its catch-up time
// then says whether what came due meanwhile still runs.
func (self *ProgramScheduler) WatchSchedule(ctx context.Context, scheduleId Id, changes <-chan struct{}, report func(ProgramScheduleResult)) error {
	if self == nil || self.Standing == nil || changes == nil || report == nil {
		return ErrProgramScheduleRefused
	}
	clock := clockOrReal(self.Clock)
	settings := &self.Standing.program
	// when a due time this waited for came, zero for a read before it
	var woke time.Time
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
		if errors.Is(err, errProgramScheduleOver) {
			return nil
		}
		// nothing was recorded where a read or a write failed
		again := err != nil && (result == nil || result.Outcome == "" || errors.Is(err, errProgramScheduleUnrecorded))
		var wake time.Time
		if again {
			wake = clock.Now().Add(settings.ScheduleReadRetry)
		} else if wake = result.Next; wake.IsZero() {
			return nil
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
			if now.After(woke.Add(settings.ScheduleWakeGrace)) {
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
