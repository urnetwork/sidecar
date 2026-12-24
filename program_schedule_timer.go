//go:build !ios_extension && !sidecar_http

// Individual schedule timers (§29.10). A host subscribes to its member's
// schedule changes before starting WatchSchedule, and cancels the context
// when the member, device or host goes away.
package sidecar

import (
	"context"
	"time"
)

// Arm just this device's approved schedule. A notification invalidates
// the previous timer and triggers a fresh read. A closed subscription
// ends the watch. No wake retries a failed start. Outcomes are reported
// outside locks, including late, overlapping and exhausted occurrences.
func (self *ProgramScheduler) WatchSchedule(ctx context.Context, scheduleId Id, changes <-chan struct{}, report func(ProgramScheduleResult)) error {
	if self == nil || changes == nil || report == nil {
		return ErrProgramScheduleRefused
	}
	clock := clockOrReal(self.Clock)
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
		if err != nil {
			return err
		}
		if result.Next.IsZero() {
			return nil
		}
		due := make(chan struct{})
		stop := ClockAfterFuncAt(clock, result.Next, func() { close(due) })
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
		// a change that comes with the due time doesn't take the wake from it
		woke = time.Time{}
		if now := clock.Now(); !now.Before(result.Next) {
			woke = now
		}
	}
}
