//go:build !ios_extension && !sidecar_http

// Individual schedule timers (§29.10). A host subscribes to its member's
// schedule changes before starting WatchSchedule, and cancels the context
// when the member, device or host goes away.
package sidecar

import "context"

// Arm just this device's approved schedule. A notification invalidates
// the previous timer and triggers a fresh read. A closed subscription
// ends the watch. No wake retries a failed start. Outcomes are reported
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
	})
}

// Settles each due occurrence with settled, whose false ends the watch with
// that occurrence's error, and arms the next one after a true.
func (self *ProgramScheduler) watchSchedule(ctx context.Context, scheduleId Id, changes <-chan struct{}, settled func(ProgramScheduleResult, error) bool) error {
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
		if result == nil {
			result = &ProgramScheduleResult{}
		}
		if !settled(*result, err) {
			return err
		}
		if result.Next.IsZero() {
			return nil
		}
		due := make(chan struct{})
		stop := ClockAfterFuncAt(clockOrReal(self.Clock), result.Next, func() { close(due) })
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
