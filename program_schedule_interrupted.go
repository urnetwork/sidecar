//go:build !ios_extension && !sidecar_http

// A scheduled run that ended with its process: the app was quit, or the
// computer lost power, before the run's outcome was recorded. Its claim still
// reads "running". The schedule's next wake on that device records that it was
// interrupted, so the schedule goes on with its next time and its page can say so. The run isn't started again: what it
// did before the end may already have had its effect.
package sidecar

import (
	"bytes"
	"context"
	"sync"
	"time"
)

// The runs this process has claimed and not yet settled, across the watches
// that follow each other on one device.
type programScheduleRuns struct {
	lock sync.Mutex
	live map[Id]bool
}

// Before the claim is written.
func (self *programScheduleRuns) begin(run Id) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.live == nil {
		self.live = map[Id]bool{}
	}
	self.live[run] = true
}

// After the outcome is written, or was refused.
func (self *programScheduleRuns) end(run Id) {
	self.lock.Lock()
	defer self.lock.Unlock()
	delete(self.live, run)
}

// Whether the run goes on in this process.
func (self *programScheduleRuns) has(run Id) bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.live[run]
}

// Whether a claim is this device's own and its run ended with its process.
// Only one process holds a device's state, so a run that this one doesn't
// have is over. Another device's run is never judged here.
func (self *ProgramScheduler) interrupted(claim *programScheduleVersion) bool {
	return bytes.Equal(claim.body.GetRunnerSidecarId(), self.RunnerId[:]) && !self.Standing.runs.has(recordIdOf(claim.body.GetLastRunId()))
}

// Records the outcome of the schedule's last run where it ended without one,
// before the next occurrence is looked at. The due time stays the claim's, so
// that a time which passed meanwhile is still judged by the catch-up time.
func (self *ProgramScheduler) settleInterrupted(ctx context.Context, scheduleId Id) error {
	if err := self.Eligible(ctx, self.RunnerId); err != nil {
		return err
	}
	record, store, err := self.openRunner()
	if err != nil {
		return err
	}
	record.programWriteLock.Lock()
	defer record.programWriteLock.Unlock()
	view, err := self.read(ctx, record, store)
	if err != nil {
		return err
	}
	head := view.history.heads[scheduleId]
	if head == nil {
		return nil
	}
	run := recordIdOf(head.body.GetLastRunId())
	if !view.history.running(head, self.RunnerId, run) || !self.interrupted(head) {
		return nil
	}
	return view.write(ctx, head, &ProgramScheduleResult{
		Due: time.UnixMilli(head.body.GetLastTimeMillis()), RunId: run, Outcome: ProgramScheduleInterrupted,
	})
}
