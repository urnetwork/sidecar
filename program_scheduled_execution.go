//go:build !ios_extension && !sidecar_http

// A scheduled prompt and its children settle as a single run. Pending
// approvals and their return messages count as work even while all the
// agents are idle. Only the local scheduler can open a new execution.
package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

// A stopped prompt must not be recorded as a completed occurrence.
var ErrProgramScheduledStopped = errors.New("the scheduled program stopped before completing")

// Mutable lifetime of the single claimed run. Never hold this lock while
// calling an agent, broadcasting an event or waiting for work to finish.
type programScheduledExecution struct {
	stateLock    sync.Mutex
	started      bool
	closed       bool
	agents       []*harnessAgent
	pending      int
	pauseExpired bool
	// A held personal decision cannot convert a failed result into done.
	reviewFailed bool
	changed      chan struct{}
	outcome      error
}

// One start, bound to the verified claim and its original window. A copy
// of the exported start parameters confers no right to create a run.
func (self *programScheduledRun) begin(start *ProgramScheduledStart, settings *ProgramSettings) error {
	if self == nil || start == nil || settings == nil || start.Approval == nil || start.Version == nil ||
		self.approval == (Id{}) || self.approval != start.ApprovalId || self.root == (Id{}) || self.root != start.RunId ||
		self.program != start.Approval.Schedule.ProgramId || self.schedule != start.Approval.Schedule.ScheduleId ||
		self.cheapestBy != start.Approval.Schedule.CheapestBy || self.cheapestBy && self.deadline.IsZero() ||
		self.version != start.Version.EntryId || !self.deadline.Equal(start.Deadline) ||
		self.pauseLimit < settings.PauseLimitMin || self.pauseLimit > settings.PauseLimitMax {
		return ErrProgramScheduleRefused
	}
	life := &self.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	if life.started || life.closed {
		return ErrProgramScheduleRefused
	}
	life.started = true
	life.changed = make(chan struct{}, 1)
	return nil
}

// Install the pause policy before the first prompt. A different run's
// parent cannot delegate its approval, pause policy or activity counter.
func (self *programScheduledRun) register(agent *harnessAgent) error {
	if self == nil {
		return nil
	}
	if agent == nil || agent.run == nil || agent.run.schedule != self {
		return ErrProgramScheduleRefused
	}
	if agent.parent == nil {
		if agent.run.Id() != self.root {
			return ErrProgramScheduleRefused
		}
		if err := agent.run.ParkUnderFor("K-86", self.pauseLimit); err != nil {
			return err
		}
	} else {
		if agent.parent.run == nil || agent.parent.run.schedule != self {
			return ErrProgramScheduleRefused
		}
		if err := agent.run.inheritScheduledParks(agent.parent.run); err != nil {
			return err
		}
	}
	life := &self.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	if !life.started || life.closed || (agent.parent == nil) != (len(life.agents) == 0) {
		return ErrProgramScheduleRefused
	}
	life.agents = append(life.agents, agent)
	return nil
}

// Reserve one unit before starting a prompt, parking a call or handing a
// later result to another goroutine. A settled run cannot be revived.
func (self *programScheduledRun) enter() error {
	if self == nil {
		return nil
	}
	life := &self.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	if !life.started || life.closed || life.outcome != nil {
		return ErrProgramScheduleRefused
	}
	life.pending++
	return nil
}

// Release a reservation only after any resulting work has its own.
// An earlier individual approval expiry is independent of the pause limit.
func (self *programScheduledRun) leave(outcome error) {
	if self == nil {
		return
	}
	life := &self.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	if life.pending <= 0 {
		life.outcome = ErrProgramScheduleRefused
	} else {
		life.pending--
		if errors.Is(outcome, ErrProgramSchedulePausedTimeout) {
			life.pauseExpired = true
		} else if life.outcome == nil {
			life.outcome = outcome
		}
	}
	select {
	case life.changed <- struct{}{}:
	default:
	}
}

// Stop admitting new work at the same instant the last reservation
// settles or a terminal failure is observed.
func (self *programScheduledRun) wait(ctx context.Context) error {
	life := &self.life
	for {
		ready, result := func() (bool, error) {
			life.stateLock.Lock()
			defer life.stateLock.Unlock()
			if life.closed || !life.started {
				return true, ErrProgramScheduleRefused
			}
			if life.outcome == nil {
				life.outcome = context.Cause(ctx)
			}
			if life.outcome == nil && life.pending > 0 {
				return false, nil
			}
			if life.outcome == nil && life.pauseExpired {
				life.outcome = ErrProgramSchedulePausedTimeout
			} else if life.outcome == nil && life.reviewFailed {
				life.outcome = ErrProgramScheduledStopped
			}
			life.closed = true
			return true, life.outcome
		}()
		if ready {
			return result
		}
		select {
		case <-ctx.Done():
		case <-life.changed:
		}
	}
}

// Stop all agents first so a parent waiting for a child cannot hold up
// shutdown. Close drops local workspaces and retains their journal cards.
func (self *programScheduledRun) close() {
	agents := func() []*harnessAgent {
		self.life.stateLock.Lock()
		defer self.life.stateLock.Unlock()
		self.life.closed = true
		return self.life.agents
	}()
	for _, agent := range agents {
		agent.lifeCancel()
	}
	for _, agent := range agents {
		agent.Close()
	}
}

// A scheduled occurrence's verified due time, or zero for an unscheduled
// run or a schedule with no window. The Harness applies first-pass grace,
// child deadlines and later-work withdrawal at its normal boundaries.
func (self *HarnessRun) ScheduledDeadline() time.Time {
	if self == nil || self.schedule == nil {
		return time.Time{}
	}
	return self.schedule.deadline
}

// Startup time counts against the signed window. Once work starts the
// Harness owns the deadline. Do not cancel a response in flight or an
// outstanding first-pass approval when the later-work deadline passes.
func (self *programScheduledRun) checkWindow(ctx context.Context) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if !self.deadline.IsZero() && !clockOrReal(self.clock).Now().Before(self.deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// A ProgramScheduler.Run callback for the local daemon. Host policy,
// including plan and login checks, may refuse before invoking this path.
// Returning waits for the whole occurrence, including pending decisions.
func (self *ProgramRun) StartScheduled(ctx context.Context, start *ProgramScheduledStart) error {
	origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	if self == nil {
		return ErrProgramScheduleRefused
	}
	if err := origin.begin(start, &self.settings); err != nil {
		return err
	}
	defer origin.close()
	if err := origin.checkWindow(ctx); err != nil {
		return err
	}
	if origin.templateScheduler != nil || start.Approval.Template != nil ||
		start.Version.Program != nil && start.Version.Program.Kind == ProgramKindTemplate {
		if origin.templateScheduler == nil {
			return ErrProgramScheduleRefused
		}
		return origin.templateScheduler.runTemplateChecks(ctx, start)
	}
	result, err := self.Start(ctx, &ProgramRunArgs{Program: origin.program, Confirmed: true})
	if err != nil {
		return err
	}
	if result == nil || result.Run != origin.root {
		return ErrProgramScheduleRefused
	}
	return origin.wait(ctx)
}
