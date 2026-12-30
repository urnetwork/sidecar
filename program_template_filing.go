//go:build !ios_extension && !sidecar_http

// The member's side of a first run that starts by itself (DESIGN-COMPUTE §41.7, §41.29). The device that asked for a
// template's approval waits for the answer and then files the approved schedule, as the person's second press would. It
// decides nothing: only the exact action the person approved is spent, once, and anything that changed since leaves the
// approval unused for the person to look at again. So does a schedule they turned off or narrowed: no approval of an
// update turns it on by itself, and their own press does. One that paused only because no approval covered its program
// goes on with that approval.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"
)

// The template approvals this device waits on. Safe for concurrent use.
type programTemplateFilings struct {
	device   *Sidecar
	standing *ProgramStanding
	// Signaled for each new request and each change of one.
	changes chan struct{}

	stateLock sync.Mutex
	cancel    context.CancelFunc
	closed    bool
}

// The filings of one component. Nothing runs until follow.
func newProgramTemplateFilings(device *Sidecar, standing *ProgramStanding) *programTemplateFilings {
	return &programTemplateFilings{device: device, standing: standing, changes: make(chan struct{}, 1)}
}

// Has the waiting requests looked at now, by the one goroutine that waits for them. Safe on nil.
func (self *programTemplateFilings) follow() {
	if self == nil {
		return
	}
	self.signal()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	self.cancel = cancel
	go self.run(ctx)
}

// Marks a change without waiting for its reader.
func (self *programTemplateFilings) signal() {
	select {
	case self.changes <- struct{}{}:
	default:
	}
}

// Ends the wait. A request still open is found again when the device next starts.
func (self *programTemplateFilings) close() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	if self.cancel != nil {
		self.cancel()
	}
}

// Files each request as it is approved, until none is left waiting. A decision is heard of through the inbox, and asked
// for again at the settings' interval.
func (self *programTemplateFilings) run(ctx context.Context) {
	gate, err := self.device.ApprovalGate()
	if err == nil {
		remove := gate.Inbox().AddUpdateCallback(func(Id) { self.signal() })
		defer remove()
	}
	interval := self.standing.program.ScheduleReadRetryInterval
	clock := self.device.settings.programScheduleClock()
	for waiting, ended := false, false; !ended; {
		var again <-chan time.Time
		if waiting && 0 < interval {
			again = clock.After(interval)
		}
		select {
		case <-ctx.Done():
		case <-self.changes:
		case <-again:
		}
		waiting = err == nil && self.pass(ctx, gate)
		ended = func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if err == nil && !self.closed && (waiting || 0 < len(self.changes)) {
				return false
			}
			self.cancel()
			self.cancel = nil
			return true
		}()
	}
}

// Looks at every open request once, and answers whether one still waits for its decision or its filing.
func (self *programTemplateFilings) pass(ctx context.Context, gate *ApprovalGate) bool {
	waiting := false
	for _, request := range gate.Inbox().filedRequests(SidecarActionProgramSchedule, nil, nil) {
		approval, err := ParseProgramScheduleAction(request.Action.Bytes, &self.standing.actions)
		if err != nil || approval.Template == nil || approval.Template.DraftChange || ctx.Err() != nil {
			continue
		}
		status, err := self.device.ApprovalStatus(ctx, request.ApprovalId())
		if err != nil {
			waiting = true
			continue
		}
		switch status.State {
		case ApprovalStatusPending:
			waiting = true
		case ApprovalStatusApproved, ApprovalStatusUncertain:
			err := self.standing.fileApproved(ctx, request.ApprovalId(), request.Action.Bytes, approval)
			switch {
			case err == nil:
			case errors.Is(err, ErrProgramStandingNotCovered), errors.Is(err, ErrProgramStandingInvalid), errors.Is(err, ErrProgramNotFound), errors.Is(err, ErrProgramVersionConflict):
				// what was approved is no longer what the program asks for, which waiting doesn't change
			default:
				if log := self.device.log.V(1); log.Enabled() {
					log.Infof("[programs]an approved template is not scheduled yet: %s", err)
				}
				waiting = true
			}
		}
	}
	return waiting
}

// Files the schedule an approval of this device's covers, where a fresh review still asks for exactly that action.
func (self *ProgramStanding) fileApproved(ctx context.Context, approvalId Id, canonical []byte, approval *ProgramStandingApproval) error {
	request, err := approval.standingRequest()
	if err != nil {
		return err
	}
	review, err := self.Review(ctx, request)
	if err != nil {
		return err
	}
	if !bytes.Equal(review.Action.Bytes, canonical) {
		return ErrProgramStandingNotCovered
	}
	schedules, err := self.scheduleView(ctx)
	if err != nil {
		return err
	}
	if schedules.history.heads[approval.Schedule.ScheduleId].withdrawn() {
		return ErrProgramStandingNotCovered
	}
	review.pending, review.unattended = approvalId, true
	_, err = self.File(ctx, review)
	return err
}
