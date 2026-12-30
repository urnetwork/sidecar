//go:build !ios_extension && !sidecar_http

// A confirmed Finish belongs to the Harness, not to the call that confirmed it (DESIGN-COMPUTE §36.12). An app's call to
// its daemon ends after seconds, while the work's checks take minutes and the person's decision on another device can
// take hours (Appendix K's K-83). So the Harness carries the work, and the caller hears its end, or that it waits for
// an approval, from which it then goes on by itself.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// One confirmed Finish on its way.
type threadCarried struct {
	// closed once its callers have something to hear
	told chan struct{}
	once sync.Once
	// what they hear, read only after told
	err error
}

// Tells every caller err. The first word stands.
func (self *threadCarried) tell(err error) {
	self.once.Do(func() {
		self.err = err
		close(self.told)
	})
}

// The confirmed work a Harness carries. Its zero value is ready.
type threadCarries struct {
	log Logger

	stateLock sync.Mutex
	// by the digest of the sheet the person confirmed, so a second tap joins the first
	held   map[string]*threadCarried
	stops  map[*threadCarried]context.CancelFunc
	closed bool
	// ends when none is left
	running sync.WaitGroup
}

// Has the Harness do work, which the sheet of that digest confirmed, and answers its end. A caller that goes, or one
// told of an approval the work waits for, leaves the work going.
func (self *threadCarries) carry(ctx context.Context, digest string, work func(ctx context.Context, tell func(error)) error) error {
	carried, start, err := self.hold(ctx, digest)
	if err != nil {
		return err
	}
	if start != nil {
		go start(work)
	}
	select {
	case <-carried.told:
		return carried.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// The work of that digest on its way, or a new one with what starts it.
func (self *threadCarries) hold(ctx context.Context, digest string) (*threadCarried, func(func(context.Context, func(error)) error), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return nil, nil, ErrHarnessClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if carried := self.held[digest]; carried != nil {
		return carried, nil, nil
	}
	if self.held == nil {
		self.held, self.stops = map[string]*threadCarried{}, map[*threadCarried]context.CancelFunc{}
	}
	carried := &threadCarried{told: make(chan struct{})}
	workCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	self.held[digest], self.stops[carried] = carried, cancel
	self.running.Add(1)
	return carried, func(work func(context.Context, func(error)) error) {
		defer self.running.Done()
		defer func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.held, digest)
			delete(self.stops, carried)
			cancel()
		}()
		err := work(workCtx, carried.tell)
		if err != nil && workCtx.Err() != nil {
			// the Harness closed under the work, whose own checks then say that the thread changed
			err = fmt.Errorf("%w before the work was done: %w", ErrHarnessClosed, err)
		}
		select {
		case <-carried.told:
			// its callers have left; the thread's own row says how it stands
			if err != nil && self.log != nil {
				self.log.Warningf("[harness]a finish the person confirmed ended early: %v", err)
			}
		default:
			carried.tell(err)
		}
	}, nil
}

// Stops what is on its way and waits for its end. Work stopped here is open again for the next Harness.
func (self *threadCarries) close() {
	self.stateLock.Lock()
	self.closed = true
	for _, cancel := range self.stops {
		cancel()
	}
	self.stateLock.Unlock()
	self.running.Wait()
}

// Asks for the approval of action, and once the person approves it here or on another device runs it. tell hears the
// wait. A denial or the request's end refuses it.
func (self *threadWorkHost) authorize(ctx context.Context, action *SidecarAction, tell func(error)) error {
	changed := make(chan struct{}, 1)
	if self.approvals != nil {
		// subscribed before the first request, so no decision is missed
		remove := self.approvals.AddUpdateCallback(func(Id) {
			select {
			case changed <- struct{}{}:
			default:
			}
		})
		defer remove()
	}
	for {
		err := self.approve(ctx, action)
		pending := &ApprovalPendingError{}
		if !errors.As(err, &pending) || self.approvals == nil {
			return err
		}
		status, statusErr := self.approvals.Status(pending.ApprovalId)
		if statusErr != nil {
			return errors.Join(err, statusErr)
		}
		tell(err)
		wait := &HarnessWait{Row: "K-83", Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsCall, On: "your approval " + pending.ApprovalId.String(), Deadline: status.NotAfter}
		// no agent waits here, so the wait is no run's: a Harness of its clock alone keeps it
		if err := (&Harness{clock: self.clock}).Wait(ctx, wait, changed, func() error { return ErrHarnessApprovalRefused }); err != nil {
			return err
		}
	}
}
