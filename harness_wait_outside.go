//go:build !ios_extension && !sidecar_http

// The waits of Appendix K made away from the Harness's own loop (DESIGN-COMPUTE §34.5, R-PAR-6): in the attestation, the
// router, an egress, a calendar, a connection, the daemon's queues or a person's own command. Each names its row as a
// wait of the loop does, and goes through Harness.Wait.
//
//   - A wait of a run's work is that run's: the context names the call or the agent it serves, so its Harness emits the
//     wait, meters it and ends it at the run's own deadline.
//   - A wait that serves no run is kept by a Harness of its clock alone, which checks it against the register, bounds
//     it and runs its default. No run shows it, so what started it does: a command, a card, a list.
//   - A wait nothing sits in is held (HoldWait): a message in an inbox, a push in a queue, a card that waits for the
//     person. Its owner keeps the record, which says until when it waits and what happens then, and carries that out.
//     It holds no run, so it emits nothing and counts no time to one.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The Harness, run, agent and call whose work ctx does. A Harness of clock alone, and no ids, where it does no run's.
func harnessWaiterOf(ctx context.Context, clock Clock) (*Harness, *HarnessWait) {
	if call, ok := HarnessCallFromContext(ctx); ok && call.agent != nil && call.agent.harness != nil && call.agent.run != nil {
		return call.agent.harness, &HarnessWait{RunId: call.agent.run.Id(), AgentId: call.agent.id, CallId: call.ToolCallId()}
	}
	if native, ok := ctx.Value(harnessWorkContextKey{}).(*harnessWorkContext); ok && native.agent != nil && native.agent.harness != nil && native.agent.run != nil {
		return native.agent.harness, &HarnessWait{RunId: native.agent.run.Id(), AgentId: native.agent.id}
	}
	return &Harness{clock: clockOrReal(clock)}, &HarnessWait{}
}

// WaitRegistered is Harness.Wait for code that holds no agent: w is the run's whose call or agent ctx carries, else no
// run's, and its deadline is read on clock.
func WaitRegistered(ctx context.Context, clock Clock, w *HarnessWait, ready <-chan struct{}, atDeadline func() error) error {
	if w == nil {
		return ErrHarnessWaitInvalid
	}
	owner, waiter := harnessWaiterOf(ctx, clock)
	bound := *w
	bound.RunId, bound.AgentId, bound.CallId = waiter.RunId, waiter.AgentId, waiter.CallId
	bound.within = ctx.Value(harnessWaitedWorkKey{}) != nil
	if clock = clockOrReal(clock); !bound.Deadline.IsZero() && owner.clock != clock {
		// a part of the device with a clock of its own keeps the length of its wait on the run's
		bound.Deadline = owner.clock.Now().Add(bound.Deadline.Sub(clock.Now()))
	}
	return owner.Wait(ctx, &bound, ready, atDeadline)
}

// Marks the context of work a wait stands for.
type harnessWaitedWorkKey struct{}

// waitForWork does work as the wait w, for a request whose answer is the whole wait: work starts once the wait stands,
// and its context ends at w's deadline, at the run's, or with ctx. It answers what work answered: work the deadline cut
// answers its own error, which then is ErrHarnessWaitDeadline too, and an answer that came as the deadline passed
// stands. It returns only once work has, so nothing work used outlives the call, and nothing it answers may read by its
// context.
func waitForWork[T any](ctx context.Context, clock Clock, w *HarnessWait, work func(ctx context.Context) (T, error)) (T, error) {
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var answer T
	var workErr error
	var fault any
	started, returned := false, false
	done := make(chan struct{})
	bound := HarnessWait{}
	if w != nil {
		bound = *w
	}
	bound.begin = func() {
		started = true
		go func() {
			defer close(done)
			defer func() {
				if !returned {
					fault = recover()
				}
			}()
			answer, workErr = work(context.WithValue(workCtx, harnessWaitedWorkKey{}, true))
			returned = true
		}()
	}
	err := WaitRegistered(ctx, clock, &bound, done, nil)
	if !started {
		if ctx.Err() != nil && !errors.Is(err, ErrHarnessWaitInvalid) {
			// it had ended before the wait: work says so in its own words
			return work(workCtx)
		}
		return answer, err
	}
	cancel()
	<-done
	switch {
	case fault != nil:
		panic(fault)
	case !returned:
		return answer, fmt.Errorf("%w: its work never returned", ErrHarnessWaitInvalid)
	case workErr != nil && errors.Is(err, ErrHarnessWaitDeadline):
		return answer, &harnessCutWork{work: workErr, wait: err}
	}
	return answer, workErr
}

// The error of work its wait's deadline or its run's limit ended: said as work says it, and the wait's own besides.
type harnessCutWork struct {
	work error
	wait error
}

// What work said.
func (self *harnessCutWork) Error() string {
	return self.work.Error()
}

// Both errors.
func (self *harnessCutWork) Unwrap() []error {
	return []error{self.work, self.wait}
}

// Whether err is of a wait that ran to its own deadline, so what it waited on never answered in its time. The run's limit
// can end a wait far sooner, which is no failing of what it waited on.
func harnessWaitUnanswered(err error) bool {
	return errors.Is(err, ErrHarnessWaitDeadline) && !errors.Is(err, errHarnessWaitRunLimit)
}

// HoldWait answers the record of a wait nothing sits in, begun at started and checked against its row as Wait checks
// one. A row with a deadline needs it here too.
func HoldWait(w *HarnessWait, started time.Time) (*HarnessWaitRecord, error) {
	checked, err := harnessWaitChecked(w, false)
	if err != nil {
		return nil, err
	}
	if row := harnessWaitRegister[checked.Row]; checked.Deadline.IsZero() && !row.none && !row.eventDeadline() {
		return nil, fmt.Errorf("%w: %s requires a deadline", ErrHarnessWaitInvalid, checked.Row)
	}
	return &HarnessWaitRecord{Phase: HarnessWaitPhaseStart, Row: checked.Row, Cause: checked.Cause, On: checked.On,
		Holds: checked.Holds, Deadline: checked.Deadline, Default: checked.Default, RunId: checked.RunId,
		CallId: checked.CallId, Started: started}, nil
}

// heldWaitOn answers what w waits on, for the surface that tells the person of a wait it holds: "" where w is no wait of
// the register, so a surface never shows one nobody listed.
func heldWaitOn(w *HarnessWait, started time.Time) string {
	held, err := HoldWait(w, started)
	if err != nil {
		return ""
	}
	return held.On
}

// noteHeldWait holds a wait its owner tells of in its own answer, and writes it to this device's log by its row alone:
// what it waits on can name a person, a device or a page.
func (self *Sidecar) noteHeldWait(w *HarnessWait) {
	if self == nil {
		return
	}
	noteHeldWaitTo(self.log, self.clock, w)
}

// noteHeldWaitOf is noteHeldWait for a part of the device that serves a run's call and holds no Sidecar: the wait names
// the run whose work ctx does, and that run's Harness logs it. Outside of any run it is logged nowhere.
func noteHeldWaitOf(ctx context.Context, w *HarnessWait) {
	owner, waiter := harnessWaiterOf(ctx, nil)
	bound := *w
	bound.RunId, bound.AgentId, bound.CallId = waiter.RunId, waiter.AgentId, waiter.CallId
	noteHeldWaitTo(owner.log, owner.clock, &bound)
}

// See noteHeldWait. A nil log takes nothing.
func noteHeldWaitTo(log Logger, clock Clock, w *HarnessWait) {
	if log == nil {
		return
	}
	held, err := HoldWait(w, clockOrReal(clock).Now())
	switch {
	case err != nil:
		log.Warningf("[wait]a held wait is not its row's: %v", err)
	case log.V(1).Enabled():
		log.Infof("[wait]%s waits, of cause %s, at its deadline %q", held.Row, held.Cause, held.Default)
	}
}

// This device waits for its update: it approves nothing past the base whose feature its release lacks (§16.6).
func (self *Sidecar) noteUpgradeWait() {
	self.noteHeldWait(&HarnessWait{Row: "K-53", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "an update of this release"})
}

// A viewer's Ask for reach waits for its approvers (§26.7).
func (self *Sidecar) noteReachWait() {
	self.noteHeldWait(&HarnessWait{Row: "K-80", Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsCall, On: "an approver of the entry's reach"})
}

// The record's entries wait for the store (§34.12, RECORD.md section 18): nothing of a run waits with them.
func noteStoreWait(log Logger, clock Clock) {
	noteHeldWaitTo(log, clock, &HarnessWait{Row: "K-27", Cause: HarnessWaitStore, Holds: HarnessWaitHoldsCall, On: "the store"})
}

// What a redaction waits on while names, devices or enclaves that hold a copy, are away (§37.9, K-101): only its "done"
// waits, and the places already rewritten read redacted.
func redactionWaitOn(names string) string {
	return heldWaitOn(&HarnessWait{Row: "K-101", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: names}, time.Time{})
}

// Over answers whether the wait has reached its deadline at now. One with none never does.
func (self *HarnessWaitRecord) Over(now time.Time) bool {
	return !self.Deadline.IsZero() && !now.Before(self.Deadline)
}

// AwaitPerson reads the person's answer at a command's own terminal or screen (K-51), as long as they take: read answers
// it, and nothing else of the command goes on meanwhile. With no terminal a command refuses before it asks.
func AwaitPerson[T any](on string, read func() (T, error)) (T, error) {
	wait := &HarnessWait{Row: "K-51", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: on}
	return waitForWork(context.Background(), nil, wait, func(context.Context) (T, error) { return read() })
}

// AwaitRootLogin reads the person's confirmation of a root login (K-49), which holds the session it would open: until
// they give it, none opens.
func AwaitRootLogin[T any](read func() (T, error)) (T, error) {
	wait := &HarnessWait{Row: "K-49", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsSession, On: "your confirmation of a root login"}
	return waitForWork(context.Background(), nil, wait, func(context.Context) (T, error) { return read() })
}
