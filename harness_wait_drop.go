//go:build !ios_extension && !sidecar_http

// The person's Drop of a waiting action (DESIGN-COMPUTE §36.7, §36.13, §34.6; T35, T37). The action waits on the device
// that runs its agent, and any of the person's devices may drop it:
//
//	on that    the call stops waiting, and what it asked for is taken back in the ledger (record_approval_withdraw.go)
//	on another that device signs the cancels itself and files them, by the person's own press alone, so that no approval
//	           given before the first device hears of the Drop lets the action run. It cancels only what the thread
//	           names and that agent of that run asked for, and nothing that another action waits on too
//	then       the first device reads the Drop with the vault's next sync, checks it against its own ledger, takes back
//	           what is still to take back, and writes into the thread what became of it: taken back, or started before
//	           the Drop came. Until then the thread says that it hasn't confirmed it
//	order      the ledger decides: a use reserved before the cancel stands, and nothing is reserved after it
//
// An action whose app ended before its request did stays in the review: the next start takes its call up again
// (harness_wait_reopen.go). Where nobody does, its thread closes once the request ends.
//
// Safe for concurrent use.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// What a decided action's thread says, and what one says whose Drop came to nothing.
const (
	harnessParkedSettled = "The request is no longer waiting."
	harnessParkedStarted = "The action had already started."
	harnessParkedTaken   = "Dropped. Its request was taken back."
)

// What became of a dropped action on the device that asked for it.
type harnessDropOutcome int

const (
	// it runs now, or its request doesn't read: its end, or the next look, says it
	harnessDropUnsettled harnessDropOutcome = iota
	// nothing runs it any more
	harnessDropTaken
	// it had started before
	harnessDropStarted
	// nothing waits here, and no request says how it ended
	harnessDropEnded
)

// Whether the person dropped the waiting action, and nothing since says what became of it.
func (self *Thread) actionDropped() bool {
	return self.Kind == ThreadKindWork && self.What == ThreadWhatParkedCall && self.State == ThreadStateDropped &&
		self.Close != nil && self.Close.By == ThreadCloserPerson && self.Close.Evidence == ThreadEvidenceDropped
}

// The device a waiting action waits on: its agent's, which filed the thread.
func (self *ThreadVersion) actionHolder() Id {
	if holder := self.Thread.Source.SidecarId; holder != nil {
		return *holder
	}
	return self.WriterSidecarId
}

// Whether a waiting action was dropped on another device than the one it waits on, which hasn't said yet what became of
// it.
func (self *ThreadVersion) dropUnconfirmed() bool {
	return self.Thread.actionDropped() && self.actionHolder() != self.WriterSidecarId
}

// Carries out the person's Drop of an action that waits on this device, and says in its thread what became of it where
// that isn't known yet. Nothing for any other thread.
func (self *harnessParkedCalls) dropThread(version *ThreadVersion) {
	if err := self.settleDrop(version); err != nil {
		self.harness.log.Warningf("[harness]what a dropped call asked for was not taken back: %v", err)
	}
}

// See dropThread. A thread of a tainted run counts as any: a Drop only takes away, and only what that agent of that run
// asked.
func (self *harnessParkedCalls) settleDrop(version *ThreadVersion) error {
	if self == nil || self.harness.threads == nil || !version.Thread.actionDropped() || version.Thread.Source.AgentId == nil ||
		version.Thread.Source.RunId == nil || version.actionHolder() != self.harness.threads.store.Writer() {
		return nil
	}
	outcome, err := self.takeBack(version.Thread)
	if err != nil || outcome == harnessDropUnsettled || outcome == harnessDropTaken && !version.dropUnconfirmed() {
		return err
	}
	store := self.harness.threads.store
	ctx, cancel := context.WithTimeout(context.Background(), store.Settings().EndCheckTimeout)
	defer cancel()
	_, err = store.Change(ctx, version.Thread.Id, RecordSourceObserved, func(thread *Thread) error {
		if !thread.actionDropped() {
			return nil
		}
		switch outcome {
		case harnessDropTaken:
			thread.Close.Evidence, thread.Close.Text = ThreadEvidenceTakenBack, harnessParkedTaken
		case harnessDropStarted:
			thread.State = ThreadStateFinished
			thread.Close = &ThreadClose{By: ThreadCloserEvidence, AtMillis: thread.Close.AtMillis, Evidence: ThreadEvidenceStarted, Text: harnessParkedStarted}
		default:
			thread.State = ThreadStateFinished
			thread.Close = &ThreadClose{By: ThreadCloserEvidence, AtMillis: thread.Close.AtMillis, Evidence: ThreadEvidenceSettled, Text: harnessParkedSettled}
		}
		return nil
	})
	return err
}

// Stops the dropped call where it still waits here, and takes back what it asked for: after a restart too, which ended
// the wait and not the request.
func (self *harnessParkedCalls) takeBack(thread *Thread) (harnessDropOutcome, error) {
	id, err := ParseId(thread.Where.Message)
	if err != nil {
		return harnessDropUnsettled, err
	}
	agentId, runId := *thread.Source.AgentId, *thread.Source.RunId
	held, withdrawn := self.withdraw(agentId, runId, id)
	if held != nil && !withdrawn {
		// it was decided, or runs now
		return harnessDropUnsettled, nil
	}
	approvals := self.harness.approvals
	asked := threadApprovalIds(thread.Where.ApprovalIds, held)
	if approvals != nil {
		errs := []error{}
		for _, approvalId := range asked {
			if self.waitsOn(agentId, approvalId) {
				// another call that does the same waits on it too, and it wasn't dropped
				continue
			}
			if err := approvals.Withdraw(runId, agentId, approvalId, true); err != nil {
				errs = append(errs, err)
			}
		}
		if err := errors.Join(errs...); err != nil {
			return harnessDropUnsettled, err
		}
	}
	if held != nil {
		if agent, ok := self.harness.agentOf(agentId); ok && agent.run != nil {
			agent.run.emitLeft(held)
		}
		return harnessDropTaken, nil
	}
	if approvals == nil || len(asked) == 0 {
		return harnessDropEnded, nil
	}
	outcome := harnessDropTaken
	for _, approvalId := range asked {
		status, err := approvals.Status(approvalId)
		switch {
		case errors.Is(err, ErrApprovalUnknown):
		case err != nil:
			return harnessDropUnsettled, err
		case status.UsedCount == 0:
		case status.Uses <= 1:
			return harnessDropStarted, nil
		default:
			// a request for several uses, one of which another call may have taken
			outcome = harnessDropEnded
		}
	}
	return outcome, nil
}

// Whether the person dropped entry's action on another device, whose cancel of its request came first: it then ends as
// a Drop here does, with no word to its agent.
func (self *harnessParkedCalls) droppedElsewhere(entry *harnessParkedCall) bool {
	self.stateLock.Lock()
	threadId := entry.threadId
	self.stateLock.Unlock()
	if threadId == (Id{}) || self.harness.threads == nil {
		return false
	}
	store := self.harness.threads.store
	ctx, cancel := context.WithTimeout(context.Background(), store.Settings().EndCheckTimeout)
	defer cancel()
	versions, _ := store.List(ctx)
	for _, version := range versions {
		if version.Thread.Id == threadId && version.Thread.actionDropped() {
			self.dropThread(version)
			break
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return entry.view.Outcome == HarnessParkedWithdrawn
}

// Carries out every Drop that another of the person's devices wrote for an action of this one, and confirms it; and
// closes the threads that nothing waits for any more. Answers when the next of those can end, the zero time for none.
func (self *harnessParkedCalls) settleThreads(ctx context.Context) (time.Time, error) {
	// what this device holds counts while the vault doesn't answer
	versions, err := self.harness.threads.store.List(ctx)
	errs := []error{err}
	next := time.Time{}
	for _, version := range versions {
		if version.dropUnconfirmed() {
			errs = append(errs, self.settleDrop(version))
			continue
		}
		ends, err := self.settleLeft(version)
		errs = append(errs, err)
		if !ends.IsZero() && (next.IsZero() || ends.Before(next)) {
			next = ends
		}
	}
	return next, errors.Join(errs...)
}

// Closes the thread of an action of this device whose agent or app ended while it waited, once its requests have ended
// too. Answers when they end where they haven't, the zero time for any other thread.
func (self *harnessParkedCalls) settleLeft(version *ThreadVersion) (time.Time, error) {
	thread := version.Thread
	if self.harness.approvals == nil || thread.Kind != ThreadKindWork || thread.What != ThreadWhatParkedCall || !thread.State.Counted() ||
		thread.Source.AgentId == nil || len(thread.Where.ApprovalIds) == 0 || version.actionHolder() != self.harness.threads.store.Writer() ||
		self.holds(*thread.Source.AgentId, thread.Where.Message) {
		return time.Time{}, nil
	}
	ends := time.Time{}
	for _, approvalId := range thread.Where.ApprovalIds {
		status, err := self.harness.approvals.Status(approvalId)
		if errors.Is(err, ErrApprovalUnknown) {
			continue
		}
		if err != nil {
			return time.Time{}, err
		}
		if (status.State == ApprovalStatusPending || status.State == ApprovalStatusApproved) && ends.Before(status.NotAfter) {
			ends = status.NotAfter
		}
	}
	if ends.IsZero() {
		self.closeThread(thread.Id, nil)
	}
	return ends, nil
}

// Whether the call of a thread's message is still held here, whatever became of it.
func (self *harnessParkedCalls) holds(agentId Id, message string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for id := range self.agents[agentId] {
		if id.String() == message {
			return true
		}
	}
	return false
}

// Settles the Drops of other devices each time heard says that one may have come, and what an ended app left waiting
// once its request ends; again later where that failed; until ctx ends.
func (self *harnessThreads) followDrops(ctx context.Context, heard <-chan struct{}) {
	var again <-chan struct{}
	stop := func() bool { return false }
	defer func() { stop() }()
	for {
		select {
		case <-ctx.Done():
			return
		case <-heard:
		case <-again:
		}
		stop()
		again = nil
		settling, cancel := context.WithTimeout(ctx, self.store.Settings().EndCheckTimeout)
		next, err := self.harness.parked.settleThreads(settling)
		cancel()
		if err != nil && ctx.Err() == nil {
			self.harness.log.Warningf("[harness]the threads of waiting actions could not be settled yet: %v", err)
		}
		if err != nil || !next.IsZero() {
			// never sooner than this, so that a request that ends just now is read once and not in a loop
			wait := self.store.Settings().FolderInterval
			if err == nil {
				wait = max(wait, next.Sub(self.harness.clock.Now()))
			}
			later := make(chan struct{})
			stop = self.harness.clock.AfterFunc(wait, func() { close(later) })
			again = later
		}
	}
}

// The cancels that a Drop pressed here files for an action that waits on another of the person's devices, checked and
// signed, with nothing filed yet. Nil where it waits here, or asked for nothing that is its alone.
func (self *Harness) dropCancels(ctx context.Context, decision *threadDecision) (func(ctx context.Context) error, error) {
	version := decision.version
	if version == nil || self.approvals == nil {
		return nil, nil
	}
	thread := version.Thread
	holder := version.actionHolder()
	if thread.Kind != ThreadKindWork || thread.What != ThreadWhatParkedCall || thread.Source.RunId == nil || thread.Source.AgentId == nil ||
		holder == decision.store.Writer() {
		return nil, nil
	}
	versions, err := decision.store.List(ctx)
	if err != nil {
		return nil, err
	}
	asked := slices.DeleteFunc(slices.Clone(thread.Where.ApprovalIds), func(approvalId Id) bool {
		// another action that does the same waits on it too, and it wasn't dropped
		return slices.ContainsFunc(versions, func(other *ThreadVersion) bool {
			return other.Thread.Id != thread.Id && other.Thread.State.Counted() && slices.Contains(other.Thread.Where.ApprovalIds, approvalId)
		})
	})
	if len(asked) == 0 {
		return nil, nil
	}
	return self.approvals.CancelAsked(ctx, &ApprovalAsked{SidecarId: holder, RunId: *thread.Source.RunId, AgentId: *thread.Source.AgentId, ApprovalIds: asked},
		SidecarActConfirmed)
}

// Files the cancels of a Drop that is written. Where that fails the action may still run, so it is open again and the
// person presses once more.
func (self *threadDecision) fileDropCancels(ctx context.Context, dropped *ThreadVersion, file func(ctx context.Context) error) error {
	err := file(ctx)
	if err == nil {
		return nil
	}
	_, openErr := self.store.changeReviewed(context.WithoutCancel(ctx), dropped.Thread.Id, &dropped.EntryId, RecordSourceApprover, func(thread *Thread) error {
		thread.State, thread.Close, thread.Next = ThreadStateOpen, nil, self.version.Thread.Next
		return nil
	})
	return errors.Join(err, openErr)
}
