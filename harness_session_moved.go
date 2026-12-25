//go:build !ios_extension && !sidecar_http

// A session that went on on another device of the person (DESIGN-COMPUTE 7.10, 24.7). Switch there takes the claim of the run that it goes on
// from, starts a run of its own, and then gives the claim up in its own name. So for the device that has the run:
//
//	held by another     somebody takes the session just now. The agent closes and nothing more is done here, but the run isn't over yet
//	                    either: a device that died before its own run stood gives it back, since its claim lapses
//	released by another the session went on there: this run is over
//
// A run that is over gets one last entry, which names that device, and leaves the register of open runs. An open turn ends with it, and
// nothing of it is sent again. Since a device's entries go up in one numbered chain, the entry also says that the vault has all that this
// device did in the run (harness_act_mark.go). A run that is closed while its claim can't be given up gets a last entry too, which names no
// device: its session is free once the claim lapses.
//
// A run that was open when the app ended learns first who has its session. Until this device could ask, it sends no prompt, calls no tool and
// takes up nothing by itself. That is stricter than for a run that was open when the network went: that one had the session.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

var (
	// The session went on on another device, so this run is over.
	ErrSessionMoved = errors.New("the session went on on another device")
	// The app was started again and couldn't ask yet who has the session. Nothing was sent.
	ErrSessionNotAsked = fmt.Errorf("%w: nothing was sent, since this device can't check yet whether the session went on elsewhere", ErrSessionClaimUnavailable)
)

// Names the device for the person. The text doesn't, since it can end up with a model.
type SessionMovedError struct {
	Device Id
}

// Says that the session moved.
func (self *SessionMovedError) Error() string {
	return ErrSessionMoved.Error()
}

// Matches ErrSessionMoved.
func (self *SessionMovedError) Unwrap() error {
	return ErrSessionMoved
}

// An error where claim says that the session went on on another device than this one.
func (self *sessionClaimVault) movedBy(claim *sessionClaim) error {
	if claim != nil && claim.Released && claim.Holder != self.device {
		return &SessionMovedError{Device: claim.Holder}
	}
	return nil
}

// Why the lease is lost to claim, which stands where its own was.
func (self *harnessSessionLease) lostTo(claim *sessionClaim) error {
	if err := self.vault.movedBy(claim); err != nil {
		return err
	}
	return &SessionClaimHeldError{Holder: claim.Holder}
}

// Keeps to whom the lease was lost, for the agent that closes.
func (self *harnessSessionLease) loseWithLock(cause error) {
	var moved *SessionMovedError
	var held *SessionClaimHeldError
	switch {
	case errors.As(cause, &moved):
		self.lostToId, self.isMoved = moved.Device, true
	case errors.As(cause, &held):
		self.lostToId = held.Holder
	}
}

// The device that the lease was lost to, zero for none, and whether the session went on there for good.
func (self *harnessSessionLease) loser() (deviceId Id, isMoved bool) {
	if self == nil {
		return Id{}, false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.lostToId, self.isMoved
}

// Why the lease is over.
func (self *harnessSessionLease) loss() error {
	switch deviceId, isMoved := self.loser(); {
	case deviceId == (Id{}):
		return ErrSessionClaimUnavailable
	case isMoved:
		return &SessionMovedError{Device: deviceId}
	default:
		return &SessionClaimHeldError{Holder: deviceId}
	}
}

// Whether this device can't know yet that it still has the session (the file header's last paragraph).
func (self *harnessSessionLease) isUnasked() bool {
	if self == nil || !self.resumes || !self.goesOn {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.version == 0
}

// Whether a claim that holder has is what this device's last process left when it ended without giving it up. Nobody relies on it any
// more: a run is resumed from the device's own register, which one process has at a time (daemon_lock_unix.go; an app is one process), and
// in this one no other lease has the run.
func (self *harnessSessionLease) isFromBefore(holder Id) bool {
	return self.resumes && holder == self.vault.device && !self.claims.hasOther(self)
}

// Whether another lease of this process has the same run, or asks for it or gives it up just now.
func (self *harnessSessionClaims) hasOther(lease *harnessSessionLease) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for other := range self.pending {
		if other != lease && other.runId == lease.runId {
			return true
		}
	}
	return false
}

// Waits until this device knows that it has the session. False once the session is lost or closed, or ctx ends.
func (self *harnessSessionLease) awaitAsked(ctx context.Context) bool {
	for {
		self.stateLock.Lock()
		changed, isUnasked := self.changed, self.version == 0
		self.stateLock.Unlock()
		if !isUnasked {
			return self.ctx.Err() == nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return false
		case <-self.ctx.Done():
			return false
		}
	}
}

// Starts what a reopened agent does by itself: at once where this device has the session, else once it knows that.
func (self *harnessAgent) onceSessionAsked(ctx context.Context, start func(ctx context.Context)) {
	if !self.lease.isUnasked() {
		start(ctx)
		return
	}
	isOpen := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.parkedWorkers.Add(1)
		return true
	}()
	if !isOpen {
		return
	}
	go func() {
		defer self.parkedWorkers.Done()
		if self.lease.awaitAsked(self.lifeCtx) {
			start(self.lifeCtx)
		}
	}()
}

// The last entry of a run whose session went on on deviceId, beside the node of parentKey.
func newHarnessMovedEntry(runId Id, agentId Id, deviceId Id, parentKey string, at time.Time) (*HarnessPiEntry, error) {
	return newHarnessActEntry(&harnessActMark{Run: runId, Agent: agentId, Act: NewId(), State: harnessActMoved, Device: &deviceId}, parentKey, at)
}

// Ends the run of an agent that closes: its session went on on deviceId.
func (self *harnessAgent) endMoved(deviceId Id) error {
	return self.journalEnd(&harnessActMark{State: harnessActMoved, Device: &deviceId})
}

// Writes the run's last entry, which mark is.
func (self *harnessAgent) journalEnd(mark *harnessActMark) error {
	mark.Run, mark.Agent, mark.Act = self.run.Id(), self.id, NewId()
	entry, err := newHarnessActEntry(mark, self.turnPoint().leaf, self.harness.clock.Now())
	if err != nil {
		return err
	}
	return self.appendJournalNode(context.Background(), entry, nil, false, "", nil)
}

// Ends a run that no agent has open, whose session went on on deviceId. The run stays registered where that fails.
func (self *Harness) endMoved(ctx context.Context, open *harnessOpenRun, deviceId Id) error {
	nodes, recorded, err := self.recordedRun(ctx, open.RunId)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessReopenUnread, err)
	}
	nodes = slices.DeleteFunc(slices.Clone(nodes), func(node *HarnessJournalNode) bool { return node == nil || node.Entry == nil })
	acts := &harnessOpenActs{}
	acts.restore(open.RunId, harnessWithoutContextEditCopies(nodes))
	if acts.movedTo == (Id{}) && len(nodes) != 0 {
		if err := self.journalMoved(ctx, open, deviceId, nodes, recorded); err != nil {
			return err
		}
	}
	return self.runOver(open.RunId)
}

// Takes a run that no agent has out of the registry. What its folder holds is then this device's to save (harness_kept.go).
func (self *Harness) runOver(runId Id) error {
	if err := self.openRuns.Remove(runId); err != nil {
		return err
	}
	self.kept.wake(self)
	return nil
}

// Writes the last entry of the run that nodes are.
func (self *Harness) journalMoved(ctx context.Context, open *harnessOpenRun, deviceId Id, nodes []*HarnessJournalNode, recorded *harnessRecordedRun) error {
	last := nodes[0]
	for _, node := range nodes {
		if !harnessIsActEntry(node.Entry) && last.recordSequence <= node.recordSequence {
			last = node
		}
	}
	defer self.forgetRun(open.RunId)
	if reopener, ok := self.journal.(harnessJournalReopener); ok {
		if err := reopener.Reopened(ctx, open.RunId, nodes); err != nil {
			return err
		}
	}
	if resumer, ok := self.journal.(harnessRunResumer); ok {
		resumer.resumed(open.RunId, open.AgentId, open.Model, nodes, recorded)
	}
	entry, err := newHarnessMovedEntry(open.RunId, open.AgentId, deviceId, last.Entry.Id(), self.clock.Now())
	if err != nil {
		return err
	}
	return self.journal.Journal(ctx, &HarnessJournalNode{RunId: open.RunId, AgentId: open.AgentId, Entry: entry, Tainted: last.Tainted, Marks: last.Marks})
}

// Follows a session that another device took from an agent of this Harness: once it went on there the run ends here, and once that device
// let it lapse the run is open again. Ends with the Harness.
func (self *Harness) followLost(runId Id) {
	if self.openRuns == nil || self.runReader == nil {
		return
	}
	self.beside(func(ctx context.Context) {
		for {
			select {
			case <-ctx.Done():
				return
			case <-ClockAfterAt(self.clock, self.clock.Now().Add(self.settings.SessionClaimAskAgainAfter)):
			}
			if self.reopenLost(ctx, runId) {
				return
			}
		}
	})
}

// Runs work beside the agents until it returns or the Harness closes, whose Close waits for it.
func (self *Harness) beside(work func(ctx context.Context)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return
	}
	self.followers.Go(func() { work(self.followCtx) })
}

// Whether there is nothing more to follow.
func (self *Harness) reopenLost(ctx context.Context, runId Id) bool {
	runs, err := self.openRuns.List()
	if err != nil {
		return false
	}
	i := slices.IndexFunc(runs, func(run *harnessOpenRun) bool { return run.RunId == runId })
	if i < 0 {
		return true
	}
	agent, err := self.reopenOnce(ctx, runs[i])
	if err != nil {
		// held still, or no answer that says who has it
		return !errors.Is(err, ErrSessionClaimHeld) && !errors.Is(err, ErrSessionClaimUnavailable)
	}
	if agent != nil {
		self.takeUntaken(ctx, agent)
	}
	return true
}

// The run's agent, reopened unless it is open. Nil too for a run whose session went on elsewhere, which ends here, and for one that is over.
func (self *Harness) reopenOnce(ctx context.Context, run *harnessOpenRun) (*harnessAgent, error) {
	self.reopenLock.Lock()
	defer self.reopenLock.Unlock()
	if _, open := self.agentOf(run.AgentId); open {
		return nil, nil
	}
	agent, err := self.reopen(ctx, run)
	var moved *SessionMovedError
	if errors.As(err, &moved) {
		return nil, self.endMoved(ctx, run, moved.Device)
	}
	if errors.Is(err, errHarnessRunErased) || errors.Is(err, errHarnessRunClosing) {
		// nothing will ever read back, or somebody closed it, so there is no run to go on
		return nil, self.runOver(run.RunId)
	}
	if err == nil && agent != nil {
		agent.followAway()
	}
	return agent, err
}

// Asks who has the session of a registered run that this start doesn't open, and reads none of its text for it. A session that went on
// elsewhere ends its run now, and one that is this device's is given up. Another device would ask the person about each act for as long as
// neither is said (harness_act_mark.go). An error leaves the run registered and says nothing about it: the caller asks again later.
func (self *Harness) settleSleeping(ctx context.Context, run *harnessOpenRun) error {
	self.reopenLock.Lock()
	defer self.reopenLock.Unlock()
	if _, open := self.agentOf(run.AgentId); open {
		return nil
	}
	if isFree, err := self.sessionClaims.isGivenUp(ctx, run.RunId); err != nil || isFree {
		return err
	}
	lease, err := self.sessionClaims.resume(ctx, run.RunId, false)
	var moved *SessionMovedError
	if errors.As(err, &moved) {
		return self.endMoved(ctx, run, moved.Device)
	}
	if err != nil {
		return err
	}
	self.askSent(lease)
	lease.release()
	return nil
}

// Whether nobody has the run's session, and this device had it last: one read, and nothing to do for a run that isn't opened.
func (self *harnessSessionClaims) isGivenUp(ctx context.Context, runId Id) (bool, error) {
	if self == nil {
		return true, nil
	}
	vault, err := self.openCurrent()
	if err != nil {
		return false, err
	}
	operation, cancel := context.WithCancel(ctx)
	defer cancel()
	stopWait := self.clock.AfterFunc(self.settings.SessionClaimTimeout, cancel)
	defer stopWait()
	claim, _, err := vault.read(operation, runId, self.settings)
	return err == nil && (claim == nil || claim.Released && claim.Holder == vault.device), err
}

// Delivers the messages that a reopened agent's runs have not taken.
func (self *Harness) takeUntaken(ctx context.Context, agent *harnessAgent) {
	if self.untaken == nil {
		return
	}
	agent.onceSessionAsked(ctx, func(ctx context.Context) {
		if err := self.untaken.Take(ctx, agent); err != nil {
			self.log.Warningf("[harness]a reopened agent's inbox was not read: %v", err)
		}
	})
}

// Asks for the claim of a run that was open on this device before. Refused where the session went on elsewhere.
func (self *harnessSessionClaims) resume(ctx context.Context, runId Id, isOwn bool) (*harnessSessionLease, error) {
	if self == nil {
		return nil, nil
	}
	if self.stopping() {
		return nil, ErrHarnessClosed
	}
	vault, err := self.openCurrent()
	if err != nil {
		return nil, err
	}
	return self.acquireLease(ctx, runId, vault, sessionClaimStart{goesOn: isOwn, resumes: true})
}
