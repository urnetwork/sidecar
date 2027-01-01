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
// takes up nothing by itself. That is stricter than for a run that was open when the network went: that one had the session. A run that the
// store was told nothing of has nobody to ask about, and goes on (harness_untold.go).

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
	if refused := self.lateCard().refusal(); refused != nil {
		return refused
	}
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
	return self.isUnaskedWithLock()
}

// Whether no store has said yet who has the session. A read-only one that has no claim of it yet has said that nobody does.
func (self *harnessSessionLease) isUnaskedWithLock() bool {
	return self.version == 0 && !self.away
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
		changed, isUnasked := self.changed, self.isUnaskedWithLock()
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
func newHarnessMovedEntry(id string, runId Id, agentId Id, deviceId Id, parentKey string, at time.Time) (*HarnessPiEntry, error) {
	return newHarnessActEntry(id, &harnessActMark{Run: runId, Agent: agentId, Act: NewId(), State: harnessActMoved, Device: &deviceId}, parentKey, at)
}

// Ends the run of an agent that closes: its session went on on deviceId.
func (self *harnessAgent) endMoved(deviceId Id) error {
	return self.journalEnd(&harnessActMark{State: harnessActMoved, Device: &deviceId})
}

// Writes the run's last entry, which mark is.
func (self *harnessAgent) journalEnd(mark *harnessActMark) error {
	mark.Run, mark.Agent, mark.Act = self.run.Id(), self.id, NewId()
	entry, err := newHarnessActEntry(self.entryIds.next(), mark, self.turnPoint().leaf, self.harness.clock.Now())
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
		if !harnessIsMarkEntry(node.Entry) && last.recordSequence <= node.recordSequence {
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
	var entryIds harnessEntryIds
	entryIds.restore(nodes)
	entry, err := newHarnessMovedEntry(entryIds.next(), open.RunId, open.AgentId, deviceId, last.Entry.Id(), self.clock.Now())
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
	self.noteFollowed(runId, 1)
	self.beside(func(ctx context.Context) {
		defer self.runWaitsNoMore(runId)
		defer self.noteFollowed(runId, -1)
		unread := 0
		for {
			wait := self.settings.SessionClaimAskAgainAfter
			if 0 < unread {
				// less and less often: a run whose nodes never read back costs a read of them each time
				wait = min(wait<<min(unread-1, 10), max(wait, harnessReopenAgainMax))
			}
			if self.sessionClaims != nil {
				if left := self.sessionClaims.waitsLeft(runId); 0 < left {
					// asked again as the claim lapses at the latest, by what this device last saw of it
					wait = min(wait, left)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ClockAfterAt(self.clock, self.clock.Now().Add(wait)):
			}
			err := self.reopenLost(ctx, runId)
			if !harnessReopensLater(err) {
				return
			}
			if harnessClaimWaits(err) || errors.Is(err, errHarnessParentNotOpen) || harnessReadSilent(err) {
				// nothing of the run was read
				unread = 0
			} else {
				unread += 1
			}
		}
	})
}

// Counts change more followers of the run.
func (self *Harness) noteFollowed(runId Id, change int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.followedRuns[runId] += change; self.followedRuns[runId] == 0 {
		delete(self.followedRuns, runId)
	}
}

// Whether run is a launched child's whose parent has a run that isn't open yet and is followed. A child that opens before its parent
// stays without one: what it spends would count against no budget of the parent's, and the parent would hear nothing of it.
func (self *Harness) opensAfterParent(run *harnessOpenRun) bool {
	if run.Parent == nil {
		return false
	}
	runs, err := self.openRuns.List()
	if err != nil {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.agents[*run.Parent] == nil && slices.ContainsFunc(runs, func(other *harnessOpenRun) bool {
		return other.AgentId == *run.Parent && 0 < self.followedRuns[other.RunId]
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

// The longest wait until a run whose nodes didn't read back is read again.
const harnessReopenAgainMax = 10 * time.Minute

// Whether err leaves a run to be reopened later: its claim is held or can't be asked for, its parent's run is itself reopened later, or
// its nodes, or the model that it runs on, can't be read now, as by a device that starts before its network is there. A store that refuses
// to give the nodes has answered, so that run waits for the next start.
func harnessReopensLater(err error) bool {
	if err == nil || errors.Is(err, errHarnessRunPartGone) || errors.Is(err, ErrHarnessClosed) {
		return false
	}
	if harnessClaimWaits(err) || errors.Is(err, errHarnessParentNotOpen) || StoreUnanswered(err) || evsReadOvertaken(err) {
		return true
	}
	_, isRefused := EvsErrorOf(err)
	return errors.Is(err, ErrHarnessReopenUnread) && !isRefused
}

// Whether err is a claim that another device or a store that is away holds up, which no number of tries ends.
func harnessClaimWaits(err error) bool {
	return errors.Is(err, ErrSessionClaimHeld) || errors.Is(err, ErrSessionClaimUnavailable)
}

// Whether err is a read that got no answer, which costs little and says nothing of the run.
func harnessReadSilent(err error) bool {
	return errors.Is(err, errStoreLate) || storeDidNotAnswer(err)
}

// Nil once there is nothing more to follow.
func (self *Harness) reopenLost(ctx context.Context, runId Id) error {
	runs, err := self.openRuns.List()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessReopenUnread, err)
	}
	i := slices.IndexFunc(runs, func(run *harnessOpenRun) bool { return run.RunId == runId })
	if i < 0 {
		return nil
	}
	agent, err := self.reopenOnce(ctx, runs[i])
	if agent != nil {
		self.takeUntaken(ctx, agent)
	}
	return err
}

// The open agent of the registered name, or nil. A program's runs share its name: the one at work answers to it, else
// the one that began last.
func (self *Harness) agentNamed(name string) HarnessAgent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var named *harnessAgent
	atWork := false
	for _, agent := range self.agents {
		if agent.cardName() != name || agent.isClosed() {
			continue
		}
		running := agent.Running()
		if named == nil || running && !atWork || running == atWork && named.Run().Id().Less(agent.Run().Id()) {
			named, atWork = agent, running
		}
	}
	if named == nil {
		return nil
	}
	return named
}

// The agent of that name whose run is open on this device: this Harness has it, or its start hasn't come to it yet. Without this a
// person who returns to their session right after a start would get a new one of its name that knows nothing of it. An error where the
// run can't be reopened now, nil where there is none of the name.
func (self *Harness) namedOpenAgent(ctx context.Context, name string) (HarnessAgent, error) {
	if agent := self.agentNamed(name); agent != nil || self.openRuns == nil || self.runReader == nil {
		return agent, nil
	}
	if harnessLegHosted() {
		select {
		case <-self.hostSet:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	runs, err := self.openRuns.List()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessReopenUnread, err)
	}
	var named *harnessOpenRun
	for _, run := range runs {
		if run.Name == name && run.Parent == nil && (named == nil || named.RunId.Less(run.RunId)) {
			named = run
		}
	}
	if named == nil {
		return nil, nil
	}
	agent, err := self.reopenOnce(ctx, named)
	if err != nil && !errors.Is(err, errHarnessRunPartGone) {
		return nil, err
	}
	if agent != nil {
		self.takeUntaken(ctx, agent)
	}
	return self.agentNamed(name), nil
}

// The run's agent, reopened unless it is open. Nil too for a run whose session went on elsewhere, which ends here, and for one that is over.
func (self *Harness) reopenOnce(ctx context.Context, run *harnessOpenRun) (reopened *harnessAgent, err error) {
	self.reopenLock.Lock()
	defer self.reopenLock.Unlock()
	defer func() {
		if !harnessReopensLater(err) {
			self.runWaitsNoMore(run.RunId)
		}
	}()
	if _, open := self.agentOf(run.AgentId); open {
		return nil, nil
	}
	if self.opensAfterParent(run) {
		return nil, errHarnessParentNotOpen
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

// Delivers the messages that a reopened agent's runs have not taken.
func (self *Harness) takeUntaken(ctx context.Context, agent *harnessAgent) {
	if self.untaken == nil || agent.run.awaitsCard() {
		// messages are addressed to a card, whose writing comes back here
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
