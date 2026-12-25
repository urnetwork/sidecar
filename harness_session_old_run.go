//go:build !ios_extension && !sidecar_http

// The end of a run whose device was away when its session went on here (DESIGN-COMPUTE 7.10, 24.7). While that device is away nobody knows
// what it did last in the run, so every outward act here goes to the person (harness_act_mark.go). Once it is back its entries reach the
// vault in the order in which it wrote them, and the last of them says that it is done with the run (harness_session_moved.go). This session
// reads on there until then, and from that moment knows what the device did after the point where this session left the run:
//
//	done            the same act, to the byte, is not done again when it is asked for: the call is told that it was already done. Another act of
//	                its kind goes to the person once, since an agent that asks again words it anew
//	may be done     as every open act: the person decides
//	nothing         standing grants, schedules and automatic decisions count again
//
// The children that the device had in the session may have acted meanwhile too. Their runs are read the same way, each from the point where
// this session left the old one, once that one is over: a run ends after its children. A child that this session names already is followed by
// itself instead, by its own record and claim (readChildActs).
//
// A device that is revoked may never say that it is done. What the vault has of its run by then is read, and it can do nothing more.
//
// A request that waits for the person meanwhile is judged again at once.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Another device of the person did this same act before the session went on here. It isn't done again.
var ErrSessionActDone = errors.New("already done: another device of the person did exactly this before the session went on here, so it was not done again")

// What a child did can't be read now, so nothing about it is settled.
var errHarnessChildUnread = errors.New("the child's record can't be read now")

// Names the device for the person. The text doesn't, since a model reads it.
type SessionActDoneError struct {
	Device Id
	Began  time.Time
}

// Says that the act was already done.
func (self *SessionActDoneError) Error() string {
	return ErrSessionActDone.Error()
}

// Matches ErrSessionActDone.
func (self *SessionActDoneError) Unwrap() error {
	return ErrSessionActDone
}

// Reads on in a run of the vault: gives take the nodes after the writer's seq after, in the run's order, and answers the seq of the last.
type harnessRunFollower interface {
	readAfter(ctx context.Context, runId Id, after uint64, take func(node *HarnessJournalNode)) (uint64, error)
}

var _ harnessRunFollower = (*harnessSidecarRunReader)(nil)

// Reads the run's nodes after a position from the sidecar's record and returns where to read on from.
func (self *harnessSidecarRunReader) readAfter(ctx context.Context, runId Id, after uint64, take func(node *HarnessJournalNode)) (uint64, error) {
	record, err := self.sidecar.Record()
	if err != nil {
		return after, err
	}
	return record.SessionReader().readAfter(ctx, runId, after, take)
}

// Reads as a page is read and checked (session_page.go), with no more than one in memory. A node that doesn't check, or whose text can't be
// had, comes without an entry, and one that was erased is left out.
func (self *SessionReader) readAfter(ctx context.Context, runId Id, after uint64, take func(node *HarnessJournalNode)) (uint64, error) {
	logId, err := self.VaultId()
	if err != nil {
		return after, err
	}
	if err := self.record.reader.Sync(ctx, logId); err != nil {
		return after, err
	}
	settings := self.record.sessionSettings()
	auth, ownId := self.record.reader.authNow(), self.record.writer.sidecarId
	for {
		read, err := self.newPageRead(ctx, runId, false, false)
		if err != nil {
			return after, err
		}
		refs, err := read.window(&SessionPagePosition{Seq: after}, false, true, settings.PageNodeCount)
		if err != nil || len(refs) == 0 {
			return after, err
		}
		takenCount, byteCount := 0, 0
		for takenCount < len(refs) && byteCount < settings.PageByteCount {
			if err := read.resolve(ctx, refs[takenCount]); err != nil {
				return after, err
			}
			byteCount += len(refs[takenCount].entry.Body)
			takenCount += 1
		}
		refs = refs[:takenCount]
		page := &SessionPage{RunId: runId}
		if err := read.fill(ctx, page, refs, slices.Clone(refs)); err != nil {
			return after, err
		}
		for i, node := range page.Nodes {
			header := refs[i].entry.Header.Header
			isTrusted := RecordSource(header.GetSource()) == RecordSourceObserved &&
				!recordWriterTaggedOther(auth, ownId, recordIdOf(header.GetWriterSidecarId()))
			switch {
			case node.Invalid != "" || node.Item == nil && !node.State.KeyGone():
				take(&HarnessJournalNode{RunId: runId, untrustedAccounting: true})
			case node.Item != nil:
				if entry := sessionContinueEntryOf(node.Item); entry != nil {
					take(&HarnessJournalNode{RunId: runId, Entry: entry, untrustedAccounting: !isTrusted})
				}
			}
			after = node.Seq
		}
	}
}

// What is known so far of the run that away stands for.
type harnessOldRun struct {
	runId Id
	after uint64
	// its open acts, those that this session took over among them, whose ids are taken
	open  *harnessOpenActs
	taken map[Id]bool
	// those that ended with a result
	done []*harnessOpenAct
	// what its marks are about, and whether a node of it can't be read
	markedIds map[Id]bool
	isUnread  bool
}

// Starts what is known of an old run from the open acts this run took over from it.
func (self *harnessAgent) oldRunOf(away *harnessOpenAct) *harnessOldRun {
	old := &harnessOldRun{runId: away.runId, after: away.after, open: &harnessOpenActs{}, taken: map[Id]bool{}, markedIds: map[Id]bool{}}
	for _, act := range self.run.openActs.all() {
		if act.runId == away.runId && !act.isAway() && !act.isDone() {
			own := *act
			own.runId = Id{}
			old.open.acts = append(old.open.acts, &own)
			old.taken[own.id] = true
		}
	}
	old.open.heard = func(act *harnessOpenAct, evidence protocol.ApprovalEarlierEvidence) {
		if act.isAway() || act.isChild {
			return
		}
		ended := *act
		ended.evidence = evidence
		old.done = append(old.done, &ended)
	}
	return old
}

// Reads on in the run. True once it is over.
func (self *harnessOldRun) readOn(ctx context.Context, reader harnessRunFollower) (bool, error) {
	after, err := reader.readAfter(ctx, self.runId, self.after, func(node *HarnessJournalNode) {
		mark := &harnessActMark{}
		switch {
		case node.Entry == nil:
			self.isUnread = true
		case harnessIsActEntry(node.Entry) && json.Unmarshal(node.Entry.Field("data"), mark) == nil:
			self.markedIds[mark.Act] = true
		}
		self.open.take(self.runId, node)
	})
	self.after = after
	return err == nil && self.open.over(), err
}

// The acts that it leaves to this session: its own, not those that it had taken over itself, which this session took over too, and not one
// that the person has decided on here meanwhile, which isn't in open any more.
func (self *harnessOldRun) left(deviceId Id, open *harnessOpenActs) []*harnessOpenAct {
	acts := []*harnessOpenAct{}
	for _, act := range append(self.open.all(), self.done...) {
		if act.runId == (Id{}) && !open.isSettled(act.id) && (!self.taken[act.id] || open.has(act.id)) {
			left := *act
			left.runId, left.deviceId = self.runId, cmp.Or(act.deviceId, deviceId)
			acts = append(acts, &left)
		}
	}
	return acts
}

// The children that a run's device had, as the run's record names them.
func harnessChildrenOf(ctx context.Context, reader harnessRunFollower, runId Id) ([]Id, error) {
	runIds := []Id{}
	_, err := reader.readAfter(ctx, runId, 0, func(node *HarnessJournalNode) {
		if node.Entry == nil || !harnessIsActEntry(node.Entry) {
			return
		}
		mark := &harnessActMark{}
		if json.Unmarshal(node.Entry.Field("data"), mark) == nil && mark.Run == runId && mark.State == harnessActChild && !slices.Contains(runIds, mark.Act) {
			runIds = append(runIds, mark.Act)
		}
	})
	return runIds, err
}

// What the children of an old run that is over leave to this session. An act that ended after this session went on gets a mark of its own.
// One that is open is known by its child, which this session's record names.
func (self *harnessAgent) childrenLeft(ctx context.Context, reader harnessRunFollower, away *harnessOpenAct, old *harnessOldRun, childRunIds []Id) ([]*harnessOpenAct, error) {
	acts := []*harnessOpenAct{}
	for _, childRunId := range childRunIds {
		child := self.oldRunOf(&harnessOpenAct{runId: childRunId, after: away.after})
		if _, err := child.readOn(ctx, reader); err != nil {
			return nil, err
		}
		isNamed := false
		if old.markedIds[childRunId] && len(child.markedIds) == 0 && !child.isUnread {
			// a child is named before its first act, so something of this one's record isn't here
			isNamed = true
			acts = append(acts, &harnessOpenAct{id: childRunId, isChild: true, runId: away.runId, deviceId: away.deviceId, began: self.harness.clock.Now(),
				evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT})
		}
		for _, act := range child.left(away.deviceId, &self.run.openActs) {
			if !slices.ContainsFunc(child.done, func(done *harnessOpenAct) bool { return done.id == act.id }) {
				act.childRunId = childRunId
				if !isNamed {
					isNamed = true
					acts = append(acts, &harnessOpenAct{id: childRunId, isChild: true, runId: away.runId, deviceId: away.deviceId, began: act.began,
						evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT})
				}
			}
			acts = append(acts, act)
		}
	}
	return acts, nil
}

// The runs whose devices were away when this session went on here. A child of theirs is asked about by its own claim.
func (self *harnessAgent) awayRuns() []*harnessOpenAct {
	return slices.DeleteFunc(self.run.openActs.awayActs(), func(act *harnessOpenAct) bool { return act.isChild || !act.isAway() })
}

// Follows the runs whose devices were away when this session went on here, until nothing about them is unknown or the agent closes.
func (self *harnessAgent) followAway() {
	reader, _ := self.harness.runReader.(harnessRunFollower)
	isOpen := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || len(self.awayRuns()) == 0 {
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
		ctx := self.lifeCtx
		olds := map[Id]*harnessOldRun{}
		for {
			aways := self.awayRuns()
			if len(aways) == 0 {
				return
			}
			for _, away := range aways {
				if olds[away.id] == nil {
					olds[away.id] = self.oldRunOf(away)
				}
				if err := self.lookAtAway(ctx, reader, away, olds[away.id]); err != nil && ctx.Err() == nil {
					self.harness.log.Infof("[harness]the end of a run on another device could not be read: %v", err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ClockAfterAt(self.harness.clock, self.harness.clock.Now().Add(self.harness.settings.SessionClaimRenewAfter)):
			}
		}
	}()
}

// Ends the question about a device that was away where it was revoked, or where its run is over.
func (self *harnessAgent) lookAtAway(ctx context.Context, reader harnessRunFollower, away *harnessOpenAct, old *harnessOldRun) error {
	// first: what it did before that is in the vault by now, or stays unknown
	isRevoked := self.run.lease.isRevoked(away.deviceId)
	if reader == nil || away.runId == (Id{}) {
		if isRevoked {
			return self.settleActs(ctx, away.id)
		}
		return nil
	}
	isOver, err := old.readOn(ctx, reader)
	if err != nil || !isOver && !isRevoked {
		return err
	}
	childRunIds, err := harnessChildrenOf(ctx, reader, away.runId)
	if err != nil {
		return err
	}
	childRunIds = slices.DeleteFunc(childRunIds, func(childRunId Id) bool {
		return self.run.openActs.has(childRunId) || self.run.openActs.isSettled(childRunId)
	})
	acts, err := self.childrenLeft(ctx, reader, away, old, childRunIds)
	if err != nil {
		return err
	}
	// a child is among them where it left something
	acts = append(acts, slices.DeleteFunc(old.left(away.deviceId, &self.run.openActs), func(act *harnessOpenAct) bool { return act.isChild })...)
	if err := self.carryActs(ctx, acts); err != nil {
		return err
	}
	ended := []Id{}
	for _, act := range self.run.openActs.all() {
		isOfRun := act.runId == away.runId || slices.Contains(childRunIds, act.runId)
		if act.isAway() || act.isChild || act.childRunId != (Id{}) || !isOfRun {
			// a child that this run names says itself what it left open
			continue
		}
		if !slices.ContainsFunc(acts, func(left *harnessOpenAct) bool { return left.id == act.id }) {
			ended = append(ended, act.id)
		}
	}
	// the question itself last: until then a restart reads the run again
	return self.settleActs(ctx, append(ended, away.id)...)
}

// Ends the question about open, a device that was away and is revoked by now, or a child of its, in each run of the session tree that asks it.
// An error leaves it to the person.
func (self *harnessAgent) endAway(ctx context.Context, open *harnessOpenAct) error {
	reader, _ := self.harness.runReader.(harnessRunFollower)
	for _, agent := range self.sessionAgents() {
		if !agent.run.openActs.isAway(open.id) {
			continue
		}
		var err error
		if open.isChild {
			// first: a device may have written something and been revoked since the last look, and what is stopped here is asked about no more
			self.harness.readChildActs(ctx, agent.run, open, self.harness.sending(ctx))
			if agent.run.openActs.isUnread(open.id) {
				return errHarnessChildUnread
			}
			err = agent.stopAskingAway(ctx, open)
		} else {
			err = agent.lookAtAway(ctx, reader, open, agent.oldRunOf(open))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Settles the acts in whichever runs of the session tree have them, and lets every request of it that waits be judged again.
func (self *harnessAgent) settleActs(ctx context.Context, ids ...Id) error {
	agents := self.sessionAgents()
	defer func() {
		for _, agent := range agents {
			agent.run.openActs.judged()
		}
	}()
	for _, id := range ids {
		for _, agent := range agents {
			if !agent.run.openActs.has(id) {
				continue
			}
			step := &harnessActStep{run: agent.run, agent: agent}
			if _, err := step.write(ctx, &harnessActMark{Act: id, State: harnessActSettled}); err != nil {
				return err
			}
			for _, recordId := range agent.run.openActs.settle(id) {
				if recordId != id {
					step.close(ctx, &harnessActMark{Act: recordId, State: harnessActSettled})
				}
			}
		}
	}
	return nil
}

// The answer to a call for an act that another device did already. It answers this one call: the same act asked for again later is a new
// one. The approvals that the call had asked for are closed with it.
func (self *harnessActStep) alreadyDone(ctx context.Context, approvalIds []Id) error {
	done := self.open
	self.settleOpen(ctx, done.id, true)
	if self.run.emit != nil {
		for _, approvalId := range approvalIds {
			self.run.setCard(approvalId, false)
			self.run.emit(self.run.agentId, NewHarnessApprovalResolvedEvent(&HarnessApprovalResolved{ApprovalId: approvalId,
				State: HarnessApprovalAlreadyDone, Earlier: done.earlier(self.sha256)}))
		}
	}
	return &SessionActDoneError{Device: done.deviceId, Began: done.began}
}
