//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// A Community Git edit keeps its objects and signed attempts in the mount. Its position among the other
// pushes to this holder is durable in the shared queue. The apply lock protects the link between them.
// A queue lookup never holds the queue lock while acquiring the mount or a ref lock.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
)

// The holder queue's identity for one update. Journal sequence numbers alone can repeat after a ref drains.
type evsGitQueueSlot struct {
	Id  Id     `json:"id"`
	Seq uint64 `json:"seq"`
}

// Whether a verified head covered this edit, or a tip conflict or the loss of its commits ended it.
func (self *evsQueueGit) retired() bool {
	return self.Covered || self.TipConflict || self.Lost
}

// Reserve before moving the local ref. A restart can discard an unlinked reservation under the apply lock.
// Once the linked journal is durable it determines whether the local ref transaction took place.
func (self *EvsGitReceiver) reserveGit(ctx context.Context, refId Id, journal *EvsJournalRef, update *EvsJournalUpdate, command *evsGitReceiveCommand, online *evsQueueOnline) error {
	source, err := self.client.gitJournalSource(ctx)
	if err != nil {
		return err
	}
	if source == nil && len(journal.Updates) == 1 && update.State == EvsJournalReceived {
		// the last change that waited for this device's own store went in since the receive asked: with none left to go
		// behind, this one goes to the store at once
		self.client.setJournalStore(ctx, journal, nil)
	}
	if err := journal.checkSource(source); err != nil {
		return err
	}
	if source == nil {
		return self.engine.state.writeJournal(refId, journal)
	}
	queue := self.client.writeQueue()
	err = func() error {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		if err := queue.loadWithLock(); err != nil {
			return err
		}
		if online != nil && queue.behindWithLock(*source, self.mount.RepoId) {
			return errEvsQueueEnqueued
		}
		store, err := queue.store()
		if err != nil {
			return err
		}
		if err := queue.keyWithLock(store); err != nil {
			return err
		}
		seq, id := queue.nextWithLock()
		record := &evsQueueRecord{
			Version: evsQueueRecordVersion, QueueId: id, Seq: seq, Kind: EvsQueueKindGit,
			RepoId: self.mount.RepoId, RefName: journal.RefName, Source: source, State: EvsQueueWaiting,
			AgentId: command.agentId, Tainted: command.runTainted, MadeMs: update.ReceivedMs,
			Git: &evsQueueGit{RefId: refId, LocalSeq: update.Seq, Old: update.Old, New: update.New},
		}
		record.Git.Pin = update.New
		if record.Git.Pin == "" {
			record.Git.Pin = update.Old
		}
		queue.noteHolderWithLock(record, nil)
		if _, err := queue.publishWithLock(store, record, online); err != nil {
			return err
		}
		update.Queue = &evsGitQueueSlot{Id: id, Seq: seq}
		return nil
	}()
	if err != nil {
		return err
	}
	defer queue.wakeDelivery()
	if err := queue.killed("git.reserved"); err != nil {
		return err
	}
	if err := self.engine.state.writeJournal(refId, journal); err != nil {
		return err
	}
	return queue.killed("git.linked")
}

// This edit's record on its original source. A stale slot cannot claim another update even after sequence reuse.
func (self *evsQueue) gitRecord(repoId Id, refId Id, journal *EvsJournalRef, update *EvsJournalUpdate) (*evsQueueRecord, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	slot := update.Queue
	record, err := self.readRecord(store, evsQueueWaitingName(slot.Seq))
	if err != nil {
		return nil, err
	}
	if record.Source == nil || journal.Source == nil || !record.Source.sameStore(*journal.Source) {
		return nil, errEvsQueueStoreChanged
	}
	if record.Kind != EvsQueueKindGit || record.Git == nil || record.Git.RefId != refId ||
		record.RepoId != repoId || record.Seq != slot.Seq || record.QueueId != slot.Id ||
		!bytes.Equal(record.RefName, journal.RefName) || record.Git.LocalSeq != update.Seq ||
		record.Git.Old != update.Old || record.Git.New != update.New {
		return nil, ErrEvsJournalInvalid
	}
	return record, nil
}

// The local transaction precedes the acknowledgement. Either write can be resumed by Start.
func (self *EvsGitReceiver) acceptGit(refId Id, journal *EvsJournalRef, update *EvsJournalUpdate) error {
	if update.Queue != nil {
		if err := self.client.writeQueue().killed("git.moved"); err != nil {
			return err
		}
	}
	journal.acceptLocal(update)
	if err := self.engine.state.writeJournal(refId, journal); err != nil || update.Queue == nil {
		return err
	}
	queue := self.client.writeQueue()
	if err := queue.killed("git.local"); err != nil {
		return err
	}
	record, err := queue.gitRecord(self.mount.RepoId, refId, journal, update)
	if err != nil {
		return err
	}
	record.Git.Accepted = true
	return queue.keep(record)
}

// Finish a local Git transaction interrupted between reservation and acknowledgement, under the apply lock.
func (self *EvsGitReceiver) recoverGit(ctx context.Context, refId Id, journal *EvsJournalRef, update *EvsJournalUpdate) error {
	queue := self.client.writeQueue()
	record, err := queue.gitRecord(self.mount.RepoId, refId, journal, update)
	if err != nil {
		return err
	}
	if record.Git.retired() {
		journal.deleteUpdate(update.Seq)
		return self.engine.state.writeJournal(refId, journal)
	}
	if journal.Remade {
		// mend's to judge
		return nil
	}
	if record.Git.Accepted {
		if update.State == EvsJournalReceived {
			return ErrEvsJournalInvalid
		}
		return nil
	}
	switch update.State {
	case EvsJournalSent:
		// An unanswered online push owns its slot until the signed attempt resolves. No local acceptance.
		if len(journal.Attempts) == 0 {
			return ErrEvsJournalInvalid
		}
		return nil
	case EvsJournalLocal:
		// LOCAL was durable after update-ref. A subsequent receive may already have advanced the ref.
		if err := self.pinLegacy(ctx, update); err != nil {
			return err
		}
		journal.acceptLocal(update)
		if err := self.engine.state.writeJournal(refId, journal); err != nil {
			return err
		}
		record.Git.Accepted = true
		return queue.keep(record)
	}
	gitRef := EvsGitRefOfName(journal.RefName)
	local, err := self.mount.localRef(ctx, gitRef)
	if err != nil {
		return err
	}
	pin, err := self.mount.localRef(ctx, evsGitQueuePin(update.Queue.Id))
	if err != nil {
		return err
	}
	if update.State != EvsJournalReceived {
		return ErrEvsJournalInvalid
	}
	if pin == nil {
		if _, owned := EvsOwnedRefOwner(journal.RefName); !owned {
			journal.deleteUpdate(update.Seq)
			return self.engine.state.writeJournal(refId, journal)
		}
		if evsOidText(local) != update.Old {
			return ErrEvsJournalInvalid
		}
		next, err := evsOidOfText(update.New)
		if err != nil {
			return err
		}
		if err := self.moveGit(ctx, gitRef, next, local, update); err != nil {
			return err
		}
	} else if evsOidText(pin) != record.Git.Pin || evsOidText(local) != update.New {
		return ErrEvsJournalInvalid
	}
	return self.acceptGit(refId, journal, update)
}

// A verified head covers this update. Record that fact before retiring its journal entry. Delivery ends the
// common record only after the journal write, so a crash never exposes a later entry ahead of unresolved work.
func (self *EvsGitSyncEngine) coverGit(ref *EvsGitRef, journal *EvsJournalRef, update *EvsJournalUpdate, committed *EvsJournalAttempt) error {
	if update.Queue == nil {
		return nil
	}
	queue := self.client.writeQueue()
	record, err := queue.gitRecord(self.mount.RepoId, ref.RefId, journal, update)
	if err != nil {
		return err
	}
	record.Git.Covered = true
	record.CommitVersion = ref.Version
	if committed != nil {
		record.PushId = &committed.PushId
		record.CommitVersion = committed.BaseVersion + 1
	}
	if err := queue.keep(record); err != nil {
		return err
	}
	return queue.killed("git.covered")
}

// The longest leading run of the ref at the front of its repo's changes for this source. A different ref or repo,
// producer, provenance or foreground owner ends the run even if the next local update is already the mount's tip.
func (self *evsQueue) gitPrefix(first *evsQueueRecord, journal *EvsJournalRef) (*EvsJournalUpdate, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	entries, err := store.List(evsQueueWaitingPrefix)
	if err != nil {
		return nil, err
	}
	var last *EvsJournalUpdate
	for _, entry := range entries {
		r, err := self.readRecord(store, entry.Name)
		if err != nil {
			return nil, err
		}
		if r.setAside() || r.Source == nil || !r.Source.sameStore(*first.Source) || r.Seq < first.Seq {
			// another store's, or an older change of a repo that is held; what an import set aside is delivered nowhere,
			// so nothing waits behind it
			continue
		}
		if r.Kind != EvsQueueKindGit || r.Git == nil || r.Git.RefId != first.Git.RefId ||
			r.RepoId != first.RepoId || !r.Git.Accepted || r.Git.retired() || self.foreground[r.QueueId] ||
			r.Tainted != first.Tainted || last != nil && (r.AgentId != nil || first.AgentId != nil) {
			break
		}
		update := journal.update(r.Git.LocalSeq)
		if update == nil || update.Queue == nil || update.Queue.Id != r.QueueId || update.Queue.Seq != r.Seq ||
			update.State != EvsJournalLocal || update.New != r.Git.New || update.Old != r.Git.Old ||
			!bytes.Equal(journal.RefName, r.RefName) || last == nil && r.QueueId != first.QueueId {
			return nil, ErrEvsJournalInvalid
		}
		if last != nil && (last.Seq+1 != update.Seq || last.New != update.Old) {
			break
		}
		last = update
	}
	if last == nil {
		return nil, ErrEvsJournalInvalid
	}
	return last, nil
}

// Whether the newest verified state has the mount's repo deleted and not restored.
func (self *EvsGitReceiver) repoDeleted() bool {
	state, err := self.client.verifier.config()
	return err == nil && teamRepoDeleted(state.Repo(self.mount.RepoId))
}

// A mounted ref's own timer may run first. Both loops take the same delivery lock before touching a queued ref.
func (self *EvsGitReceiver) publishQueued(ctx context.Context, refId Id) error {
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	source, err := self.client.gitJournalSource(ctx)
	if err != nil {
		return err
	}
	if err := self.engine.stand(ctx); err != nil {
		return err
	}
	if err := self.mend(ctx, refId); err != nil {
		if errors.Is(err, ErrSidecarServiceTokenNoClient) {
			return self.holdOfflineAtLocal(ctx, refId)
		}
		if _, offline := EvsHolderOfflineOf(err); offline {
			self.queue(refId, self.settings.QueueRetryInterval)
			return nil
		}
		return err
	}
	if source == nil {
		if self.repoDeleted() {
			// evs takes no push until the repo is restored, and each try builds and seals the whole of it
			self.queue(refId, self.settings.QueueRetryInterval)
			return nil
		}
		return self.publishPrefix(ctx, refId, nil)
	}
	queue := self.client.writeQueue()
	queue.deliverLock.Lock()
	defer queue.deliverLock.Unlock()
	var journal *EvsJournalRef
	err = self.withApply(ctx, refId, func() error {
		journal, err = self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		return self.admitLegacy(ctx, refId, journal)
	})
	if err != nil {
		return err
	}
	first, err := queue.oldestBefore(*source, self.mount.RepoId)
	if err != nil && !errors.Is(err, errEvsQueueStoreChanged) {
		return err
	}
	if first == nil {
		for _, update := range journal.Updates {
			if update.Queue != nil {
				return ErrEvsJournalInvalid
			}
		}
		return self.publishPrefix(ctx, refId, nil)
	}
	if first.Kind != EvsQueueKindGit || first.Git == nil || first.RepoId != self.mount.RepoId || first.Git.RefId != refId {
		if queue.waitsForRoom.Load() {
			// a wake would seal and send the change before it whole again, which the delivery loop does by itself
			self.queue(refId, self.settings.QueueRetryInterval)
			return nil
		}
		self.queue(refId, self.settings.QueueInterval)
		queue.wakeDelivery()
		return nil
	}
	_, err = self.deliverGit(ctx, first)
	queue.noteRoom(err)
	return err
}

// An unbound mount leaves the record waiting and holds only its repo's changes for that authenticated source.
func (self *EvsMounts) deliverGit(ctx context.Context, first *evsQueueRecord) (bool, error) {
	mount, ok := self.Get(first.RepoId)
	if !ok || mount.receiver == nil {
		return false, nil
	}
	return mount.receiver.deliverGit(ctx, first)
}

// Called with deliverLock held. Recheck the journal after publication because verification, an interrupted
// handoff or a deferred retry can each leave a different amount of work at the head.
func (self *EvsGitReceiver) deliverGit(ctx context.Context, first *evsQueueRecord) (bool, error) {
	if first.Git == nil || first.Source == nil {
		return false, ErrEvsJournalInvalid
	}
	queue := self.client.writeQueue()
	refId := first.Git.RefId
	source, err := self.client.gitJournalSource(ctx)
	if err != nil {
		return false, err
	}
	if source == nil || !first.Source.sameStore(*source) {
		return false, errEvsQueueStoreChanged
	}
	if err := self.engine.stand(ctx); err != nil {
		return false, err
	}
	if err := self.recoverGitTransfer(ctx, refId, source); err != nil {
		return false, err
	}
	if err := self.engine.recoverConflictHandoff(ctx, refId, source); err != nil {
		return false, err
	}
	if err := self.mend(ctx, refId); err != nil {
		return false, err
	}
	var current *evsQueueRecord
	var linked, remapped bool
	check := func() error {
		return self.withApply(ctx, refId, func() error {
			journal, err := self.engine.state.journal(refId)
			if err != nil {
				return err
			}
			if current, err = queue.oldestOf(*source, first.RepoId); err != nil {
				return err
			}
			if current == nil || current.QueueId != first.QueueId || current.Git == nil || current.Seq != first.Seq || current.RepoId != first.RepoId {
				return errEvsQueueStoreChanged
			}
			if current.Git.RefId != refId {
				// The same position now belongs to the conflict branch. Select it again under that ref's lock.
				remapped = true
				return nil
			}
			update := journal.update(current.Git.LocalSeq)
			linked = update != nil && update.Queue != nil && update.Queue.Id == current.QueueId
			if !linked {
				if current.Git.Accepted && !current.Git.retired() {
					return ErrEvsJournalInvalid
				}
				return nil
			}
			if err := journal.checkSource(source); err != nil {
				return err
			}
			if !current.Git.Accepted || current.Git.retired() {
				if err := self.recoverGit(ctx, refId, journal, update); err != nil {
					return err
				}
				linked = journal.update(update.Seq) != nil
			}
			return nil
		})
	}
	if err := check(); err != nil || remapped {
		return remapped, err
	}
	if linked {
		if err := self.publishPrefix(ctx, refId, current); err != nil {
			return false, err
		}
		if err := check(); err != nil || remapped || linked {
			return remapped, err
		}
	}
	if !current.Git.Accepted || current.Git.retired() && current.PushId == nil {
		if err := self.engine.settle(ctx, refId); err != nil {
			return false, err
		}
	}
	if !current.Git.retired() {
		// A reservation interrupted before local admission. It has no accepted change or outcome.
		queue.lock.Lock()
		defer queue.lock.Unlock()
		store, err := queue.store()
		if err != nil {
			return false, err
		}
		queue.loaded = false
		if err := queue.removeWaitingWithLock(store, current); err != nil {
			return false, err
		}
		return true, queue.loadWithLock()
	}
	if err := self.unpinGit(ctx, current); err != nil {
		return false, err
	}
	if current.Git.TipConflict {
		current.State, current.Code = EvsQueueConflict, "TIP"
		if err := queue.end(current); err != nil {
			return false, err
		}
		self.client.emit(SidecarEvent{Kind: SidecarEventEvsConflict, RepoId: &current.RepoId, RefId: &refId, RequestId: &current.QueueId})
		return true, nil
	}
	if current.Git.Lost {
		current.State, current.Code = EvsQueueRefused, EvsQueueCodeContent
		return true, queue.end(current)
	}
	current.State = EvsQueueCommitted
	return true, queue.end(current)
}

// Release an online caller's ownership without overwriting any later journal or resolution evidence.
// An interrupted release is equivalent to a restart, which reloads the slot as a waiting record.
func (self *EvsGitReceiver) releaseGit(ctx context.Context, online *evsQueueOnline) {
	record := online.record
	if record == nil {
		return
	}
	queue := self.client.writeQueue()
	follow := false
	err := self.withApply(ctx, record.Git.RefId, func() error {
		journal, err := self.engine.state.journal(record.Git.RefId)
		if err != nil {
			return err
		}
		if update := journal.update(record.Git.LocalSeq); update != nil && update.Queue != nil && update.Queue.Id == record.QueueId {
			return nil
		}
		queue.lock.Lock()
		defer queue.lock.Unlock()
		store, err := queue.store()
		if err != nil {
			return err
		}
		current, err := queue.readRecord(store, evsQueueWaitingName(record.Seq))
		if err != nil {
			return err
		}
		if current.QueueId != record.QueueId || current.Git == nil || current.Git.RefId != record.Git.RefId || current.Git.Accepted {
			return ErrEvsJournalInvalid
		}
		// The original online caller never received a queue ID. Its completed or definitively refused
		// operation leaves no deferred queue result, as on an ordinary synchronous push.
		if err := queue.removeWaitingWithLock(store, current); err != nil {
			return err
		}
		delete(queue.foreground, record.QueueId)
		queue.leaveLaneWithLock(record)
		queue.countSourceWithLock(record, -1)
		follow = !current.Git.retired()
		return nil
	})
	queue.lock.Lock()
	if queue.foreground[record.QueueId] {
		delete(queue.foreground, record.QueueId)
		queue.waitingCount.Add(1)
	}
	if err != nil {
		queue.loaded = false
	}
	queue.lock.Unlock()
	if follow {
		// Replay may have deferred its local follow while this provisional receive held the ref.
		if err := self.engine.settle(ctx, record.Git.RefId); err != nil {
			self.client.log.Warningf("[evs]settle after a provisional receive of ref %s: %v", record.Git.RefId, err)
		}
	}
	queue.wakeDelivery()
	queue.changed()
}

// The hidden ref is created in the same transaction as the local acknowledgement. A later FORCE or delete
// cannot make the earlier queue entry unreachable to normal repository maintenance.
func evsGitQueuePin(id Id) string {
	return evsLocalDaemonRefPrefix + "/queue/" + evsUrlId(id)
}

// Moves the local ref and pins the queued object in one transaction. A deletion pins the old tip.
func (self *EvsGitReceiver) moveGit(ctx context.Context, name string, next, old *EvsGitOid, update *EvsJournalUpdate) error {
	lines := []string{evsUpdateRefLine(name, next, old)}
	if update.Queue != nil {
		pin := next
		if pin == nil {
			pin = old
		}
		if pin == nil {
			return ErrEvsJournalInvalid
		}
		lines = append(lines, evsUpdateRefLine(evsGitQueuePin(update.Queue.Id), pin, nil))
	}
	return self.mount.updateRefs(ctx, lines)
}

// Remove only the expected pin and tolerate an interruption after its removal.
func (self *EvsGitReceiver) unpinGit(ctx context.Context, record *evsQueueRecord) error {
	if !record.Git.Accepted || record.Git.Pin == "" {
		return nil
	}
	name := evsGitQueuePin(record.QueueId)
	held, err := self.mount.localRef(ctx, name)
	if err != nil || held == nil {
		return err
	}
	if evsOidText(held) != record.Git.Pin {
		return ErrEvsJournalInvalid
	}
	return self.mount.updateRefs(ctx, []string{evsUpdateRefLine(name, nil, held)})
}

// The only terminal evidence for an outstanding linked attempt is the original signed statement at base+1,
// a different statement at that version or a post-expiry read. An ancestral tip alone cannot settle a rewind.
func (self *EvsGitReceiver) resolveLinked(ctx context.Context, refId Id, source *evsCacheStoreRef, outcomes map[Id]evsJournalOutcome) error {
	settle := false
	err := self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		if len(journal.Attempts) == 0 {
			return nil
		}
		var committed *EvsJournalAttempt
		for _, attempt := range journal.Attempts {
			outcome, ok := outcomes[attempt.PushId]
			if !ok || outcome == evsJournalPending {
				return nil
			}
			if outcome == evsJournalCommitted {
				committed = attempt
			}
		}
		ref, err := self.engine.state.gitRef(refId)
		if err != nil {
			return err
		}
		if committed != nil && ref.Version <= committed.BaseVersion {
			return nil
		}
		_, owned := EvsOwnedRefOwner(journal.RefName)
		for _, update := range slices.Clone(journal.Updates) {
			if update.State != EvsJournalSent {
				continue
			}
			switch {
			case committed != nil:
				if update.Seq > committed.Through {
					return ErrEvsJournalInvalid
				}
				if (owned || update.Kind == EvsJournalKindQueue) && update.Seq == committed.Through {
					tip, err := evsOidOfText(committed.New)
					if err != nil {
						return err
					}
					ref.AppliedTip = tip
					if err := self.engine.state.writeGitRef(ref); err != nil {
						return err
					}
				}
				if err := self.engine.coverGit(ref, journal, update, committed); err != nil {
					return err
				}
				journal.deleteUpdate(update.Seq)
			case owned || update.Kind == EvsJournalKindQueue:
				update.State = EvsJournalLocal
			default:
				// A dead, unmarked SENT cannot authorize a new push. A stale reciprocal
				// acknowledgement must not leave an unlinked slot or a pin behind.
				queue := self.client.writeQueue()
				record, err := queue.gitRecord(self.mount.RepoId, refId, journal, update)
				if err != nil {
					return err
				}
				if record.Git.Accepted {
					if err := self.unpinGit(ctx, record); err != nil {
						return err
					}
					record.Git.Accepted = false
					if err := queue.keep(record); err != nil {
						return err
					}
				}
				journal.deleteUpdate(update.Seq)
			}
		}
		journal.Attempts = nil
		settle = true
		return self.engine.state.writeJournal(refId, journal)
	})
	if err != nil || !settle {
		return err
	}
	return self.engine.settle(ctx, refId)
}

// Adopt only proven LOCAL edits from a pre-slot journal. Their relative order is known on this ref.
// Admission starts at the present tail of the source queue. No timestamp reconstructs historic cross-kind order.
// Edits accepted while this device held the store itself, or our servers did, are adopted the same way once another device
// holds it: they wait for that one like any other from then on.
func (self *EvsGitReceiver) admitLegacy(ctx context.Context, refId Id, journal *EvsJournalRef) error {
	if journal.Source == nil && journal.Genesis == nil || journal.Conflict != nil || len(journal.Attempts) != 0 || journal.HoldCode != "" || journal.Remade {
		return nil
	}
	needed := false
	for _, update := range journal.Updates {
		if update.State != EvsJournalLocal {
			return nil
		}
		needed = needed || update.Queue == nil
	}
	if !needed {
		return nil
	}
	if journal.Source == nil {
		source, err := self.client.gitJournalSource(ctx)
		if err != nil || source == nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		self.client.setJournalStore(ctx, journal, source)
	}
	tip, err := self.mount.localRef(ctx, EvsGitRefOfName(journal.RefName))
	if err != nil {
		return err
	}
	if !journal.queued(tip) {
		return ErrEvsJournalInvalid
	}
	if _, err := journal.legacySharedQueue(tip); err != nil {
		return err
	}
	for _, update := range journal.Updates {
		if update.Queue != nil {
			continue
		}
		if err := self.reserveGit(ctx, refId, journal, update, &evsGitReceiveCommand{runTainted: update.Tainted}, nil); err != nil {
			return err
		}
		if err := self.recoverGit(ctx, refId, journal, update); err != nil {
			return err
		}
	}
	return nil
}

// Old LOCAL edits predate queue pins. Recreate the expected pin only from the authenticated linked journal.
func (self *EvsGitReceiver) pinLegacy(ctx context.Context, update *EvsJournalUpdate) error {
	expected := update.New
	if expected == "" {
		expected = update.Old
	}
	if expected == "" {
		return ErrEvsJournalInvalid
	}
	name := evsGitQueuePin(update.Queue.Id)
	held, err := self.mount.localRef(ctx, name)
	if err != nil {
		return err
	}
	if held != nil {
		if evsOidText(held) != expected {
			return ErrEvsJournalInvalid
		}
		return nil
	}
	tip, err := evsOidOfText(expected)
	if err != nil {
		return err
	}
	return self.mount.updateRefs(ctx, []string{evsUpdateRefLine(name, tip, nil)})
}

// The source intent owns the transfer through the target journal and queue writes.
// Copy positions instead of appending a conflict branch behind intervening changes.
func (self *EvsGitSyncEngine) transferGit(from Id, original *EvsJournalRef, to Id, target *EvsJournalRef) (bool, error) {
	intent := original.Conflict
	var updates []*EvsJournalUpdate
	for _, u := range original.Updates {
		if u.Seq > intent.Through || u.Queue == nil {
			continue
		}
		if u.State != EvsJournalLocal {
			return true, ErrEvsJournalInvalid
		}
		linked := *u
		linked.Kind = EvsJournalKindConflict
		updates = append(updates, &linked)
	}
	if len(updates) == 0 {
		return false, nil
	}
	updates[0].Old = ""
	updates[len(updates)-1].New = evsOidText(&intent.Commit)
	if len(target.Updates) == 0 {
		target.RefName, target.Source, target.TransferFrom = intent.RefName, original.Source, &from
		target.Remade = original.Remade
		target.Updates = updates
		target.NextSeq = updates[len(updates)-1].Seq
		if err := self.state.writeJournal(to, target); err != nil {
			return true, err
		}
	}
	if target.TransferFrom == nil || *target.TransferFrom != from || len(target.Updates) != len(updates) {
		return true, ErrEvsJournalInvalid
	}
	queue := self.client.writeQueue()
	if err := queue.killed("git.conflict.target"); err != nil {
		return true, err
	}
	queue.lock.Lock()
	defer queue.lock.Unlock()
	store, err := queue.store()
	if err != nil {
		return true, err
	}
	// Move the first slot last. A partial remap continues to select the original handoff.
	for i := len(updates) - 1; i >= 0; i-- {
		u := updates[i]
		got := target.Updates[i]
		if got.Queue == nil || *got.Queue != *u.Queue || got.Seq != u.Seq || got.New != u.New || got.Old != u.Old {
			return true, ErrEvsJournalInvalid
		}
		record, err := queue.readRecord(store, evsQueueWaitingName(u.Queue.Seq))
		if err != nil {
			return true, err
		}
		if record.Source == nil || !record.Source.sameStore(*original.Source) {
			return true, errEvsQueueStoreChanged
		}
		if record.QueueId != u.Queue.Id || record.RepoId != self.mount.RepoId || record.Kind != EvsQueueKindGit ||
			record.Git == nil || record.Git.LocalSeq != u.Seq || record.Git.retired() {
			return true, ErrEvsJournalInvalid
		}
		if record.Git.RefId == to {
			if record.Git.Old != u.Old || record.Git.New != u.New || !bytes.Equal(record.RefName, target.RefName) {
				return true, ErrEvsJournalInvalid
			}
			continue
		}
		old := original.update(u.Seq)
		if record.Git.RefId != from || record.Git.New != old.New || record.Git.Old != old.Old {
			return true, ErrEvsJournalInvalid
		}
		record.RefName = target.RefName
		record.Git.RefId = to
		record.Git.Old, record.Git.New = u.Old, u.New
		if err := queue.writeRecord(store, record); err != nil {
			return true, err
		}
		if err := queue.killed("git.conflict.remap"); err != nil {
			return true, err
		}
	}
	return true, nil
}

// A target enumerated before its source must also complete the handoff on restart.
func (self *EvsGitReceiver) recoverGitTransfer(ctx context.Context, refId Id, source *evsCacheStoreRef) error {
	target, err := self.engine.state.journal(refId)
	if err != nil || target.TransferFrom == nil {
		return err
	}
	if err := target.checkSource(source); err != nil {
		return err
	}
	from := *target.TransferFrom
	if err := self.engine.recoverConflictHandoff(ctx, from, source); err != nil {
		return err
	}
	return self.withApply(ctx, refId, func() error {
		target, err := self.engine.state.journal(refId)
		if err != nil || target.TransferFrom == nil {
			return err
		}
		if *target.TransferFrom != from {
			return ErrEvsJournalInvalid
		}
		if err := target.checkSource(source); err != nil {
			return err
		}
		target.TransferFrom = nil
		return self.engine.state.writeJournal(refId, target)
	})
}

// Replay first. Normal divergence moves all outstanding commits to the existing owned conflict branch.
// A delete or a rewind already reachable from the new head has no unique commit to move (G9). End that
// operation with TIP, never a claimed commit or a permanent hold. Later edits retain their original slots.
func (self *EvsGitReceiver) settleGitTip(ctx context.Context, first *evsQueueRecord, observed *EvsGitRef, source *evsCacheStoreRef) error {
	refId := first.Git.RefId
	if err := self.engine.Replay(ctx, refId); err != nil {
		return err
	}
	// Replay may stop before a rule or source dependency. Require a fresh, fully applied head.
	head, err := self.repo.pinnedHead(ctx, refId)
	if err != nil {
		return err
	}
	if head.Version != observed.Version || head.Chain != observed.Chain {
		return nil
	}
	if err := self.engine.settle(ctx, refId); err != nil {
		return err
	}
	var settled *evsGitSettled
	err = self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		entry := journal.update(first.Git.LocalSeq)
		if entry == nil || entry.Queue == nil || entry.Queue.Id != first.QueueId {
			return nil
		}
		if entry.State != EvsJournalLocal || len(journal.Attempts) != 0 || journal.Conflict != nil || journal.TransferFrom != nil {
			return ErrEvsJournalInvalid
		}
		ref, err := self.engine.state.gitRef(refId)
		if err != nil {
			return err
		}
		if ref.Version != observed.Version || ref.Chain != observed.Chain || ref.SettleStopped || ref.StuckAt != 0 || ref.WaitingSource != nil || ref.WaitingRules != "" {
			// Select and judge any new verified base afresh. Respect the conflict branch bound.
			return nil
		}
		queue := self.client.writeQueue()
		record, err := queue.gitRecord(self.mount.RepoId, refId, journal, entry)
		if err != nil {
			return err
		}
		if !record.Git.Accepted || record.Git.retired() {
			return ErrEvsJournalInvalid
		}
		tip, err := evsOidOfText(entry.New)
		if err != nil {
			return err
		}
		reached, err := self.mount.ancestorOf(ctx, tip, ref.Tip)
		if err != nil {
			return err
		}
		if !reached {
			// A later local force or deletion can hide this earlier divergent commit from ordinary settle.
			through := entry.Seq
			if entry == journal.Updates[len(journal.Updates)-1] {
				// The branch itself can move with this last edit. The ref transaction checks its old value.
				through = 0
			}
			made, err := self.engine.gitConflictWithLock(ctx, ref, EvsGitRefOfName(journal.RefName), tip, ref.Tip, source, through)
			if err != nil {
				return err
			}
			if made == nil {
				ref.SettleStopped = true
				return self.engine.state.writeGitRef(ref)
			}
			settled = &evsGitSettled{conflictRef: made.name, conflictCommit: made.commit, conflictFrom: made.from, conflictTainted: made.tainted}
			return nil
		}
		record.Git.TipConflict = true
		if err := queue.keep(record); err != nil {
			return err
		}
		if err := queue.killed("git.tip-conflict"); err != nil {
			return err
		}
		journal.deleteUpdate(entry.Seq)
		return self.engine.state.writeJournal(refId, journal)
	})
	if err != nil {
		return err
	}
	return self.engine.queueConflict(ctx, settled)
}
