//go:build !sidecar_http && !ios_extension

// RECORD in the Community write queue (§11.11, D-RECORD-16). One admitted item is one writer batch. The sealed
// plan owns its entries, slots, body files and sequence numbers. The shared queue owns dispatch order, the exact
// SENT request and the holder's answer until local acknowledgement completes. Both the writer and EVS delivery
// take the writer's pump lock before checking the queue head. Neither takes a queue lock across a writer call.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A restarted queue can load before RECORD binds. Leave its work waiting and wake delivery on binding.
func (self *RecordEvsStreams) bindRecordQueue(writer *recordWriter) {
	self.client.writeQueue().installRecordWriter(writer)
}

// Ordinary binding still replaces the current writer and wakes delivery.
func (queue *evsQueue) installRecordWriter(writer *recordWriter) {
	if writer.privateQueue != nil {
		return
	}
	queue.recordLock.Lock()
	queue.recordWriter.Store(writer)
	if owner := queue.recordOwner; owner != nil {
		owner.stopWithLock()
	}
	queue.recordLock.Unlock()
	queue.retryHeld()
}

// Select the source before writing the plan, including when the first upload cannot reach the holder.
func (self *RecordEvsStreams) newRecordOrder(ctx context.Context) (context.Context, *recordPlanOrder, error) {
	ctx, source, err := self.bindJournalSource(ctx)
	if err != nil || source == nil {
		return ctx, nil, err
	}
	return ctx, &recordPlanOrder{QueueId: NewId(), Source: recordReceiptStore(*source)}, nil
}

// Check the source before reconciliation too. A plan with no order was made before queue admission, or while this
// device's clients used a store that nothing queues for: the device's own, or the hosted one. Its saved EVS request names
// the store it was made for. Where none does, its pin does (checkPlanLog). Never infer the origin of such a plan from the
// currently selected store.
func (self *RecordEvsStreams) bindRecordOrder(ctx context.Context, plan *recordPushPlan) (context.Context, error) {
	ctx, source, err := self.bindJournalSource(ctx)
	if err != nil || plan == nil {
		return ctx, err
	}
	if plan.Order == nil {
		journal, err := self.readJournal(plan.LogId, plan.PushId)
		if err != nil {
			return ctx, err
		}
		if source != nil && (journal == nil || journal.Source == nil) {
			if err := self.checkPlanLog(plan, source); err != nil {
				return ctx, err
			}
			if journal != nil {
				journal.Source = source
			}
		}
		if journal == nil {
			return ctx, nil
		}
		if err := self.checkJournal(ctx, journal, source); err != nil {
			return ctx, err
		}
		if source != nil {
			// Pin the exact legacy request before any read, plan replacement or FIFO wait. The same key
			// is found by the old plan and by the upgraded one if the process stops between these writes.
			name := recordEvsJournalPrefix(plan.LogId, &plan.PushId) + recordEvsJournalQueued
			if err := evsCacheWriteJson(self.store, name, journal); err != nil {
				return ctx, err
			}
		}
		return ctx, nil
	}
	// where this device took the store over itself, its clients have no source, and what waits for it is sent here
	planned := evsCacheStoreRef(plan.Order.Source)
	stands := source != nil && source.sameStore(planned) || source == nil && self.heldHere(ctx, planned)
	if !stands || plan.Order.QueueId == (Id{}) {
		return ctx, errEvsQueueStoreChanged
	}
	return ctx, nil
}

// Requires that plan was made on the log of the store source names: its pin lies on the verified log, whose Genesis is the
// store's. A store that moved whole keeps its log, so what this device planned while it held the store itself is delivered
// to the store's next holder (§11.11's queue row), and a plan of an island's own log never reaches another store.
func (self *RecordEvsStreams) checkPlanLog(plan *recordPushPlan, source *evsCacheStoreRef) error {
	state, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	if !state.OnChain(&bridge.AuthPin{Chain: source.GenesisSha256[:]}) {
		return errEvsQueueStoreChanged
	}
	if state.Pin().GetVersion() < plan.PinVersion {
		return ErrEvsStreamPinBehind
	}
	if !state.OnChain(plan.authPin()) {
		return errEvsQueueStoreChanged
	}
	return nil
}

// Install one waiting reference after the plan is durable and before its first network mutation. The plan id
// survives an interrupted publication. Lookup and publication share the lock used by FILE and deposit admission.
func (self *evsQueue) admitRecord(writer *recordWriter, plan *recordPushPlan) (*evsQueueRecord, error) {
	self.lock.Lock()
	published := false
	defer func() {
		self.lock.Unlock()
		if published {
			self.wakeDelivery()
			self.changed()
		}
	}()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	if err := self.keyWithLock(store); err != nil {
		return nil, err
	}
	id := plan.Order.QueueId
	source := evsCacheStoreRef(plan.Order.Source)
	if seq, exists := self.recordSeqs[id]; exists {
		record, err := self.readRecord(store, evsQueueWaitingName(seq))
		if err != nil {
			return nil, err
		}
		if record.Seq != seq || !record.isPlanOf(writer, plan) {
			return nil, ErrEvsQueueInvalid
		}
		return record, nil
	}
	seq, _ := self.nextWithLock()
	record := &evsQueueRecord{
		Version: evsQueueRecordVersion, QueueId: id, Kind: EvsQueueKindRecord, State: EvsQueueWaiting,
		Seq: seq, RepoId: plan.LogId, Source: &source, MadeMs: self.client.clock.Now().UnixMilli(),
		Record: &evsQueuedRecordPlan{WriterId: writer.sidecarId, Deposit: plan.Deposit},
	}
	if !plan.Deposit {
		record.RefName = RecordStreamRefName(writer.sidecarId)
	}
	self.noteHolderWithLock(record, nil)
	if _, err := self.publishWithLock(store, record, nil); err != nil {
		return nil, err
	}
	published = true
	return record, nil
}

// Whether this queued record is writer's waiting entry for plan: the same repo, deposit, queue id and source.
func (self *evsQueueRecord) isPlanOf(writer *recordWriter, plan *recordPushPlan) bool {
	return self.Kind == EvsQueueKindRecord && self.State == EvsQueueWaiting && self.Record != nil && self.Source != nil &&
		plan != nil && plan.Order != nil && self.Record.WriterId == writer.sidecarId && self.RepoId == plan.LogId &&
		self.Record.Deposit == plan.Deposit && self.QueueId == plan.Order.QueueId && self.Source.sameStore(evsCacheStoreRef(plan.Order.Source))
}

// A partially acknowledged plan must still have its matching durable answer at the front of its log's changes.
// This local check does not authorize dispatch, even when the active store has changed.
func (self *RecordEvsStreams) confirmRecordAnswer(writer *recordWriter, plan *recordPushPlan) error {
	source := evsCacheStoreRef(plan.Order.Source)
	record, err := self.client.writeQueue().oldestOf(source, plan.LogId)
	if err != nil {
		return err
	}
	if record == nil || !record.isPlanOf(writer, plan) || record.Record.Commit == nil || record.PushId == nil ||
		*record.PushId != plan.PushId || record.CommitVersion == 0 || record.CommitVersion != record.Record.Commit.Version {
		return ErrRecordChainCorrupt
	}
	return nil
}

// The pump lock also serializes this path with a delivery round. Do not take deliverLock in this direction.
func (self *RecordEvsStreams) dispatchRecord(ctx context.Context, writer *recordWriter, plan *recordPushPlan) error {
	if owner := writer.privateQueue; owner != nil {
		if !owner.enter(self) {
			return ErrRecordStreamsUnavailable
		}
		defer owner.leave()
	}
	ctx, err := self.bindRecordOrder(ctx, plan)
	if err != nil {
		writer.backoff(plan.LogId)
		return err
	}
	if plan.Order == nil {
		ctx, order, err := self.newRecordOrder(ctx)
		if err != nil {
			writer.backoff(plan.LogId)
			return err
		}
		if order == nil {
			return writer.sendDirect(ctx, plan)
		}
		// Preserve the original statement of a plan that may have been sent. One with no saved request never was.
		journal, err := self.readJournal(plan.LogId, plan.PushId)
		if err != nil {
			writer.backoff(plan.LogId)
			return err
		}
		upgraded := *plan
		if journal != nil {
			order.Existing = &plan.PushId
		}
		upgraded.Order = order
		if err := writer.installPlan(&upgraded); err != nil {
			writer.backoff(plan.LogId)
			return err
		}
		plan = &upgraded
	}
	queue := self.client.writeQueue()
	if err := queue.runRecord(ctx, self, writer, plan); err != nil {
		writer.backoff(plan.LogId)
		return err
	}
	return nil
}

// Sends writer's plan through the queue, refused with ErrRecordStreamsUnavailable unless writer is the queue's
// registered writer under the current identity.
func (self *evsQueue) runRecord(ctx context.Context, streams *RecordEvsStreams, writer *recordWriter, plan *recordPushPlan) error {
	identity := self.client.args.Identity()
	if self.recordWriter.Load() != writer || identity == nil || identity.SidecarId != writer.sidecarId {
		return ErrRecordStreamsUnavailable
	}
	record, err := self.admitRecord(writer, plan)
	if err != nil {
		return err
	}
	first, err := self.oldestBefore(*record.Source, record.RepoId)
	if err != nil {
		return err
	}
	if first == nil || first.QueueId != record.QueueId {
		return errEvsQueueEnqueued
	}
	if record.Record.Commit == nil {
		deposit, ok := recordLogMode(writer.auth(), writer.sidecarId, record.RepoId)
		if !ok || deposit != plan.Deposit {
			return ErrRecordStreamsUnavailable
		}
		if err := self.client.checkQueuedSend(ctx); err != nil {
			return err
		}
		if record.Record.Rebuild != nil {
			plan, err = self.rebuildRecord(ctx, writer, record, plan)
			if err != nil {
				return err
			}
		}
		commit, err := self.sendRecord(ctx, streams, writer, record, plan)
		if err != nil {
			return self.recordFailure(record, plan, err)
		}
		if commit == nil || commit.Version == 0 {
			return ErrEvsReplyInvalid
		}
		if err := self.killed("record.after-post"); err != nil {
			return err
		}
		record.Record.Commit = commit
		record.PushId, record.CommitVersion = &plan.PushId, commit.Version
		if plan.Deposit {
			record.EntryId = EvsToken(plan.DepositId)
		}
		if err := self.keep(record); err != nil {
			return err
		}
	}
	if record.PushId == nil || *record.PushId != plan.PushId || record.CommitVersion != record.Record.Commit.Version {
		return ErrEvsQueueInvalid
	}
	if err := self.killed("record.before-ack"); err != nil {
		return err
	}
	if plan.Order.Existing != nil {
		name := recordEvsJournalPrefix(plan.LogId, plan.Order.Existing) + recordEvsJournalQueued
		if err := streams.store.Remove(name); err != nil {
			return err
		}
	}
	if err := writer.committed(plan, record.Record.Commit); err != nil {
		return err
	}
	if err := self.killed("record.after-ack"); err != nil {
		return err
	}
	record.State = EvsQueueCommitted
	return self.end(record)
}

// EVS can wake a dormant writer without owning its journal. A foreground pump may have finished after the
// delivery round read its head, so recheck under the pump lock. A missing unacknowledged plan holds its log's lane.
func (self *evsQueue) deliverRecord(ctx context.Context, selected *evsQueueRecord) error {
	writer := self.recordWriter.Load()
	if writer == nil {
		return ErrRecordStreamsUnavailable
	}
	// under the pump's lock no key is waited for, as in the pump
	ctx = withoutGkmPinWait(ctx)
	writer.pumpLock.Lock()
	defer writer.pumpLock.Unlock()
	streams, ok := writer.boundStreams().(*RecordEvsStreams)
	if !ok || streams.client != self.client || self.recordWriter.Load() != writer {
		return ErrRecordStreamsUnavailable
	}
	if owner := writer.privateQueue; owner != nil {
		if !owner.enter(streams) {
			return ErrRecordStreamsUnavailable
		}
		defer owner.leave()
	}
	record, err := self.oldestOf(*selected.Source, selected.RepoId)
	if err != nil || record == nil || record.QueueId != selected.QueueId {
		return err
	}
	if record.Record == nil || record.Record.WriterId != writer.sidecarId {
		return ErrEvsQueueInvalid
	}
	if err := writer.load(); err != nil {
		return err
	}
	plan := writer.currentPlan(record.RepoId)
	if !record.isPlanOf(writer, plan) {
		// The queue's answer preceded the writer's acknowledgement. A kill after plan removal leaves only
		// the final retirement of the queue item, even if a later batch is already planned for this log.
		if record.Record.Commit == nil || record.PushId == nil || record.CommitVersion == 0 ||
			record.CommitVersion != record.Record.Commit.Version || plan != nil && plan.Order != nil && plan.Order.QueueId == record.QueueId {
			return ErrEvsQueueContent
		}
		record.State = EvsQueueCommitted
		return self.end(record)
	}
	if record.Record.Commit == nil {
		deposit, ok := recordLogMode(writer.auth(), writer.sidecarId, record.RepoId)
		if !ok || deposit != plan.Deposit {
			return ErrRecordStreamsUnavailable
		}
		if !deposit {
			if err := writer.adopt(ctx, record.RepoId); err != nil {
				if errors.Is(err, errEvsQueueEnqueued) && !record.isPlanOf(writer, writer.currentPlan(record.RepoId)) {
					// Startup drained this plan and stopped at a later one.
					return nil
				}
				return err
			}
			if !record.isPlanOf(writer, writer.currentPlan(record.RepoId)) {
				return nil
			}
		}
		if err := writer.tellPlan(ctx, plan); err != nil {
			return err
		}
	}
	return streams.dispatchRecord(ctx, writer, plan)
}

// After a definitive refusal keep exactly this batch. Never take a later capture into the earlier queue position.
// A replacement statement gets fresh ids. A path refusal refreshes the counter but leaves sealed entry files alone.
func (self *evsQueue) rebuildRecord(
	ctx context.Context, writer *recordWriter, record *evsQueueRecord, plan *recordPushPlan,
) (*recordPushPlan, error) {
	if *record.Record.Rebuild == plan.PushId {
		replacement := *plan
		pushId, err := writer.drawId()
		if err != nil {
			return nil, err
		}
		placeId, err := writer.drawId()
		if err != nil {
			return nil, err
		}
		replacement.PushId = pushId
		switch {
		case plan.Deposit:
			replacement.DepositId = placeId
		case 0 < len(plan.Entries):
			// a push of held bodies alone has no slot, and each body stays at its header's n
			replacement.SlotId = placeId
			if record.Record.Recount {
				counter, err := RecordStreamCounter(ctx, writer.boundStreams(), plan.LogId, writer.sidecarId)
				if err != nil {
					return nil, err
				}
				counter = max(counter, plan.Entries[0].Counter-1)
				replacement.Entries = make([]*recordPlanEntry, 0, len(plan.Entries))
				for _, entry := range plan.Entries {
					counter++
					copied := *entry
					if ingested := entry.Ingested; ingested != nil && ingested.EntryFile != "" && ingested.FileCounter == 0 {
						original := *ingested
						original.FileCounter = entry.Counter
						copied.Ingested = &original
					}
					copied.Counter = counter
					copied.Path, err = RecordStreamPath(counter)
					if err != nil {
						return nil, err
					}
					if copied.BodyPath != "" {
						copied.BodyPath, err = RecordBodyPath(counter)
						if err != nil {
							return nil, err
						}
					}
					replacement.Entries = append(replacement.Entries, &copied)
				}
			}
		}
		// a push of bodies alone has no slot, and its bodies stand where their headers do
		if err := writer.installPlan(&replacement); err != nil {
			return nil, err
		}
		plan = &replacement
	}
	// A kill after installPlan can leave the preceding attempt here. The durable replacement already owns its ids.
	record.Record.Rebuild, record.Record.Request, record.Record.Recount = nil, nil, false
	record.Attempts = nil
	if err := self.keep(record); err != nil {
		return nil, err
	}
	return plan, nil
}

// Only a refusal of this attempt can spend its ids. In particular MOVED does not authorize a new destination.
func (self *evsQueue) recordFailure(record *evsQueueRecord, plan *recordPushPlan, err error) error {
	var unsettled *evsUnsettledPushError
	if errors.Is(err, errEvsQueueFirst) || errors.Is(err, errEvsQueueStoreChanged) || errors.As(err, &unsettled) {
		return err
	}
	code, refused := RecordStreamRefusalCode(err)
	if !refused || EvsRefusalRefusesNothing(code) || code == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED ||
		code == protocol.EvsRefusalCode_EVS_REFUSAL_PUSH_ID_REUSED {
		return err
	}
	record.Record.Rebuild = &plan.PushId
	record.Record.Recount = code == protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE || code == protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT
	if saveErr := self.keep(record); saveErr != nil {
		return saveErr
	}
	return err
}

// The existing writer builds the push directly from its journal. Divert only that push's final POST, keeping
// the signed wire request in the non-evictable SENT directory instead of the expiring short-term journal.
func (self *evsQueue) sendRecord(
	ctx context.Context, streams *RecordEvsStreams, writer *recordWriter, record *evsQueueRecord, plan *recordPushPlan,
) (*RecordStreamCommit, error) {
	if len(record.Attempts) != 0 {
		if len(record.Attempts) != 1 || record.Attempts[0] == nil || record.Attempts[0].PushId != plan.PushId {
			return nil, ErrEvsQueueInvalid
		}
		attempt := record.Attempts[0]
		source, err := self.answeringSource(ctx)
		if err != nil {
			return nil, err
		}
		reply, err := self.resumeRecord(ctx, writer, plan, record, attempt)
		if err != nil {
			return nil, recordEvsRefusal(err)
		}
		if plan.Deposit {
			repo := self.client.Repo(plan.LogId)
			if err := repo.keepDepositHeadAt(source, attempt.RefId, reply.GetDepositHead()); err != nil {
				return nil, err
			}
		} else {
			self.client.epochs.noteCommitted(plan.LogId, attempt.RefId, reply.GetVersion())
		}
		streams.notify(plan.LogId)
		return &RecordStreamCommit{
			Version: reply.GetVersion(), TimeMillis: attempt.TimeMs, ConsumedThrough: reply.GetDepositHead().GetConsumedThrough(),
		}, nil
	}
	dispatch := &recordEvsDispatch{
		repoId: plan.LogId, pushId: plan.PushId,
		mustReplay: plan.Order.Existing != nil && *plan.Order.Existing == plan.PushId,
	}
	dispatch.post = func(ctx context.Context, journal *recordEvsJournal, request *protocol.EvsPushRequest) (*protocol.EvsPushReply, error) {
		statement, err := ParseEvsStatementFormat2(request.GetStatement())
		if err != nil {
			return nil, err
		}
		push := statement.Push
		if !bytes.Equal(push.GetRepoId(), plan.LogId[:]) || !bytes.Equal(push.GetRefId(), journal.RefId[:]) ||
			!bytes.Equal(push.GetSignerSidecarId(), writer.sidecarId[:]) || !bytes.Equal(push.GetPushId(), plan.PushId[:]) {
			return nil, ErrEvsQueueInvalid
		}
		store, err := self.store()
		if err != nil {
			return nil, err
		}
		// The durable plan has no outstanding attempt. Discard orphaned bytes from a refused attempt or a kill before SENT.
		if err := self.dropFileRequests(store, record.QueueId); err != nil {
			return nil, err
		}
		wire, err := evsQueueKeepPushRequest(store, evsQueueSentName(record.QueueId)+"record-", request)
		if err != nil {
			return nil, err
		}
		attempt := &evsQueueAttempt{
			PushId: plan.PushId, RefId: journal.RefId, StatementSha256: statement.Sha256[:], TimeMs: push.GetTimeMs(),
			BaseVersion: push.GetBaseVersion(), BaseChain: push.GetBaseChain(),
			ReplayUnapplied: !dispatch.mustReplay,
		}
		record.Record.Request = wire
		record.Attempts = []*evsQueueAttempt{attempt}
		if err := self.keep(record); err != nil {
			return nil, err
		}
		if err := self.noteSent(record); err != nil {
			return nil, err
		}
		if dispatch.mustReplay {
			return self.resumeRecord(ctx, writer, plan, record, attempt)
		}
		return self.postRecord(ctx, writer, plan, record, attempt, false)
	}
	ctx = context.WithValue(ctx, recordEvsDispatchKey{}, dispatch)
	return writer.send(ctx, plan)
}

// A writer can prove its own stream commit by id and statement hash in verified history. Only a head taken
// after the commit window closes can prove absence. A deposit-only writer has no such read right.
func (self *evsQueue) resumeRecord(
	ctx context.Context, writer *recordWriter, plan *recordPushPlan, record *evsQueueRecord, attempt *evsQueueAttempt,
) (*protocol.EvsPushReply, error) {
	uncertain := !attempt.ReplayUnapplied
	if uncertain && !record.Record.Deposit {
		outcome, version, err := self.judgeAttempt(ctx, self.client.Repo(record.RepoId), attempt)
		if err != nil {
			// A failed read never refuses the outstanding mutation.
			return nil, &evsUnsettledPushError{cause: err}
		}
		switch outcome {
		case evsQueueOutcomeCommitted:
			return &protocol.EvsPushReply{Version: version}, nil
		case evsQueueOutcomeDead:
			return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE}
		default:
			return nil, errEvsQueuePending
		}
	}
	return self.postRecord(ctx, writer, plan, record, attempt, uncertain)
}

// The store this attempt is sent to. A deposit seals on the head kept of the store as the device that holds it now, so
// the head an answer names is kept of that one: a plan made before the store moved whole still names its first holder. Nil
// where that is this device itself, whose heads are kept as those of a deposit it makes there (evs_deposit.go).
func (self *evsQueue) answeringSource(ctx context.Context) (*evsCacheStoreRef, error) {
	_, endpoint := self.client.http.withQueueEndpoint(ctx)
	if _, own := self.client.ownHolderOf(endpoint); own {
		return nil, nil
	}
	source, err := self.client.queueSource(endpoint)
	if err != nil {
		return nil, err
	}
	return &source, nil
}

// One POST per pump attempt. Do not let a new refusal close an earlier unanswered deposit: it may already have
// been accepted and consumed. A pending revocation is never a refusal of the statement.
func (self *evsQueue) postRecord(
	ctx context.Context, writer *recordWriter, plan *recordPushPlan, record *evsQueueRecord, attempt *evsQueueAttempt, uncertain bool,
) (*protocol.EvsPushReply, error) {
	wire := record.Record.Request
	if wire == nil || wire.ByteCount <= 0 {
		return nil, ErrEvsQueueContent
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	source, err := self.answeringSource(ctx)
	if err != nil {
		return nil, err
	}
	scope := evsScopeWrite
	if record.Record.Deposit {
		scope = evsScopeDeposit
	}
	call := &evsCall{
		route: recordEvsPushRoute, method: http.MethodPost, repoId: record.RepoId, role: scope,
		path:    "/evs/v1/repos/" + evsUrlId(record.RepoId) + recordEvsPushPathRest,
		rawBody: evsQueueRawFileBody(store, wire.name(evsQueueSentName(record.QueueId)+"record-"), wire.ByteCount),
		beforeSend: func() error {
			if err := self.client.checkQueuedSend(ctx); err != nil {
				return err
			}
			// A saved SENT request can skip the writer's normal send path. Recheck
			// here, after revocations but before marking the attempt uncertain.
			if err := writer.checkHistoryPlan(plan); err != nil {
				return err
			}
			// A kill before this boundary can still replay the saved, definitely unsent request. Once the
			// transport can see it, a restart must instead presume it could have committed.
			if attempt.ReplayUnapplied {
				attempt.ReplayUnapplied = false
				return self.keep(record)
			}
			return nil
		},
	}
	reply := &protocol.EvsPushReply{}
	err = self.client.http.callMessage(ctx, call, reply)
	if err == nil {
		return reply, nil
	}
	if errors.Is(err, errRecordHistoryHeld) {
		// The local gate ran before transport. Keep the exact previous attempt state,
		// including any uncertainty from an earlier POST.
		return nil, err
	}
	refusal, refused := EvsErrorOf(err)
	// A depositor reads no history, so only evs's own answer ends an attempt it lost: without that, a deposit whose holder
	// stayed away past the statement's time would be refused at each round, and hold every later change of this device.
	if !evsRefusalSettlesPush(err, attempt.PushId) &&
		(uncertain || evsPushMayHaveCommitted(err) || refused && refusal.PushId != nil && *refusal.PushId != attempt.PushId) {
		return nil, &evsUnsettledPushError{cause: err}
	}
	if errors.Is(err, errEvsQueueFirst) || errors.Is(err, errEvsQueueStoreChanged) || !refused || refusal.RefusesNothing() ||
		evsQueueStoreCutover(err) || EvsRefusalRefusesNothing(refusal.Code) {
		attempt.ReplayUnapplied = true
		if saveErr := self.keep(record); saveErr != nil {
			return nil, saveErr
		}
		return nil, err
	}
	if record.Record.Deposit && refusal.DepositHead != nil {
		repo := self.client.Repo(record.RepoId)
		if saveErr := repo.takeDepositHeadAt(source, attempt.RefId, refusal.DepositHead); saveErr != nil {
			return nil, saveErr
		}
	}
	return nil, err
}
