// The writer's push loop, on every leg: each log's journaled entries wait in a queue until a batch is due, then go to
// evs as one planned push to this sidecar's own stream, or one deposit, retried until it commits (§16.8's storage row,
// RECORD.md sections 5.3 and 5.4).
//
//	stream push   up to PushEntryCount entries, at most 64, or PushCoalesce of them, in one part with one slot object
//	              of their keys, 64 to a slot object, so a full object of 104 B rows stays inside 8 KiB; entries ordered
//	              by (writer, seq), each at its stream path, the stream's counter from 1 (record_route.go)
//	deposit       up to 64 entries or DepositByteCount, or DepositInterval of them, an entry past the bytes alone in a
//	              batch of its own (record_deposit.go); an approval-family entry or a run's coverage sends at once
//
// One plan is outstanding a log, so a writer's chain reaches evs in seq order, which a reader of its stream relies on
// and AdoptStream reads back. A plan is journaled (record_slot.go) before it first goes, so a retry after a kill is the
// same statement: the same push id, slot id, paths, rows and entry bytes, and evs answers it with the commit it made or
// the refusal it recorded (I-EVS-3). An outcome evs could not give, or a code that refuses nothing (128 and up), sends
// the same plan again after a backoff. A refusal that spends the push id (1 to 127) drops the plan and its entries wait
// for a new one, with a new push id, slot id and key indexes, and the same signed bytes: key_slot_id and key_index lie
// outside the signed header, so nothing is signed again (D-MCP-10, §16.8). A refusal of the paths (REF_MODE,
// PATH_CONFLICT) re-reads the stream's counter first. A path epoch that moved under a plan (412 PATH_EPOCH, or while the
// plan was read) refuses nothing of what it carries: the pass makes a new plan in the new epoch at once, as every other
// sender retokens (DESIGN-DETAILS 9.2.5), so a cut-over is no failure to whoever waits for a flush. A commit acknowledges the chain's journal records, writes the
// stream's counter and drops the plan, in that order, so a kill between leaves a plan whose retry answers the commit
// again, or one naming a seq already acknowledged, which reads as committed.
//
// Before signing a fresh direct entry on a binding, the writer reconciles the verified stream with its local head
// and replays pending work. Captures spool during startup. A deposit-only writer never reads the stream (§5.3).
//
// DESIGN-COMPUTE §24.5's session entries (CTXH-M11-02): a riding entry starts no batch of its own: it waits until an
// ordinary entry's batch is due, a turn's end releases it, or the ride interval passes, and goes in seq order with
// what it waits beside, so a header never waits behind a later entry. A body-apart entry's body rides in the push
// that carries its header, at s/<n>, the n of its e/<n>, unless its log's bodies are held: then the header goes alone,
// the plan says so, and once the push commits the body waits in bodies/<log_id>/<n>, before the journal record that
// held it is acknowledged. What waits there goes once the hold ends, in the order of its headers: beside the entries of
// a push that is due, else in a push of bodies alone, which has no entry and no slot (buildBodiesPlan). Whoever ends a
// hold signals the loop (releaseBodies), so nothing asks again and again, and a log that holds bodies is found again at
// a start. The
// files go once that push is settled. A deposit carries every entry whole, so a depositor holds no body.
//
// Barriers: record.push.before and record.push.after around each send, keyed by the log, with no lock held.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The queue names the plan, never the entry bodies. Only a remote Community binding assigns a queue id.
type recordPlanOrder struct {
	QueueId  Id                 `json:"queue_id"`
	Source   recordReceiptStore `json:"source"`
	Existing *Id                `json:"existing,omitempty"`
}

// The writer pump alone offers batches for deferred delivery. Direct deposits, including required read receipts,
// and approval notice writes still need an immediate answer from the holder.
type recordQueueBinding interface {
	bindRecordQueue(*recordWriter)
	newRecordOrder(context.Context) (context.Context, *recordPlanOrder, error)
	bindRecordOrder(context.Context, *recordPushPlan) (context.Context, error)
	confirmRecordAnswer(*recordWriter, *recordPushPlan) error
	dispatchRecord(context.Context, *recordWriter, *recordPushPlan) error
}

// Streams that say when this device next takes a key of a log, which a push that found none waits for.
type recordKeyWaits interface {
	// A channel closed once this device next holds a generation of repoId's keys, nil where its key client cannot say.
	keyTaken(repoId Id) <-chan struct{}
}

// Only installed on a private writer before its first bind. These
// operations never invoke an observer, take a writer lock or wait for
// admitted work. The existing ordinary writer has no admission owner.
type recordQueueAdmission interface {
	observeBinding(RecordStreams)
	enter(RecordStreams) bool
	leave()
}

// One log's entries on their way to evs. Fields are the writer's stateLock's.
type recordLogQueue struct {
	logId Id
	// this writer's sealed entries waiting for a plan, by seq, those whose sync is still to come among them
	waitingSeqEntries map[uint64]*RecordSealedEntry
	// ingested entries waiting for a plan (RECORD-M3-04), in the order ingested
	waitingIngested []*recordIngestedEntry
	// when the oldest waiting entry was queued, Unix milliseconds
	firstWaitingMillis int64
	// the waiting seqs that ride (DESIGN-COMPUTE §24.5), and when the oldest of them was queued
	ridingSeqs        map[uint64]bool
	firstRidingMillis int64
	// the newest seq of an entry that sends at once: a batch is due while a seq at or below it waits
	flushThroughSeq uint64
	// whether the log may have bodies in the body store, their headers committed: a push of bodies alone is looked for
	// then, once nothing holds them
	bodiesHeld bool
	// the newest seq of an entry a person waits for, a request or its answer: while one at or below it is not in evs
	// yet, the log goes again within AnswerRetryInterval
	awaitedThroughSeq uint64
	// closed once this device takes the key that the log's last attempt waits for, nil where it waits for none
	keyTaken <-chan struct{}
	// the plan outstanding, nil for none
	plan *recordPushPlan
	// the plan's own entries by seq, with their keys
	planSeqEntries map[uint64]*RecordSealedEntry
	attemptCount   int
	// no attempt before this, Unix milliseconds
	nextAttemptMillis int64
	// the stream's newest counter, once read
	counter       uint64
	counterLoaded bool
	// whether evs refused the log's last plan for its paths alone, so its entries go as soon as a new plan is made from a
	// fresh read of the stream
	pathsRefused bool
}

// The queue of logId, made on first use.
func (self *recordWriter) queueWithLock(logId Id) *recordLogQueue {
	queue, ok := self.logQueues[logId]
	if !ok {
		queue = &recordLogQueue{
			logId:             logId,
			waitingSeqEntries: map[uint64]*RecordSealedEntry{},
			planSeqEntries:    map[uint64]*RecordSealedEntry{},
			ridingSeqs:        map[uint64]bool{},
		}
		self.logQueues[logId] = queue
	}
	return queue
}

// Whether the queue holds anything a plan has not taken: an entry, or held bodies that may leave now.
func (self *recordLogQueue) waitingWithLock() bool {
	return 0 < len(self.waitingSeqEntries) || 0 < len(self.waitingIngested)
}

// How many waiting entries do not ride: the ones that make a batch due by count or time.
func (self *recordLogQueue) ordinaryWaitingWithLock() int {
	riding := 0
	for seq := range self.ridingSeqs {
		if _, ok := self.waitingSeqEntries[seq]; ok {
			riding += 1
		}
	}
	return len(self.waitingSeqEntries) - riding + len(self.waitingIngested)
}

// Forgets the riding seqs no longer waiting, and the riding wait once none is.
func (self *recordLogQueue) pruneRidingWithLock() {
	for seq := range self.ridingSeqs {
		if _, ok := self.waitingSeqEntries[seq]; !ok {
			delete(self.ridingSeqs, seq)
		}
	}
	if len(self.ridingSeqs) == 0 {
		self.firstRidingMillis = 0
	}
}

// Whether an entry that sends at once is waiting.
func (self *recordLogQueue) flushWaitingWithLock() bool {
	for seq := range self.waitingSeqEntries {
		if seq <= self.flushThroughSeq {
			return true
		}
	}
	return false
}

// Whether an entry a person waits for has not reached evs: it waits for a plan, or is in the one outstanding.
func (self *recordLogQueue) awaitedWaitingWithLock() bool {
	for _, seqEntries := range []map[uint64]*RecordSealedEntry{self.waitingSeqEntries, self.planSeqEntries} {
		for seq := range seqEntries {
			if seq <= self.awaitedThroughSeq {
				return true
			}
		}
	}
	return false
}

// The approvals a person answered here whose answer evs does not hold yet, in any log this writer pushes to. Read off the
// entries that wait, which the first call after a start reads back from the journal: the loop may not have run yet. A
// journal that cannot be read, as on a host that writes no record, names none.
func (self *recordWriter) unsentAnswers() map[Id]bool {
	if err := self.load(); err != nil {
		return map[Id]bool{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	approvalIds := map[Id]bool{}
	for _, queue := range self.logQueues {
		if !queue.awaitedWaitingWithLock() {
			continue
		}
		for _, seqEntries := range []map[uint64]*RecordSealedEntry{queue.waitingSeqEntries, queue.planSeqEntries} {
			for seq, entry := range seqEntries {
				if queue.awaitedThroughSeq < seq {
					continue
				}
				header, err := entry.Header()
				if err != nil || !recordKindAnswers(header.Kind()) {
					continue
				}
				body, err := RecordOpen(header, entry.SealedBody, entry.Key, entry.Salt)
				if err != nil {
					continue
				}
				if approvalId, ok := recordAnswerApprovalIdOf(header.Kind(), body); ok {
					approvalIds[approvalId] = true
				}
			}
		}
	}
	return approvalIds
}

// Marks an entry of kind at seq as one that sends at once, and as one a person waits for where it is one.
func (self *recordLogQueue) markKindWithLock(kind RecordKind, seq uint64) {
	if recordKindSendsAtOnce(kind) {
		self.flushThroughSeq = max(self.flushThroughSeq, seq)
	}
	if recordKindAwaited(kind) {
		self.awaitedThroughSeq = max(self.awaitedThroughSeq, seq)
	}
}

// Forgets the attempts that failed, so that the log goes at once.
func (self *recordLogQueue) clearBackoffWithLock() {
	self.attemptCount = 0
	self.nextAttemptMillis = 0
}

// The bytes the waiting entries take, as a deposit batch would carry them.
func (self *recordLogQueue) waitingByteCountWithLock() int {
	byteCount := 0
	for _, entry := range self.waitingSeqEntries {
		byteCount += len(entry.Signed) + int(entry.sealedBodyByteCount()) + RecordSlotRowByteCount
	}
	return byteCount
}

// Has the push loop look at logId's held bodies at once: each pushes to its s/<n> once there is room, whether or not the
// writer has another entry to send (DESIGN-COMPUTE §24.10's caps row).
func (self *recordWriter) releaseBodies(logId Id) {
	self.setBodiesHeld(logId, true)
	self.signal()
}

// Takes a journaled plan back after a restart: its own entries leave the waiting set for the plan. False when a seq
// it names is journaled no longer, which only a commit acknowledges: then its other seqs leave the waiting set too,
// for the caller to acknowledge.
func (self *recordLogQueue) adoptPlanWithLock(plan *recordPushPlan) bool {
	seqs := plan.ownSeqs()
	committed := slices.ContainsFunc(seqs, func(seq uint64) bool {
		_, ok := self.waitingSeqEntries[seq]
		return !ok
	})
	if committed {
		for _, seq := range seqs {
			delete(self.waitingSeqEntries, seq)
		}
		return false
	}
	for _, seq := range seqs {
		self.planSeqEntries[seq] = self.waitingSeqEntries[seq]
		delete(self.waitingSeqEntries, seq)
	}
	self.plan = plan
	return true
}

// Puts a sealed entry on its log's queue and wakes the loop, which sends a due batch or arms the queue's timer: a
// body-apart kind's rides (DESIGN-COMPUTE §24.5).
func (self *recordWriter) enqueue(route *recordRoute, sealed *RecordSealedEntry, kind RecordKind) {
	self.enqueueRiding(route, sealed, kind, kind.BodyApart())
}

// enqueue, a riding entry waiting for a batch an ordinary one makes due, ReleaseRides, or the ride interval.
func (self *recordWriter) enqueueRiding(route *recordRoute, sealed *RecordSealedEntry, kind RecordKind, rides bool) {
	self.support.journalAppended()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		queue := self.queueWithLock(route.logId)
		nowMillis := self.clock.Now().UnixMilli()
		queue.pruneRidingWithLock()
		if rides {
			if len(queue.ridingSeqs) == 0 {
				queue.firstRidingMillis = nowMillis
			}
			queue.ridingSeqs[sealed.Seq] = true
		} else {
			if queue.ordinaryWaitingWithLock() == 0 {
				queue.firstWaitingMillis = nowMillis
			}
			// an entry a failed sync took back may have ridden at this seq
			delete(queue.ridingSeqs, sealed.Seq)
		}
		queue.waitingSeqEntries[sealed.Seq] = sealed
		queue.markKindWithLock(kind, sealed.Seq)
		if recordKindAwaited(kind) {
			// a person asked or answered now, and the wait is that of attempts before it
			queue.clearBackoffWithLock()
		}
	}()
	self.signal()
}

// Lets plans take an append's entries once its wait answered err nil, and otherwise takes them out of their queues: a
// failed sync took them back, and their seqs go again.
func (self *recordWriter) settleAppend(appending *recordChainAppend, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range appending.entries {
		queue := self.queueWithLock(entry.LogId)
		if entry.appending != appending || queue.waitingSeqEntries[entry.Seq] != entry {
			continue
		}
		entry.appending = nil
		if err != nil {
			delete(queue.waitingSeqEntries, entry.Seq)
			delete(queue.ridingSeqs, entry.Seq)
			entry.Clear()
		}
	}
}

// Waits for the sync of every entry waiting in logId's queue now, so a plan can take them.
func (self *recordWriter) awaitWaiting(logId Id) {
	appendings := func() []*recordChainAppend {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		appendings := []*recordChainAppend{}
		for _, entry := range self.queueWithLock(logId).waitingSeqEntries {
			if entry.appending != nil && !slices.Contains(appendings, entry.appending) {
				appendings = append(appendings, entry.appending)
			}
		}
		return appendings
	}()
	for _, appending := range appendings {
		self.settleAppend(appending, appending.commit.Wait())
	}
}

// The waiting seqs a plan may take, ascending: those before the first that is not durable yet.
func (self *recordLogQueue) durableSeqsWithLock() []uint64 {
	seqs := slices.Sorted(maps.Keys(self.waitingSeqEntries))
	for i, seq := range seqs {
		if self.waitingSeqEntries[seq].appending != nil {
			return seqs[:i]
		}
	}
	return seqs
}

// Section 5.3's deposits row: the approval family goes at once, and so does a run's end, which its coverage marks.
func recordKindSendsAtOnce(kind RecordKind) bool {
	switch kind {
	case RecordKindApproval, RecordKindApprovalDecision, RecordKindApprovalCancel, RecordKindApprovalUse, RecordKindCoverage:
		return true
	}
	return false
}

// Whether a person waits for an entry: a request, whose card shows on no device before it is in evs, or its answer.
func recordKindAwaited(kind RecordKind) bool {
	return kind == RecordKindApproval || recordKindAnswers(kind)
}

// Whether an entry is an approver's answer to a request, which the requester waits for.
func recordKindAnswers(kind RecordKind) bool {
	return kind == RecordKindApprovalDecision || kind == RecordKindApprovalCancel
}

// The entries a stream push carries at most.
func recordPushEntryCount(settings *SidecarRecordSettings) int {
	return min(settings.PushEntryCount, DefaultEvsFormatSettings().SlotMaxKeyCount)
}

// How this sidecar reaches logId now, by the state's rights: its own stream as a consented writer of a vault, or as a
// device that keeps one in a team log (recordKeepsStream), which has no owner to consent; else deposits. An agents'
// enclave writes its own stream in its sponsor's vault by the grant of its admission, which is no device's consent.
// False when it may do neither, and its entries wait.
func recordLogMode(auth RecordAuthView, sidecarId Id, logId Id) (bool, bool) {
	if recordIsTeamLog(auth, logId) {
		if recordKeepsStream(auth, sidecarId, logId) {
			return false, true
		}
		if auth.Deposits(logId, sidecarId) && !auth.ReceiptOnly(logId, sidecarId) {
			return true, true
		}
		return false, false
	}
	if auth.Consented(logId, sidecarId) && auth.Writes(logId, sidecarId) {
		return false, true
	}
	if _, vault, ok := recordProgramRunnerVault(auth, sidecarId); ok && vault == logId {
		return false, true
	}
	if auth.Deposits(logId, sidecarId) && !auth.ReceiptOnly(logId, sidecarId) {
		return true, true
	}
	return false, false
}

// Whether a batch is due: full, past its interval, or holding an entry that sends at once; a riding entry by the ride
// interval alone, or as any where none is set.
func (self *recordWriter) dueWithLock(queue *recordLogQueue, deposit bool, nowMillis int64, force bool) bool {
	if !queue.waitingWithLock() {
		return false
	}
	if force || queue.flushWaitingWithLock() {
		return true
	}
	queue.pruneRidingWithLock()
	if 0 < len(queue.ridingSeqs) {
		ridden := time.Duration(nowMillis-queue.firstRidingMillis) * time.Millisecond
		if 0 < self.rideInterval && self.rideInterval <= ridden {
			return true
		}
		if self.rideInterval <= 0 && queue.ordinaryWaitingWithLock() == 0 {
			// no ride interval: a riding entry goes as any
			return self.ordinaryDueWithLock(queue, deposit, len(queue.waitingSeqEntries), ridden)
		}
	}
	ordinary := queue.ordinaryWaitingWithLock()
	if ordinary == 0 {
		return false
	}
	waited := time.Duration(nowMillis-queue.firstWaitingMillis) * time.Millisecond
	return self.ordinaryDueWithLock(queue, deposit, ordinary, waited)
}

// Whether count ordinary entries, the oldest waiting waited, make a batch due.
func (self *recordWriter) ordinaryDueWithLock(queue *recordLogQueue, deposit bool, count int, waited time.Duration) bool {
	if deposit {
		return recordDepositEntryCount <= count || self.settings.DepositByteCount <= queue.waitingByteCountWithLock() ||
			self.settings.DepositInterval <= waited
	}
	return recordPushEntryCount(self.settings) <= count || self.settings.PushCoalesce <= waited
}

// The logs with a queue, in id order, so a pump visits them alike every time.
func (self *recordWriter) queueLogIds() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	logIds := make([]Id, 0, len(self.logQueues))
	for logId := range self.logQueues {
		logIds = append(logIds, logId)
	}
	slices.SortFunc(logIds, func(a Id, b Id) int { return a.Cmp(b) })
	return logIds
}

// Carries journals to evs under the record's run lock, calling tend at each pass before pumping. A wake taken as ctx
// ends starts no pass, so nothing is tended, drained from the spool or planned past the end.
func (self *recordWriter) run(ctx context.Context, tend func(ctx context.Context)) {
	// this one goroutine serves every log, so no pass stands still for a key made past what this device has read
	ctx = withoutGkmPinWait(ctx)
	var captureDelay time.Duration
	// select takes either of its ready cases at random: a wake taken as ctx ended reads as the end
	for ctx.Err() == nil {
		endPass := self.beginPass()
		if tend != nil {
			tend(ctx)
		}
		self.atStep("sealing the spool")
		if self.backlogged() && self.drainDue() {
			if err := self.drainSpool(ctx); err != nil && self.log.V(1).Enabled() {
				self.log.Infof("[record]the spool is not drained: %s", err)
			}
		}
		self.atStep("sending")
		if err := self.pump(ctx, false); err != nil {
			// its entries stay in the journal's queue, in order and never evicted, until the store can be reached
			noteStoreWait(self.log, self.clock)
			if self.log.V(1).Enabled() {
				self.log.Infof("[record]a push did not commit: %s", err)
			}
		}
		endPass()
		if ctx.Err() != nil {
			// a writer that ended as the pass ran asks the clock for nothing
			return
		}
		if self.captureBlocksPump() {
			// An unresolved capture stops load before any log can advance. There may be no queue
			// yet, or a queue already due whose deadline would wake this loop continuously.
			captureDelay = self.waitCaptureRetry(ctx, captureDelay)
			continue
		}
		captureDelay = 0
		stop := func() bool { return false }
		if wakeAt, ok := self.nextWake(); ok {
			// for that time itself (QD-1425); signal never blocks, so a time already reached may signal here
			stop = ClockAfterFuncAt(self.clock, wakeAt, self.signal)
		}
		endKeyWaits := self.followKeyWaits(ctx)
		select {
		case <-ctx.Done():
		case <-self.wake:
		}
		endKeyWaits()
		stop()
	}
}

// Sample outside the queue lock. No writer lock is held while waiting on the clock.
func (self *recordWriter) captureBlocksPump() bool {
	self.sealLock.RLock()
	defer self.sealLock.RUnlock()
	return self.capturePending
}

// Use the push retry bounds, doubling without overflowing a duration. Ordinary writer calls can
// still resolve the capture immediately. A wake from the failed attempt itself cannot skip the wait.
func (self *recordWriter) waitCaptureRetry(ctx context.Context, previous time.Duration) time.Duration {
	delay, limit := self.settings.PushCoalesce, self.settings.DepositInterval
	if delay <= 0 {
		delay = defaultSidecarRecordSettings().PushCoalesce
	}
	if limit <= 0 {
		limit = delay
	}
	if previous > 0 {
		delay = previous + min(previous, limit-previous)
	}
	delay = min(delay, limit)
	due := make(chan struct{})
	stop := ClockAfterFuncAt(self.clock, self.clock.Now().Add(delay), func() { close(due) })
	defer stop()
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-due:
			return delay
		case <-self.wake:
			if !self.captureBlocksPump() {
				return 0
			}
		}
	}
}

// When a queue is due or a retry may go, false when nothing waits.
func (self *recordWriter) nextWake() (time.Time, bool) {
	auth := self.auth()
	nowMillis := self.clock.Now().UnixMilli()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var next int64
	found := false
	consider := func(atMillis int64) {
		if !found || atMillis < next {
			next = atMillis
			found = true
		}
	}
	for _, queue := range self.logQueues {
		switch {
		case queue.plan != nil:
			consider(queue.nextAttemptMillis)
		case queue.waitingWithLock():
			deposit, ok := recordLogMode(auth, self.sidecarId, queue.logId)
			interval := self.settings.PushCoalesce
			if deposit || !ok {
				interval = self.settings.DepositInterval
			}
			queue.pruneRidingWithLock()
			at := int64(-1)
			if 0 < queue.ordinaryWaitingWithLock() {
				at = queue.firstWaitingMillis + interval.Milliseconds()
			}
			if 0 < len(queue.ridingSeqs) {
				rideAt := queue.firstRidingMillis + interval.Milliseconds()
				if 0 < self.rideInterval {
					rideAt = queue.firstRidingMillis + self.rideInterval.Milliseconds()
				}
				if at < 0 || rideAt < at {
					at = rideAt
				}
			}
			if queue.flushWaitingWithLock() {
				at = nowMillis
			}
			consider(max(at, queue.nextAttemptMillis))
		case queue.bodiesHeld && nowMillis < queue.nextAttemptMillis:
			// a push of bodies alone was refused; what still holds them back wakes the loop when it ends
			consider(queue.nextAttemptMillis)
		}
	}
	if self.spoolBacklog && 0 < self.drainRetryMillis {
		consider(self.drainRetryMillis)
	}
	if self.vaultWanted && self.vaultFiler != nil && 0 < self.vaultRetryMillis {
		consider(self.vaultRetryMillis)
	}
	if 0 < self.ingestRetryMillis {
		consider(self.ingestRetryMillis)
	}
	if !found {
		return time.Time{}, false
	}
	return time.UnixMilli(next), true
}

// Pushes and deposits everything queued now, ignoring backoff; the first failure, or an error where a log's entries can go
// no way now. An entry sealed once its log was sent, as a run that writes on seals it, is not this flush's: it is
// journaled, and the loop's next pass sends it.
func (self *recordWriter) Flush(ctx context.Context) error {
	return self.pump(ctx, true)
}

// Flush, which ends once sent holds: what others recorded since waits for the loop's next pass, and where another pass
// took the caller's entries along nothing is sent. Many agents that close at once so share their pushes, and none waits
// for what the others go on recording.
func (self *recordWriter) flushUntil(ctx context.Context, sent func() bool) error {
	return self.pumpUntil(ctx, true, sent)
}

// One pass over every queue: each due log sends plans until one fails or nothing is due. A log whose key was made past
// what this device has read holds up no other: it goes again at its next attempt.
func (self *recordWriter) pump(ctx context.Context, force bool) error {
	return self.pumpUntil(ctx, force, func() bool { return false })
}

// pump, which ends between two pushes once enough holds.
func (self *recordWriter) pumpUntil(ctx context.Context, force bool, enough func() bool) error {
	ctx = withoutGkmPinWait(ctx)
	self.pumpLock.Lock()
	defer self.pumpLock.Unlock()
	if enough() {
		return nil
	}
	if owner := self.privateQueue; owner != nil {
		if !owner.enter(self.boundStreams()) {
			return ErrRecordStreamsUnavailable
		}
		defer owner.leave()
	}
	if err := self.load(); err != nil {
		return err
	}
	errs := []error{}
	for _, logId := range self.queueLogIds() {
		if enough() {
			break
		}
		self.atStep("sending log " + logId.String())
		if deposit, ok := recordLogMode(self.auth(), self.sidecarId, logId); ok && !deposit {
			if err := self.adopt(ctx, logId); err != nil {
				self.backoff(logId)
				self.noteHold(ctx, RecordHoldPush, logId, err)
				if errors.Is(err, ErrGkmUnavailable) && !self.queued(logId) {
					// a log whose key did not come yet, as a Team's directory on a phone just added, holds up none of
					// what is queued: a draft for it waits in the spool, whose drain says so
					continue
				}
				errs = append(errs, err)
				continue
			}
		}
		for !enough() {
			if err := ctx.Err(); err != nil {
				return err
			}
			progressed, err := recordSendPastPathEpochs(ctx, logId, force, self.pumpLog)
			if err == nil && !progressed {
				progressed, err = recordSendPastPathEpochs(ctx, logId, force, self.pumpHeldBodies)
			}
			if err != nil {
				self.noteHold(ctx, RecordHoldPush, logId, err)
				errs = append(errs, err)
				break
			}
			if !progressed {
				if !self.queued(logId) {
					self.clearHold(RecordHoldPush, logId)
				}
				break
			}
			self.clearHold(RecordHoldPush, logId)
		}
	}
	return errors.Join(errs...)
}

// How many path epochs one send of a log is planned again past, as EvsSettings.PushRebuildCount bounds every other push.
const recordPathEpochRetryCount = 8

// Whether err says that the ref's path epoch moved under a plan, whose push then never commits, since an epoch only rises.
// Not where an earlier send of the same push may have committed: that one is asked about under its own push id.
func recordPathEpochMoved(err error) bool {
	var unsettled *evsUnsettledPushError
	if err == nil || errors.As(err, &unsettled) {
		return false
	}
	code, refused := RecordStreamRefusalCode(err)
	return errors.Is(err, errEvsPlanEpochMoved) || (refused && code == protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH)
}

// One send of logId by send, a pumpLog or pumpHeldBodies, made again at once each time the path epoch moved under it: a
// removed device's vault is mapped to new tokens within a second of the removal, which is when the entry that says so is
// written.
func recordSendPastPathEpochs(ctx context.Context, logId Id, force bool, send func(ctx context.Context, logId Id, force bool) (bool, error)) (bool, error) {
	for moved := 0; ; moved += 1 {
		// what a moved epoch refused was due, whatever the backoff its refusal set
		progressed, err := send(ctx, logId, force || 0 < moved)
		if ctx.Err() != nil || recordPathEpochRetryCount <= moved || !recordPathEpochMoved(err) {
			return progressed, err
		}
	}
}

// Whether logId holds anything on its way to evs.
func (self *recordWriter) queued(logId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	queue := self.queueWithLock(logId)
	return queue.plan != nil || queue.waitingWithLock()
}

// Sends logId's plan, building one when a batch is due: true once a plan committed.
func (self *recordWriter) pumpLog(ctx context.Context, logId Id, force bool) (bool, error) {
	auth := self.auth()
	deposit, ok := recordLogMode(auth, self.sidecarId, logId)
	nowMillis := self.clock.Now().UnixMilli()
	plan, waiting := func() (*recordPushPlan, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		queue := self.queueWithLock(logId)
		if !force && nowMillis < queue.nextAttemptMillis {
			return nil, false
		}
		if queue.plan != nil {
			return queue.plan, false
		}
		return nil, self.dueWithLock(queue, deposit, nowMillis, force)
	}()
	if plan == nil {
		if !waiting {
			return false, nil
		}
		if !ok {
			// waits, backing off, so the loop does not wake for it at once again
			self.backoff(logId)
			return false, fmt.Errorf("record: log %s takes neither this sidecar's stream nor its deposits now", logId)
		}
		self.awaitWaiting(logId)
		if !func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.queueWithLock(logId).waitingWithLock()
		}() {
			// a failed sync took back all that waited
			return false, nil
		}

		built, err := self.buildPlan(ctx, auth, logId, deposit)
		if err != nil {
			self.backoff(logId)
			return false, err
		}
		if built == nil {
			// what waits cannot go this way now, such as ingested entries once this device only deposits
			waits := func() bool {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				return self.queueWithLock(logId).waitingWithLock()
			}()
			if waits {
				self.backoff(logId)
				if force {
					return false, fmt.Errorf("record: log %s still has entries to send", logId)
				}
			}
			return false, nil
		}
		plan = built
	}
	return self.dispatch(ctx, plan)
}

// Sends the bodies held of logId in a push of their own once nothing holds them: true once one committed. Called where
// pumpLog had nothing to send, so no entry of the log is due and no plan outstanding, or its next attempt is not yet due.
// The start's own pass (adopt) sends none: a fresh signature waits for signed entries alone.
func (self *recordWriter) pumpHeldBodies(ctx context.Context, logId Id, force bool) (bool, error) {
	auth := self.auth()
	if deposit, ok := recordLogMode(auth, self.sidecarId, logId); deposit || !ok {
		return false, nil
	}
	nowMillis := self.clock.Now().UnixMilli()
	if !func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		queue := self.queueWithLock(logId)
		return queue.bodiesHeld && queue.plan == nil && (force || queue.nextAttemptMillis <= nowMillis)
	}() {
		return false, nil
	}
	plan, err := self.buildBodiesPlan(ctx, auth, logId)
	if err != nil {
		self.backoff(logId)
		return false, err
	}
	if plan == nil {
		return false, nil
	}
	return self.dispatch(ctx, plan)
}

// Sends an installed plan by the binding's queue where it has one, else at once: true once it committed. One that would tell the store of
// a run it knows nothing of asks it something else first (record_untold.go).
func (self *recordWriter) dispatch(ctx context.Context, plan *recordPushPlan) (bool, error) {
	err := func() error {
		if err := self.tellPlan(ctx, plan); err != nil {
			// nothing of the plan went
			self.backoff(plan.LogId)
			return err
		}
		if binding, ok := self.boundStreams().(recordQueueBinding); ok {
			return binding.dispatchRecord(ctx, self, plan)
		}
		if plan.Order != nil {
			self.backoff(plan.LogId)
			return ErrRecordStreamsUnavailable
		}
		return self.sendDirect(ctx, plan)
	}()
	self.noteKeyWait(plan.LogId, err)
	return err == nil, err
}

// Notes what logId's attempt, which ended with err, waits for: with ErrGkmWait a key that another device turns, so the
// log goes again as soon as this one takes it (followKeyWaits). Taken from after the attempt, whose own look at gkm may
// close an earlier channel, so an attempt never wakes the loop for itself; a key that came in between is met at the
// log's next attempt.
func (self *recordWriter) noteKeyWait(logId Id, err error) {
	var taken <-chan struct{}
	if errors.Is(err, ErrGkmWait) {
		if waits, ok := self.boundStreams().(recordKeyWaits); ok {
			taken = waits.keyTaken(logId)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.queueWithLock(logId).keyTaken = taken
}

// Follows the keys that logs wait for until end, which joins what it started. A key taken ends its log's wait after
// failed tries, as a person's request does, and wakes the loop.
func (self *recordWriter) followKeyWaits(ctx context.Context) (end func()) {
	waits := map[Id]<-chan struct{}{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for logId, queue := range self.logQueues {
			if queue.keyTaken != nil {
				waits[logId] = queue.keyTaken
			}
		}
	}()
	ctx, cancel := context.WithCancel(ctx)
	var followers sync.WaitGroup
	for logId, taken := range waits {
		followers.Go(func() {
			select {
			case <-taken:
			case <-ctx.Done():
				return
			}
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				queue := self.queueWithLock(logId)
				queue.keyTaken = nil
				queue.clearBackoffWithLock()
			}()
			self.signal()
		})
	}
	return func() {
		cancel()
		followers.Wait()
	}
}

// Hosted, local and test bindings use the writer's ordinary refusal and commit paths.
func (self *recordWriter) sendDirect(ctx context.Context, plan *recordPushPlan) error {
	commit, err := self.send(ctx, plan)
	if err != nil {
		self.refused(plan, err)
		return err
	}
	return self.committed(plan, commit)
}

// The writer's pump serializes changes to an installed plan.
func (self *recordWriter) currentPlan(logId Id) *recordPushPlan {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.queueWithLock(logId).plan
}

// Reconciles the verified stream head and resends all already signed work before enabling fresh signatures. The
// caller holds pumpLock. Read the stream before replay so a restored older batch cannot obscure its higher head.
func (self *recordWriter) adopt(ctx context.Context, logId Id) error {
	if func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.adoptedLogs[logId]
	}() {
		return nil
	}
	streams := self.boundStreams()
	plan := self.currentPlan(logId)
	if binding, ok := streams.(recordQueueBinding); ok {
		var err error
		ctx, err = binding.bindRecordOrder(ctx, plan)
		if err != nil {
			return err
		}
	} else if plan != nil && plan.Order != nil {
		return ErrRecordStreamsUnavailable
	}
	read, err := self.chain.readWriterStream(ctx, streams, logId, self.identityPublicKey)
	raised := false
	if err == nil && read.head != nil {
		raised, err = func() (bool, error) {
			self.sealLock.Lock()
			defer self.sealLock.Unlock()
			if err := self.finishCaptureWithLock(); err != nil {
				return false, err
			}
			return self.chain.Adopt(logId, *read.head)
		}()
		if err == nil {
			err = self.settleRestoredEntries(ctx, logId, read.head.Seq)
		}
	}
	if errors.Is(err, ErrRecordChainForked) {
		// A conflicting head stops fresh signatures and replay on this binding.
		self.log.Warningf("[record]this writer's chain in log %s forks its stream's", logId)
		self.raise(SidecarRecordAlarmChainFork, logId, &self.sidecarId)
	}
	if err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		queue := self.queueWithLock(logId)
		queue.counter = max(queue.counter, read.counter)
		queue.counterLoaded = true
	}()
	if raised {
		self.log.Warningf("[record]log %s's stream is ahead of this writer's journal; the chain continues from it", logId)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		progress, err := recordSendPastPathEpochs(ctx, logId, true, self.pumpLog)
		if err != nil {
			return err
		}
		if !progress {
			break
		}
	}
	self.clearHold(RecordHoldPush, logId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.adoptedLogs[logId] = true
	// the stream answers again: what is queued next does not wait out the attempts that failed before
	self.queueWithLock(logId).clearBackoffWithLock()
	return nil
}

// Schedules the next attempt at logId: PushCoalesce, doubling to DepositInterval (their comments), or to
// AnswerRetryInterval while a person's request or answer waits.
func (self *recordWriter) backoff(logId Id) {
	nowMillis := self.clock.Now().UnixMilli()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	queue := self.queueWithLock(logId)
	queue.attemptCount += 1
	limit := self.settings.DepositInterval
	if queue.awaitedWaitingWithLock() && 0 < self.settings.AnswerRetryInterval {
		limit = min(limit, self.settings.AnswerRetryInterval)
	}
	delay := self.settings.PushCoalesce
	for i := 1; i < queue.attemptCount && delay < limit; i += 1 {
		delay *= 2
	}
	delay = min(delay, limit)
	queue.nextAttemptMillis = nowMillis + delay.Milliseconds()
}

// A local hold is neither a server refusal nor a reason to replace a durable plan.
var errRecordHistoryHeld = errors.New("record: history waits for available holder capacity")

// The Community history bytes logId may still send before the stop threshold, 0 where history waits, and -1 where no
// such limit applies (hosted stores, or no session component installed the gate).
func (self *recordWriter) historyBytesLeft(logId Id) int64 {
	self.stateLock.Lock()
	room := self.historyRoom
	self.stateLock.Unlock()
	if room == nil {
		return -1
	}
	return room(logId)
}

// An ingested session entry travels in the keeper's plan outside the writer's own journal.
// Conservatively count the whole deposited entry, reading only its size.
func (self *recordPushPlan) afterIngested(room int64) int64 {
	if room <= 0 {
		return room
	}
	for _, entry := range self.Entries {
		ingested := entry.Ingested
		if ingested == nil || entry.BodyPath == "" {
			continue
		}
		size := int64(len(ingested.Entry))
		if ingested.blob != nil {
			size = ingested.blob.Size()
		} else if ingested.EntryFile != "" {
			size = ingested.EntryByteCount
		}
		if size <= 0 || size >= room {
			return 0
		}
		room -= size
	}
	return room
}

// A deposit carries every body inline. On a stream a withheld header can always go,
// but a plan carrying its body or a previously held payload must still fit at dispatch.
func (self *recordWriter) planCarriesHistory(plan *recordPushPlan) bool {
	if len(plan.Bodies) != 0 {
		return true
	}
	if plan.Deposit {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entries := self.queueWithLock(plan.LogId).planSeqEntries
		for _, entry := range plan.Entries {
			if sealed := entries[entry.Seq]; sealed == nil || sealed.BodyApart {
				return true
			}
		}
		return false
	}
	for _, entry := range plan.Entries {
		if entry.BodyPath != "" {
			return true
		}
	}
	return false
}

// Recheck even saved plans. Reject the whole plan without changing its entries, queue
// position, signed wire request, or attempt identity. Acknowledgement never calls this.
func (self *recordWriter) checkHistoryPlan(plan *recordPushPlan) error {
	if !self.planCarriesHistory(plan) {
		return nil
	}
	available := self.historyBytesLeft(plan.LogId)
	room := plan.afterIngested(available)
	if room < 0 {
		return nil
	}
	if room == 0 {
		return errRecordHistoryHeld
	}
	for _, body := range plan.Bodies {
		held, err := self.readHeldBody(plan.LogId, body.Counter)
		if err != nil {
			return err
		}
		if held.Seq != body.Seq || held.byteCount() <= 0 {
			return ErrRecordChainCorrupt
		}
		if held.byteCount() >= room {
			return errRecordHistoryHeld
		}
		room -= held.byteCount()
	}
	// Own bodies already occupy journal space at admission. Count their sealed bytes
	// after commit too, until a new sample can include them. Held bodies are extra.
	count := available - room
	self.stateLock.Lock()
	entries := self.queueWithLock(plan.LogId).planSeqEntries
	for _, entry := range plan.Entries {
		if own := entries[entry.Seq]; own != nil {
			count += min(int64(len(own.Signed)), math.MaxInt64-count)
			if !entry.BodyHeld {
				count += min(own.sealedBodyByteCount(), math.MaxInt64-count)
			}
		}
	}
	self.stateLock.Unlock()
	plan.historyBytes = count
	return nil
}

// Sends a plan as its push or deposit, between record.push's barriers.
func (self *recordWriter) send(ctx context.Context, plan *recordPushPlan) (*RecordStreamCommit, error) {
	streams := self.boundStreams()
	hookKey := recordChainIdText(plan.LogId)
	if plan.Deposit {
		deposit, release, err := self.depositOf(plan)
		if err != nil {
			return nil, err
		}
		// the batch holds its entries' keys and salts, and its bodies' blobs, until the deposit has gone
		defer release()
		testHookBarrier("record.push.before", hookKey)
		if err := self.checkHistoryPlan(plan); err != nil {
			return nil, err
		}
		commit, err := streams.Deposit(ctx, plan.LogId, deposit)
		testHookBarrier("record.push.after", hookKey)
		return commit, err
	}
	push, release, err := self.pushOf(plan)
	if err != nil {
		return nil, err
	}
	defer release()
	testHookBarrier("record.push.before", hookKey)
	if err := self.checkHistoryPlan(plan); err != nil {
		return nil, err
	}
	commit, err := streams.Append(ctx, plan.LogId, push)
	testHookBarrier("record.push.after", hookKey)
	return commit, err
}

// The push a stream plan sends: the same bytes on every attempt, and what releases the blobs it made for them once
// the push has gone, all under the push's one BlobBudget, past which they spill to the sealed scratch store. An
// ingested entry journaled apart goes from its blob, re-slotted a field at a time into a blob of its own, its body a
// view of it; a sealed body in its journal or held file goes as a blob read back from that file; so nothing here holds
// one whole (owner decision 815).
func (self *recordWriter) pushOf(plan *recordPushPlan) (*RecordStreamPush, func(), error) {
	entries := func() map[uint64]*RecordSealedEntry {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.queueWithLock(plan.LogId).planSeqEntries
	}()
	push := &RecordStreamPush{
		PushId:          plan.PushId,
		WriterSidecarId: self.sidecarId,
		SlotId:          plan.SlotId,
		AuthPin:         plan.authPin(),
	}
	budget := NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount)
	made := []*Blob{}
	release := func() {
		for _, blob := range made {
			blob.Close()
		}
	}
	for _, planEntry := range plan.Entries {
		var row []byte
		var entryBytes []byte
		if planEntry.Ingested != nil && planEntry.Ingested.EntryFile != "" {
			source := planEntry.Ingested.blob
			if source == nil {
				read, err := self.readIngestedEntry(planEntry.Ingested, budget)
				if err != nil {
					release()
					return nil, nil, err
				}
				made = append(made, read)
				source = read
			}
			entry, body, err := recordEntryReslotSource(self.store, budget, source, &plan.SlotId, planEntry.KeyIndex, planEntry.BodyPath != "")
			if err != nil {
				release()
				return nil, nil, err
			}
			made = append(made, entry)
			joined, err := RecordSlotRowJoin(planEntry.Ingested.Key, planEntry.Ingested.Salt)
			if err != nil {
				release()
				return nil, nil, err
			}
			if body != nil {
				push.Bodies = append(push.Bodies, &RecordStreamBody{Path: planEntry.BodyPath, Body: body})
			}
			push.SlotRows = append(push.SlotRows, &RecordSlotRow{KeyIndex: planEntry.KeyIndex, Row: joined})
			push.Entries = append(push.Entries, &RecordStreamEntry{Path: planEntry.Path, Entry: entry})
			continue
		}
		if planEntry.Ingested != nil && planEntry.BodyPath != "" {
			// DESIGN-COMPUTE §24.5: a deposited session entry, whole in its deposit, filed apart here as its
			// writer would have
			apart, body, err := recordEntrySplitApart(planEntry.Ingested.Entry, &plan.SlotId, planEntry.KeyIndex)
			if err != nil {
				release()
				return nil, nil, err
			}
			joined, err := RecordSlotRowJoin(planEntry.Ingested.Key, planEntry.Ingested.Salt)
			if err != nil {
				release()
				return nil, nil, err
			}
			entryBytes = apart
			row = joined
			push.Bodies = append(push.Bodies, &RecordStreamBody{Path: planEntry.BodyPath, Body: BlobOf(body)})
		} else if planEntry.Ingested != nil {
			reslotted, err := recordEntryReslot(planEntry.Ingested.Entry, &plan.SlotId, planEntry.KeyIndex)
			if err != nil {
				release()
				return nil, nil, err
			}
			joined, err := RecordSlotRowJoin(planEntry.Ingested.Key, planEntry.Ingested.Salt)
			if err != nil {
				release()
				return nil, nil, err
			}
			entryBytes = reslotted
			row = joined
		} else {
			sealed := entries[planEntry.Seq]
			if sealed == nil {
				release()
				return nil, nil, fmt.Errorf("%w: plan of log %s names seq %d, which it does not hold", ErrRecordChainCorrupt, plan.LogId, planEntry.Seq)
			}
			entryBytes = sealed.EntryBytes(&plan.SlotId, planEntry.KeyIndex)
			row = sealed.SlotRow(planEntry.KeyIndex).Row
			if planEntry.BodyPath != "" {
				var body BlobSource = BlobOf(sealed.BodyBytes())
				if sealed.bodyFile != nil {
					// in its journal-body file: read back into a blob of the push's
					read, err := recordReadFileBlob(self.store, budget, sealed.bodyFile)
					if err != nil {
						release()
						return nil, nil, err
					}
					made = append(made, read)
					body = read
				}
				push.Bodies = append(push.Bodies, &RecordStreamBody{Path: planEntry.BodyPath, Body: body})
			}
		}
		push.SlotRows = append(push.SlotRows, &RecordSlotRow{KeyIndex: planEntry.KeyIndex, Row: row})
		push.Entries = append(push.Entries, &RecordStreamEntry{Path: planEntry.Path, Entry: BlobOf(entryBytes)})
	}
	for _, planBody := range plan.Bodies {
		held, err := self.readHeldBody(plan.LogId, planBody.Counter)
		if err != nil {
			release()
			return nil, nil, err
		}
		var body BlobSource = BlobOf(held.SealedBody)
		if file := held.file(); file != nil {
			// in its held file: read back into a blob of the push's
			read, err := recordReadFileBlob(self.store, budget, file)
			if err != nil {
				release()
				return nil, nil, err
			}
			made = append(made, read)
			body = read
		}
		push.Bodies = append(push.Bodies, &RecordStreamBody{Path: planBody.Path, Body: body})
	}
	slices.SortFunc(push.SlotRows, func(a *RecordSlotRow, b *RecordSlotRow) int {
		return cmp.Compare(a.KeyIndex, b.KeyIndex)
	})
	return push, release, nil
}

// What evs answered instead of a commit: the same plan again later, or, for a refusal that spends the push id, its
// entries back to wait for a new plan.
func (self *recordWriter) refused(plan *recordPushPlan, err error) {
	code, refusal := RecordStreamRefusalCode(err)
	if !refusal || EvsRefusalRefusesNothing(code) {
		self.backoff(plan.LogId)
		return
	}
	self.log.Warningf("[record]log %s refused a push: %s", plan.LogId, err)
	if removeErr := self.chain.removeFiles(recordPlanName(plan.LogId)); removeErr != nil {
		// the plan stays journaled and goes again, to the same refusal, until its file goes
		self.backoff(plan.LogId)
		return
	}
	// the ingested entries wait again, one journaled apart in the blob the plan held or its file read back, and the
	// files go after the plan
	ingested := []*recordIngestedEntry{}
	for _, planEntry := range plan.Entries {
		if planEntry.Ingested == nil {
			continue
		}
		if waiting, ok := self.waitingIngestedOf(planEntry.Ingested); ok {
			ingested = append(ingested, waiting)
		}
	}
	self.settleIngestedEntries(plan)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		queue := self.queueWithLock(plan.LogId)
		for seq, entry := range queue.planSeqEntries {
			queue.waitingSeqEntries[seq] = entry
		}
		queue.planSeqEntries = map[uint64]*RecordSealedEntry{}
		queue.waitingIngested = append(ingested, queue.waitingIngested...)
		queue.plan = nil
		if code == protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE || code == protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT {
			queue.counterLoaded = false
			queue.pathsRefused = true
		}
	}()
	self.backoff(plan.LogId)
}

// What flush, a pass over the queues, answers, run again where evs refused a plan of one of logIds for its paths alone
// (LandReplanCount): the push was built on a head that another push of this device had moved by the time it came, as the
// one that opens a new path epoch does, and nothing else stands in its way. It ends once landed holds, and at any other
// failure, which the writer's loop goes on from.
func (self *recordWriter) flushReplanned(ctx context.Context, logIds []Id, landed func() bool, flush func() error) error {
	for try := 0; ; try += 1 {
		err := flush()
		if err == nil || landed() || ctx.Err() != nil || self.settings.LandReplanCount <= try || !self.pathsRefused(logIds) {
			return err
		}
	}
}

// Whether one of logIds waits for a new plan because of its last one's paths alone.
func (self *recordWriter) pathsRefused(logIds []Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(logIds, func(logId Id) bool {
		queue, ok := self.logQueues[logId]
		return ok && queue.pathsRefused
	})
}

// A plan committed: the chain's records acknowledged, the counter written, the plan dropped, then the hooks.
func (self *recordWriter) committed(plan *recordPushPlan, commit *RecordStreamCommit) error {
	if plan.historyBytes > 0 && !plan.historyCharged {
		self.stateLock.Lock()
		charge := self.historyCommit
		self.stateLock.Unlock()
		if charge != nil {
			charge(plan.historyBytes)
		}
		plan.historyCharged = true
	}
	if plan.Deposit {
		// kept before the plan is acknowledged, so a failure sends the plan again, to the same commit (D-MCP-10)
		if err := self.keepDeposit(plan, commit); err != nil {
			self.backoff(plan.LogId)
			return err
		}
	}
	if err := self.finishCommittedPlan(plan); err != nil {
		return err
	}
	if self.log.V(2).Enabled() {
		self.log.Infof("[record]log %s took %d entries at version %d", plan.LogId, len(plan.Entries), commit.Version)
	}
	return nil
}

// Hands a committed deposit to the depositor's keeper (record_mirror.go): the batch as it went, kept until an
// ingester's mark passes it, as a source the keeper reads during the call alone, a body in it never whole (owner
// decision 815). No keeper keeps nothing.
func (self *recordWriter) keepDeposit(plan *recordPushPlan, commit *RecordStreamCommit) error {
	keeper := func() func(logId Id, commit *RecordStreamCommit, batch BlobSource) error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.depositKeeper
	}()
	if keeper == nil {
		return nil
	}
	deposit, release, err := self.depositOf(plan)
	if err != nil {
		return err
	}
	// the batch holds its entries' keys and salts, which the release wipes
	defer release()
	return keeper(plan.LogId, commit, deposit.Batch)
}

// Settles a committed plan: the journal acknowledged, the counter raised, the plan file removed, the queue cleared and
// the hooks called. A kill anywhere here leaves a plan that reads committed or retries to the same commit.
func (self *recordWriter) finishCommittedPlan(plan *recordPushPlan) error {
	// a push of bodies alone takes no counter
	if !plan.Deposit && 0 < len(plan.Entries) {
		if err := self.writeCounter(plan.LogId, plan.lastCounter()); err != nil {
			return err
		}
	}
	// a held body waits in the body store before the journal record holding it goes
	if err := self.storeHeldBodies(plan); err != nil {
		return err
	}
	self.handCommittedEntries(plan)
	if err := self.chain.Acknowledge(plan.LogId, plan.ownSeqs()); err != nil {
		return err
	}
	for _, planBody := range plan.Bodies {
		if err := self.chain.removeFiles(recordHeldBodyName(plan.LogId, planBody.Counter)); err != nil {
			return fmt.Errorf("record: a held body: %w", err)
		}
		// its file, where it had one, after its document: one a kill leaves goes at the writer's next load
		if err := self.store.Remove(recordHeldBodyFileName(plan.LogId, planBody.Counter)); err != nil {
			return fmt.Errorf("record: a held body: %w", err)
		}
	}
	if err := self.chain.removeFiles(recordPlanName(plan.LogId)); err != nil {
		return fmt.Errorf("record: plan: %w", err)
	}
	self.settleIngestedEntries(plan)
	// the plan gone, nothing sends its own entries' journaled bodies again: their files go (owner decision 815)
	ownSeqs := plan.ownSeqs()
	bodySeqs := func() []uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		seqs := []uint64{}
		for seq, entry := range self.queueWithLock(plan.LogId).planSeqEntries {
			if entry.bodyFile != nil && slices.Contains(ownSeqs, seq) {
				seqs = append(seqs, seq)
			}
		}
		return seqs
	}()
	if err := self.chain.removeBodies(plan.LogId, bodySeqs); err != nil {
		self.log.Warningf("[record]log %s kept a journaled body's file: %s", plan.LogId, err)
	}
	pushed := self.pushedHook()
	var headers []*StoredRecordHeader
	if pushed != nil && !plan.Deposit {
		headers = self.planHeaders(plan)
	}
	hooks := func() []func(logId Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		queue := self.queueWithLock(plan.LogId)
		if !plan.Deposit {
			queue.counter = max(queue.counter, plan.lastCounter())
		}
		if queue.plan == plan {
			for _, entry := range queue.planSeqEntries {
				entry.Clear()
			}
			queue.planSeqEntries = map[uint64]*RecordSealedEntry{}
			queue.plan = nil
		}
		queue.clearBackoffWithLock()
		return slices.Clone(self.commitHooks)
	}()
	for _, hook := range hooks {
		hook(plan.LogId)
	}
	if pushed != nil && !plan.Deposit {
		pushed(plan.LogId, headers)
	}
	return nil
}

// Hands a committed push's own entries, still sealed, to committedEntries, while the journal holds them.
func (self *recordWriter) handCommittedEntries(plan *recordPushPlan) {
	if plan.Deposit {
		return
	}
	hand, entries := func() (func(logId Id, entries []*RecordSealedEntry), []*RecordSealedEntry) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.committedEntries == nil {
			return nil, nil
		}
		planEntries := self.queueWithLock(plan.LogId).planSeqEntries
		entries := []*RecordSealedEntry{}
		for _, seq := range plan.ownSeqs() {
			if entry := planEntries[seq]; entry != nil {
				entries = append(entries, entry)
			}
		}
		return self.committedEntries, entries
	}()
	if hand != nil && 0 < len(entries) {
		hand(plan.LogId, entries)
	}
}

// Sets what takes each committed push's own entries (committedEntries).
func (self *recordWriter) setCommittedEntries(hand func(logId Id, entries []*RecordSealedEntry)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.committedEntries = hand
}

// The headers of the entries a plan carries, its own from the queue that holds them until the plan settles, those of
// one that no longer reads left out.
func (self *recordWriter) planHeaders(plan *recordPushPlan) []*StoredRecordHeader {
	signed := func() map[uint64][]byte {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		signed := map[uint64][]byte{}
		for seq, entry := range self.queueWithLock(plan.LogId).planSeqEntries {
			signed[seq] = bytes.Clone(entry.Signed)
		}
		return signed
	}()
	headers := []*StoredRecordHeader{}
	for _, entry := range plan.Entries {
		var header *StoredRecordHeader
		var err error
		if entry.Ingested != nil {
			header, err = entry.Ingested.header()
		} else {
			header, _, err = recordSignedHeader(signed[entry.Seq])
		}
		if err == nil {
			headers = append(headers, header)
		}
	}
	return headers
}

// The pin a plan declares.
func (self *recordPushPlan) authPin() *bridge.AuthPin {
	return &bridge.AuthPin{Version: self.PinVersion, Chain: bytes.Clone(self.PinChain)}
}

// The writer's held bodies (DESIGN-COMPUTE §24.5, §24.10): bodies/<log_id>/<counter>, one a session entry's sealed body
// whose header went ahead while its log's bodies were held, in the record component's sealed directory. A body is
// written before the journal record that held it is acknowledged, and removed once a push that carried it is settled,
// so a kill anywhere loses none and sends one at most once more, as the same statement. A sealed body past 1 MiB
// stays out of its document: it is copied a chunk at a time from its journal-body file to its own file,
// bodies-sealed/<log_id>/<counter>, which the document names by size and SHA-256, written before the document and
// removed after it, and read back into a blob by the push that carries it (owner decision 815).
const (
	recordHeldBodyDirectory     = "bodies"
	recordHeldBodyFileDirectory = "bodies-sealed"
	recordHeldBodyVersion       = 1
)

// One held body's document.
type recordHeldBody struct {
	Version int `json:"version"`
	LogId   Id  `json:"log_id"`
	// its entry's seq in this writer's chain, and its stream counter, the n of its header's e/<n> and its s/<n>
	Seq        uint64 `json:"seq"`
	Counter    uint64 `json:"counter"`
	SealedBody []byte `json:"sealed_body"`
	// its entry's run, which a drop past the spool's budget names in that run's coverage (DESIGN-COMPUTE §24.10); empty
	// from a body held before it was kept
	RunId []byte `json:"run_id,omitempty"`
	// a sealed body in its held file in place of SealedBody, which is then empty: its size and SHA-256
	SealedBodyByteCount int64  `json:"sealed_body_byte_count,omitempty"`
	SealedBodySha256    []byte `json:"sealed_body_sha256,omitempty"`
	// The size of a sealed body its document holds, in a listing's row, which leaves the bytes there.
	listedByteCount int64
}

// A held body's file name, beside its document's.
func recordHeldBodyFileName(logId Id, counter uint64) string {
	return fmt.Sprintf("%s/%s/%0*d", recordHeldBodyFileDirectory, recordChainIdText(logId), recordChainSeqDigitCount, counter)
}

// The held body's file, nil for one its document holds.
func (self *recordHeldBody) file() *recordBodyFile {
	if self.SealedBodyByteCount == 0 {
		return nil
	}
	return &recordBodyFile{name: recordHeldBodyFileName(self.LogId, self.Counter), byteCount: self.SealedBodyByteCount, sha256: self.SealedBodySha256}
}

// The held sealed body's size, in its document or its file.
func (self *recordHeldBody) byteCount() int64 {
	if self.SealedBodyByteCount != 0 {
		return self.SealedBodyByteCount
	}
	return max(self.listedByteCount, int64(len(self.SealedBody)))
}

// A held body's file name: its counter in 20 decimal digits, so a listing sorts by counter.
func recordHeldBodyName(logId Id, counter uint64) string {
	return fmt.Sprintf("%s/%s/%0*d", recordHeldBodyDirectory, recordChainIdText(logId), recordChainSeqDigitCount, counter)
}

// The held body at counter, refusing one that does not decode or is not where its name says.
func (self *recordWriter) readHeldBody(logId Id, counter uint64) (*recordHeldBody, error) {
	return self.chain.readHeldBody(logId, counter)
}

// See recordWriter.readHeldBody.
func (self *RecordChainStore) readHeldBody(logId Id, counter uint64) (*recordHeldBody, error) {
	content, err := self.readFile(recordHeldBodyName(logId, counter))
	if err != nil {
		return nil, err
	}
	if content == nil {
		return nil, fmt.Errorf("%w: held body %d of log %s is gone", ErrRecordChainCorrupt, counter, logId)
	}
	held := &recordHeldBody{}
	if err := recordChainDecode(content, held); err != nil || held.Version != recordHeldBodyVersion || held.LogId != logId || held.Counter != counter {
		return nil, fmt.Errorf("%w: held body %d of log %s", ErrRecordChainCorrupt, counter, logId)
	}
	if held.SealedBodyByteCount != 0 && (held.SealedBodyByteCount < recordSealedBodyMinByteCount ||
		len(held.SealedBodySha256) != sha256.Size || len(held.SealedBody) != 0) {
		return nil, fmt.Errorf("%w: held body %d of log %s names its file amiss", ErrRecordChainCorrupt, counter, logId)
	}
	return held, nil
}

// Whether this device holds back any body, by the names of their documents alone.
func (self *recordWriter) holdsBodies() (bool, error) {
	documents, err := self.store.List(recordHeldBodyDirectory + "/")
	return 0 < len(documents), err
}

// How many bodies kept apart from their headers, a chat's words among them, this device has not sent: held back, in a
// plan or waiting for one (DESIGN-COMPUTE §24.10).
func (self *recordWriter) unsentBodyCount() (int, error) {
	documents, err := self.store.List(recordHeldBodyDirectory + "/")
	if err != nil {
		return 0, err
	}
	count := len(documents)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, queue := range self.logQueues {
		for _, entries := range []map[uint64]*RecordSealedEntry{queue.waitingSeqEntries, queue.planSeqEntries} {
			for _, entry := range entries {
				if entry.BodyApart {
					count += 1
				}
			}
		}
	}
	return count, nil
}

// Every body of logId the writer holds, by counter, none with its bytes: what waits may be all of a spool's budget
// (SidecarIngestSettings.SpoolByteCount), so one body is read at a time. readHeldBody reads one whole.
func (self *recordWriter) heldBodies(logId Id) ([]*recordHeldBody, error) {
	return self.oldestHeldBodies(logId, math.MaxInt)
}

// heldBodies' first count.
func (self *recordWriter) oldestHeldBodies(logId Id, count int) ([]*recordHeldBody, error) {
	entries, err := self.store.List(recordHeldBodyDirectory + "/" + recordChainIdText(logId) + "/")
	if err != nil {
		return nil, err
	}
	counters := []uint64{}
	for _, entry := range entries {
		name := entry.Name[strings.LastIndexByte(entry.Name, '/')+1:]
		counter, err := strconv.ParseUint(name, 10, 64)
		if err != nil || recordHeldBodyName(logId, counter) != entry.Name {
			return nil, fmt.Errorf("%w: a held body named %q", ErrRecordChainCorrupt, entry.Name)
		}
		counters = append(counters, counter)
	}
	slices.Sort(counters)
	held := []*recordHeldBody{}
	for _, counter := range counters[:min(len(counters), count)] {
		body, err := self.readHeldBody(logId, counter)
		if err != nil {
			return nil, err
		}
		body.listedByteCount, body.SealedBody = int64(len(body.SealedBody)), nil
		held = append(held, body)
	}
	return held, nil
}

// Writes the bodies plan held back, from the journal records that still hold them: what a commit does before it
// acknowledges them. A record already acknowledged wrote its body before.
func (self *recordWriter) storeHeldBodies(plan *recordPushPlan) error {
	if plan.Deposit {
		return nil
	}
	entries := func() map[uint64]*RecordSealedEntry {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return maps.Clone(self.queueWithLock(plan.LogId).planSeqEntries)
	}()
	for _, planEntry := range plan.Entries {
		if !planEntry.BodyHeld || planEntry.Ingested != nil {
			continue
		}
		sealed := entries[planEntry.Seq]
		if sealed == nil {
			continue
		}
		held := &recordHeldBody{Version: recordHeldBodyVersion, LogId: plan.LogId, Seq: planEntry.Seq, Counter: planEntry.Counter}
		if sealed.bodyFile != nil {
			// from its journal-body file to its own, a chunk at a time, before the document that names it
			file, err := recordCopyFile(self.store, sealed.bodyFile, recordHeldBodyFileName(plan.LogId, planEntry.Counter))
			if err != nil {
				return fmt.Errorf("record: a held body: %w", err)
			}
			held.SealedBodyByteCount, held.SealedBodySha256 = file.byteCount, file.sha256
		} else {
			held.SealedBody = sealed.BodyBytes()
		}
		if header, err := sealed.Header(); err == nil {
			held.RunId = header.Header.GetRunId()
		}
		content, err := json.Marshal(held)
		if err != nil {
			return err
		}
		if err := self.chain.writeFile(recordHeldBodyName(plan.LogId, planEntry.Counter), content); err != nil {
			return fmt.Errorf("record: a held body: %w", err)
		}
		self.setBodiesHeld(plan.LogId, true)
	}
	return nil
}

// Whether plan, read back after a restart, has a body whose document is gone, which only its commit takes away.
func (self *recordWriter) bodiesTaken(plan *recordPushPlan) (bool, error) {
	files, err := self.store.List(recordHeldBodyDirectory + "/" + recordChainIdText(plan.LogId) + "/")
	if err != nil {
		return false, err
	}
	held := map[string]bool{}
	for _, file := range files {
		held[file.Name] = true
	}
	return slices.ContainsFunc(plan.Bodies, func(body *recordPlanBody) bool {
		return body == nil || !held[recordHeldBodyName(plan.LogId, body.Counter)]
	}), nil
}

// Notes whether logId may have bodies in the body store (recordLogQueue.bodiesHeld).
func (self *recordWriter) setBodiesHeld(logId Id, held bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.queueWithLock(logId).bodiesHeld = held
}

// Whether logId's session bodies stay on this device now: by the hold SetBodyHold set, else, before the session
// component opened, while no history may leave (historyBytesLeft), which is asked only where own says that a body of
// this writer's would go. A hold is never one body's own: it says what is known of the store at this moment, that it is
// full, away or not known yet (SessionCaps), so it ends for all of the log's bodies at once.
func (self *recordWriter) bodiesStay(logId Id, own bool) bool {
	self.stateLock.Lock()
	hold := self.holdBodies
	self.stateLock.Unlock()
	if hold != nil {
		return hold(logId)
	}
	return own && self.historyBytesLeft(logId) == 0
}

// Adds to plan, a stream push, the oldest bodies the writer holds for its log that fit it and the store's room: their
// headers went before. The answer is whether any are held at all.
func (self *recordWriter) planHeldBodies(plan *recordPushPlan) (bool, error) {
	held, err := self.oldestHeldBodies(plan.LogId, recordPushEntryCount(self.settings))
	if err != nil || len(held) == 0 {
		return false, err
	}
	// Only the oldest fitting prefix can join a new plan. The writer's own
	// entries already count in the journal. These bodies no longer do.
	room := plan.afterIngested(self.historyBytesLeft(plan.LogId))
	for _, body := range held {
		if room >= 0 {
			if body.byteCount() >= room {
				break
			}
			room -= body.byteCount()
		}
		path, err := RecordBodyPath(body.Counter)
		if err != nil {
			return true, err
		}
		plan.Bodies = append(plan.Bodies, &recordPlanBody{Seq: body.Seq, Counter: body.Counter, Path: path})
	}
	return true, nil
}

// Takes away each held body's file whose document is gone, a kill's leftover between the two.
func (self *recordWriter) removeUnheldBodyFiles() error {
	files, err := self.store.List(recordHeldBodyFileDirectory + "/")
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}
	documents, err := self.store.List(recordHeldBodyDirectory + "/")
	if err != nil {
		return err
	}
	held := map[string]bool{}
	for _, document := range documents {
		held[strings.TrimPrefix(document.Name, recordHeldBodyDirectory+"/")] = true
	}
	for _, file := range files {
		if held[strings.TrimPrefix(file.Name, recordHeldBodyFileDirectory+"/")] {
			continue
		}
		if err := self.store.Remove(file.Name); err != nil {
			return err
		}
	}
	return nil
}

// Drops the held bodies of logId at seqs, answering the seqs dropped, ascending. A body a plan carries now stays.
func (self *recordWriter) dropHeldBodies(logId Id, seqs []uint64) ([]uint64, error) {
	self.pumpLock.Lock()
	defer self.pumpLock.Unlock()
	held, err := self.heldBodies(logId)
	if err != nil {
		return nil, err
	}
	carried := func() map[uint64]bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		carried := map[uint64]bool{}
		if plan := self.queueWithLock(logId).plan; plan != nil {
			for _, planBody := range plan.Bodies {
				carried[planBody.Counter] = true
			}
		}
		return carried
	}()
	dropped := []uint64{}
	for _, body := range held {
		if !slices.Contains(seqs, body.Seq) || carried[body.Counter] {
			continue
		}
		if err := self.chain.removeFiles(recordHeldBodyName(logId, body.Counter)); err != nil {
			return dropped, fmt.Errorf("record: a held body: %w", err)
		}
		if file := body.file(); file != nil {
			if err := self.store.Remove(file.name); err != nil {
				return dropped, fmt.Errorf("record: a held body: %w", err)
			}
		}
		dropped = append(dropped, body.Seq)
	}
	slices.Sort(dropped)
	return dropped, nil
}
