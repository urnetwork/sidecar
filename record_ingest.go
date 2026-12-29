// RECORD.md section 5.4's ingest, on every leg: a device with rw on a log, for a vault a consented device of its
// author, for the team record a log admin's device or a designated indexer writing it (§11.12, RECORD-M6-01), takes each deposit ref's deposits in version order and writes what passes into its own stream, since
// an owned stream takes only its sidecar's pushes (§11.8). An entry's bytes and its writer's chain stay as written:
// only key_slot_id and key_index change, to a row of the ingester's next push's slot object (record_slot.go's
// recordEntryReslot). Several ingesters may run.
//
//	1 parse   a batch or entry that does not parse: consumed unrecorded, bad_entry
//	2 signer  the header verifies under its writer's identity key as section 5.5's does, the writer is the deposit
//	          ref's sidecar and log_id this log: else consumed unrecorded, bad_entry
//	3 right   the writer could deposit or write here at the deposit push's own pin, never this ingester's, since a
//	          device consented while its deposit was on the way states a pin at which it writes; policy_version does
//	          not pass that pin; no compromise revocation from a since_n at or before it; and no log entry after it
//	          ended the right more than TimeSkewTimeout before the push's time_ms: else consumed unrecorded, bad_entry.
//	          At a pin before what this device retains the state's rows answer (record_auth_past.go): where they say the
//	          depositor could deposit there and it still may today, the deposit goes on through these steps.
//	          Only a judgement consumes: a pin off this chain is one; a pin ahead of this state waits, and a pin the
//	          rows leave open, or any other failure to read a state, leaves the deposit standing with
//	          deposit_unjudged and in StandingDeposits, since a consumed deposit is gone for good, its depositor's own
//	          copy with it. Asked before a deposit opens, so one that stands is never fetched
//	4 body    opened with the deposit's key and its commitment recomputed, as it streams by (recordOpenCheck): else
//	          consumed unrecorded, bad_entry
//	5 class   a receipt-only depositor's entry is a read of source observed: else consumed unrecorded,
//	          depositor_kind (§11.12)
//	6 erased  an entry an erasure names: consumed unrecorded, so a spool re-uploaded after a site loss or a late
//	          deposit brings no erased body back
//	7 chain   a gap or fork is kept, never dropped: readers alarm on it (section 5.5), and nothing here judges it
//	refused   an entry steps 2 to 5 refuse is kept on this device first, for a person to read (record_refused.go), since
//	          the CONSUME that covers it deletes it everywhere; one that could not be kept leaves its deposit standing
//	8 write   a new slot row, then the entry in the ingester's next push, unless its stream holds the leaf already;
//	          once each entry of a deposit is written or refused, one CONSUME covers it; a deposited session entry,
//	          whole in its deposit, is filed apart as its writer would file it, its header at e/<n> and its body at
//	          s/<n> of the same push (DESIGN-COMPUTE §24.5; the plan's BodyPath), its body never held here
//
// No step holds a deposit's one entry past its batch's bound whole: steps 1 to 7 read it as it streams by
// (record_deposit.go), and step 8 copies it a chunk at a time into a blob the writer takes, which its plan journals in
// a file of its own and its push sends as a blob (record_slot.go; owner decision 815). An entry within the bound is
// read whole for the writer, as before.
//
// No entry's outcome holds the ref back: a deposit waiting for its write is consumed by a later pass, after the
// writer's commit. A kill between the write's commit and the CONSUME leaves the deposit, and the next pass finds the
// leaf in this ingester's stream and only consumes. A CONSUME of a deposit another ingester consumed first answers
// PATH_CONFLICT, which reads as consumed. Two ingesters may each hold a copy of one entry, in their own streams under
// their own rows with the same key and salt, and readers show one by leaf, every copy kept (record_reader.go).
//
// Step 6 knows an erasure by what this device's reader holds: erasure entries, an ERASE's note, which names its
// entries (record_erase.go), the keys ERASEs took, and an erasure this device runs, from its start.
//
// A vault merge's ingest (§11.12's vault row, RECORD.md section 4.1, D-RECORD-16; record_merge.go drives it) reads only
// its own merge ref, ur/<sidecar_id>/merge/<migration_id>, which RecordMergeStreams holds apart from the deposit refs
// a pass above reads, and files what passes in a merge stream of its own, which the merge's EvsMoved closes. Only
// there do steps 2 and 3 change:
//
//	2 signer  as above, but the writer need not be the depositor, since the merge's driver deposits every writer's
//	          entries, and log_id may name the merge's source vault as well as this log; the identity key is the
//	          state's now, where no pin is judged
//	3 right   no pin judged and no right asked: the entry's right was judged in the source's log, where its pins
//	          lie (D-EVS-82); a writer this state holds a compromise revocation of is refused, as a reader refuses it
//	4 body    a keyed entry's as above; a keyless one, a header alone that the source erased, carries no body and
//	          stays erased
//	5 class   none: a program entry and a receipt were judged in the source, where they were written
//	6 erased  an entry an erasure here names goes keyless, its header alone, so its writer's chain stays whole and
//	          its body never comes back
//	8 write   each deposit's entries in pushes of the merge stream's own (RecordMergeStreams.AppendMerged), from the
//	          stream's next e/<n>, the keyed ones' rows in each push's slot, unless the stream or the log holds the
//	          leaf already, a push cut where §16.8's order within a push (RecordCompareInPush) would put an entry
//	          before the one the merge deposited ahead of it, so readers take them in the merge's time order; then one
//	          CONSUME of the deposits settled. A pass reads the stream first, so a kill between a push and its CONSUME
//	          only consumes on the next
//
// An entry filed apart is refused on a merge ref, as a merge stream holds no body file: the merge joins a body apart
// inline before it deposits. A source log_id anywhere else, a deposit ref or a stream, is refused at step 2 as any
// other log's, with bad_entry.
//
// Safe for concurrent use: one pass at a time.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// This sidecar may not ingest the log: it has no rw there as a consented device (§11.12).
var ErrRecordNotIngester = errors.New("record log not ingested by this sidecar")

// Ingestion uses the same reader's verified presence and erasure metadata.
// It needs no access to payloads or full entry snapshots.
type recordIngestReader interface {
	Sync(ctx context.Context, logId Id) error
	Erased(logId Id, entryId Id) bool
	HoldsIn(logId Id, streamId Id, leaf [sha256.Size]byte) bool
}

// A log's ingester on this device, over the record's writer and reader.
type RecordIngester struct {
	sidecarId Id
	writer    *recordWriter
	reader    recordIngestReader
	alarm     func(alarm *RecordAlarm)
	settings  *SidecarRecordSettings
	log       Logger

	ingestLock sync.Mutex
	// over the files of what it refused (record_refused.go), across their reads and writes
	refusedLock sync.Mutex

	stateLock sync.Mutex
	// under stateLock: how many of a depositor's deposits stand unjudged, none for one with none. deposit_unjudged named
	// each such depositor once
	unjudged map[recordDepositorKey]int
}

// One depositor's deposits that stand in a log, since nothing here judged them.
type RecordStandingDeposits struct {
	DepositorSidecarId Id
	DepositCount       int
}

// One depositor's ref of a log.
type recordDepositorKey struct {
	logId       Id
	depositorId Id
}

// An ingester writing through writer and judging copies by reader, which share their bindings.
func newRecordIngester(writer *recordWriter, reader recordIngestReader) *RecordIngester {
	return &RecordIngester{
		sidecarId: writer.sidecarId,
		writer:    writer,
		reader:    reader,
		alarm:     writer.alarm,
		settings:  writer.settings,
		log:       writer.log,
		unjudged:  map[recordDepositorKey]int{},
	}
}

// One alarm through the record's sink.
func (self *RecordIngester) raise(reason SidecarRecordAlarm, logId Id, sidecarId Id) {
	if self.alarm != nil {
		self.alarm(&RecordAlarm{Reason: reason, LogId: logId, SidecarId: &sidecarId})
	}
}

// One pass over logId's deposit refs: each deposit's entries written or refused, and each settled deposit consumed.
// The first failure to read or consume stops the pass, keeping what it did.
func (self *RecordIngester) Ingest(ctx context.Context, logId Id) error {
	self.ingestLock.Lock()
	defer self.ingestLock.Unlock()
	auth := self.writer.auth()
	if !recordIngests(auth, self.sidecarId, logId) {
		return fmt.Errorf("%w: %s", ErrRecordNotIngester, logId)
	}
	// what the log's streams hold, this ingester's own among them, so a leaf already written is found
	if err := self.reader.Sync(ctx, logId); err != nil {
		return err
	}
	if err := self.dropErasedRefused(logId); err != nil && self.log.V(1).Enabled() {
		// the next pass tries again
		self.log.Infof("[record]a refused entry an erasure names is not removed: %s", err)
	}
	streams := self.writer.boundStreams()
	refs, err := streams.DepositRefs(ctx, logId)
	if err != nil {
		return err
	}
	slices.SortFunc(refs, func(a *RecordStreamHead, b *RecordStreamHead) int { return a.SidecarId.Cmp(b.SidecarId) })
	for _, ref := range refs {
		settled := []Id{}
		// the mark a depositor prunes by (QD-176): the highest version at or below which this read leaves nothing
		// unconsumed, so it stops below the first deposit that stays
		consumedThrough := uint64(0)
		anyLeft := false
		unjudgedCount := 0
		// the visited deposit's, asked before it opened
		var right *recordDepositRight
		opens := func(deposit *RecordStreamDepositVersion) bool {
			var err error
			// by the state now, not the one from before this pass waited for evs: a revocation heard meanwhile counts
			right, err = recordDepositRightOf(self.writer.auth(), logId, ref.SidecarId, deposit, self.settings)
			if err == nil {
				return true
			}
			// judged once this state reaches the deposit's pin, or stands: nothing here judged it
			anyLeft = true
			if !errors.Is(err, ErrRecordAuthAhead) {
				unjudgedCount += 1
			}
			return false
		}
		// one deposit's batch at a time (owner decision 815)
		err := streams.ReadDeposits(ctx, logId, ref.SidecarId, opens, func(deposit *RecordStreamDepositVersion) error {
			done := self.ingestDeposit(right, logId, ref.SidecarId, deposit)
			if !done {
				anyLeft = true
				return nil
			}
			settled = append(settled, deposit.DepositId)
			if !anyLeft {
				consumedThrough = max(consumedThrough, deposit.Version)
			}
			return nil
		})
		if err != nil {
			return err
		}
		self.noteUnjudged(recordDepositorKey{logId: logId, depositorId: ref.SidecarId}, unjudgedCount)
		if len(settled) == 0 {
			continue
		}
		pushId, err := self.writer.drawId()
		if err != nil {
			return err
		}
		consume := &RecordStreamConsume{PushId: pushId, DepositorSidecarId: ref.SidecarId, DepositIds: settled, ConsumedThrough: consumedThrough}
		testHookBarrier("record.consume.before", recordChainIdText(logId))
		_, err = streams.Consume(ctx, logId, consume)
		testHookBarrier("record.consume.after", recordChainIdText(logId))
		if code, ok := RecordStreamRefusalCode(err); ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT {
			// another ingester consumed one first: each is consumed now, the rest by a later pass
			err = nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Keeps how many of a depositor's deposits stand unjudged, and names it: once, and again only after a read left none.
func (self *RecordIngester) noteUnjudged(key recordDepositorKey, count int) {
	named := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		named := 0 < self.unjudged[key]
		if count == 0 {
			delete(self.unjudged, key)
		} else {
			self.unjudged[key] = count
		}
		return named
	}()
	if 0 < count && !named {
		self.raise(SidecarRecordAlarmDepositUnjudged, key.logId, key.depositorId)
	}
}

// The deposits the last pass over logId left standing unjudged, by depositor in id order, none where none stands or this
// device ingests nothing there.
func (self *RecordIngester) StandingDeposits(logId Id) []*RecordStandingDeposits {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	standing := []*RecordStandingDeposits{}
	for key, count := range self.unjudged {
		if key.logId == logId {
			standing = append(standing, &RecordStandingDeposits{DepositorSidecarId: key.depositorId, DepositCount: count})
		}
	}
	slices.SortFunc(standing, func(a *RecordStandingDeposits, b *RecordStandingDeposits) int {
		return a.DepositorSidecarId.Cmp(b.DepositorSidecarId)
	})
	return standing
}

// Steps 1 to 8 for one deposit: true once every entry is written or refused, so the deposit may be consumed.
func (self *RecordIngester) ingestDeposit(right *recordDepositRight, logId Id, depositorId Id, deposit *RecordStreamDepositVersion) bool {
	entries, err := RecordDepositBatchParse(deposit.Batch, self.settings.DepositByteCount)
	if err != nil && !errors.Is(err, ErrRecordDepositInvalid) {
		// the batch did not read, which judges nothing of it: kept for a later pass
		return false
	}
	if err != nil {
		self.raise(SidecarRecordAlarmBadEntry, logId, depositorId)
		return true
	}
	if right.view == nil {
		// off this chain
		for _, entry := range entries {
			if !self.refuse(logId, depositorId, entry, SidecarRecordAlarmBadEntry) {
				return false
			}
		}
		self.log.Warningf("[record]a deposit by %s in log %s refused: its pin is off this chain", depositorId, logId)
		self.raise(SidecarRecordAlarmBadEntry, logId, depositorId)
		return true
	}
	done := true
	for _, entry := range entries {
		outcome := self.ingestEntry(right, logId, depositorId, deposit, entry)
		done = done && outcome
	}
	return done
}

// Keeps an entry the steps refused on this device (record_refused.go): false where it could not be, and the deposit then
// stands for a later pass.
func (self *RecordIngester) refuse(logId Id, depositorId Id, entry *RecordDepositedEntry, reason SidecarRecordAlarm) bool {
	err := self.keepRefused(logId, depositorId, entry, reason)
	if err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[record]a refused entry of %s is not kept, and its deposit stands: %s", depositorId, err)
	}
	return err == nil
}

// What steps 2 to 5 made of one deposited entry.
type recordDepositVerdict int

const (
	// It passed: step 6's erasure and step 8's write follow.
	recordDepositPassed recordDepositVerdict = iota
	// Consumed unrecorded, with its alarm.
	recordDepositRefused
	// A read failed, which judges nothing of it: kept for a later pass.
	recordDepositKept
)

// Step 3 of a deposit as its push alone gives it, with no entry of it read.
type recordDepositRight struct {
	// The state at the push's own pin, or the state now where its rows answered for a pin before what it retains; nil for
	// a pin off this chain, whose deposit is refused.
	view RecordAuthView
	// Whether the depositor's deposits were read receipts alone at that pin.
	receiptOnly bool
	// Whether the depositor could deposit or write there, no compromise reaches the pin and the right had not ended too long
	// before the push. An entry's own policy_version is asked beside it.
	held bool
}

// Why steps 2 to 5 refused a deposited entry, and the alarm that raises.
type recordDepositRefusal struct {
	alarm SidecarRecordAlarm
	why   string
}

// Judges depositorId's deposit at its push's own pin, its compromise and ended right in the state now (auth). An error
// is no judgement, and the deposit stands: ErrRecordAuthAhead until this state reaches the pin; any other, a pin or a
// later position this device no longer retains and its rows leave open among them, is a state that did not read.
func recordDepositRightOf(auth RecordAuthView, logId Id, depositorId Id, deposit *RecordStreamDepositVersion, settings *SidecarRecordSettings) (*recordDepositRight, error) {
	view, err := auth.At(deposit.AuthPin)
	if errors.Is(err, ErrRecordAuthOffChain) {
		// a judgement: this chain, whole at that position, holds another value there, and no later state changes it
		return &recordDepositRight{}, nil
	}
	pinVersion := deposit.AuthPin.GetVersion()
	if errors.Is(err, ErrRecordAuthNotRetained) {
		if right := recordPastDepositRightOf(auth, logId, depositorId, pinVersion); right != nil {
			return right, nil
		}
	}
	if err != nil {
		return nil, err
	}
	// one that writes there was consented while this deposit was on its way: planned before, or kept and deposited
	// again after a site loss, it goes at its device's newest pin
	right := &recordDepositRight{
		view: view, receiptOnly: view.ReceiptOnly(logId, depositorId),
		held: view.Deposits(logId, depositorId) || view.Writes(logId, depositorId),
	}
	if since, compromised := auth.CompromisedSince(depositorId); compromised && since <= pinVersion {
		right.held = false
	}
	if !right.held {
		return right, nil
	}
	endMillis, ended, err := auth.RightEnded(logId, depositorId, pinVersion)
	if err != nil {
		return nil, err
	}
	if ended && time.Duration(deposit.TimeMillis-endMillis)*time.Millisecond > settings.TimeSkewTimeout {
		right.held = false
	}
	return right, nil
}

// The right the state's rows give a deposit at a position the state keeps no state for, nil where the deposit stands: the
// depositor could deposit or write there, and may still file what it could file then. Its right not having ended, no push of
// its came too late.
func recordPastDepositRightOf(auth RecordAuthView, logId Id, depositorId Id, position uint64) *recordDepositRight {
	rows, ok := auth.(recordPastRights)
	if !ok || !auth.Deposits(logId, depositorId) && !auth.Writes(logId, depositorId) {
		return nil
	}
	if _, compromised := auth.CompromisedSince(depositorId); compromised {
		return nil
	}
	past := rows.vaultRightAt(logId, depositorId, position)
	receiptOnly := past.receipts == recordPastYes
	if !receiptOnly && (past.deposits != recordPastYes && past.writes != recordPastYes || auth.ReceiptOnly(logId, depositorId)) {
		return nil
	}
	return &recordDepositRight{view: auth, receiptOnly: receiptOnly, held: true}
}

// Steps 2 to 5 for one entry of depositorId's deposit, whose own right is right (recordDepositRightOf): the entry's
// header, and what the steps made of it, with the alarm a refusal raises. The header is nil where the entry's Signed
// does not parse.
func recordJudgeDeposited(right *recordDepositRight, logId Id, depositorId Id, deposit *RecordStreamDepositVersion, entry *RecordDepositedEntry) (*StoredRecordHeader, recordDepositVerdict, *recordDepositRefusal) {
	header, signed, err := recordSignedHeader(entry.Signed)
	if err != nil {
		return nil, recordDepositRefused, &recordDepositRefusal{alarm: SidecarRecordAlarmBadEntry, why: "its Signed does not parse"}
	}
	writerId := recordIdOf(header.Header.GetWriterSidecarId())
	// 2 signer
	if writerId != depositorId || !bytes.Equal(signed.GetSignerId(), writerId[:]) || !bytes.Equal(header.Header.GetLogId(), logId[:]) ||
		signed.GetType() != uint32(bridge.SignedType_SIGNED_RECORD_HEADER) {
		return header, recordDepositRefused, &recordDepositRefusal{alarm: SidecarRecordAlarmBadEntry, why: "its header names another signer, log or type"}
	}
	key := right.view.IdentityKey(writerId)
	if len(key) == 0 || bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, bridge.SignedKeyAlgSigning, key) != nil {
		return header, recordDepositRefused, &recordDepositRefusal{alarm: SidecarRecordAlarmBadEntry, why: "its signature does not verify at the deposit's pin"}
	}
	// 3 right, at the deposit's own pin, its writer the depositor
	if !right.held || deposit.AuthPin.GetVersion() < header.Header.GetPolicyVersion() {
		return header, recordDepositRefused, &recordDepositRefusal{alarm: SidecarRecordAlarmBadEntry, why: "its depositor holds no right in the log at the deposit's pin"}
	}
	// 4 body
	if err := recordOpenCheck(header, entry.SealedBody, entry.Key, entry.Salt); err != nil {
		if !errors.Is(err, ErrRecordBodyInvalid) {
			// the batch did not read, which judges nothing of it: kept for a later pass
			return header, recordDepositKept, nil
		}
		return header, recordDepositRefused, &recordDepositRefusal{alarm: SidecarRecordAlarmBadEntry, why: "its body does not open"}
	}
	// 5 class
	if recordProgramKind(header.Kind()) || (right.receiptOnly &&
		(header.Kind() != RecordKindRead || RecordSource(header.Header.GetSource()) != RecordSourceObserved)) {
		return header, recordDepositRefused, &recordDepositRefusal{alarm: SidecarRecordAlarmDepositorKind, why: "a kind its depositor may not write"}
	}
	return header, recordDepositPassed, nil
}

// Steps 2 to 8 for one deposited entry: true once it is written or refused.
func (self *RecordIngester) ingestEntry(right *recordDepositRight, logId Id, depositorId Id, deposit *RecordStreamDepositVersion, entry *RecordDepositedEntry) bool {
	header, verdict, refusal := recordJudgeDeposited(right, logId, depositorId, deposit, entry)
	switch verdict {
	case recordDepositKept:
		return false
	case recordDepositRefused:
		if header != nil && self.reader.Erased(logId, recordIdOf(header.Header.GetEntryId())) {
			// nothing to keep: a person erased it
		} else if !self.refuse(logId, depositorId, entry, refusal.alarm) {
			return false
		}
		self.log.Warningf("[record]an entry deposited by %s in log %s refused: %s", depositorId, logId, refusal.why)
		self.raise(refusal.alarm, logId, depositorId)
		return true
	}
	// 6 erased
	if self.reader.Erased(logId, recordIdOf(header.Header.GetEntryId())) {
		return true
	}
	// 8 write, unless this ingester's stream holds the leaf already, or the writer has it waiting or planned
	leaf := header.LeafHash()
	if self.reader.HoldsIn(logId, self.sidecarId, leaf) {
		return true
	}
	if self.writer.ingestedQueued(logId, leaf) {
		return false
	}
	ingested := &recordIngestedEntry{
		key:         entry.Key,
		salt:        entry.Salt,
		header:      header,
		depositorId: depositorId,
		depositId:   deposit.DepositId,
	}
	if int64(self.settings.DepositByteCount) < entry.Entry.Size() {
		// past the bound, a chunk at a time into a blob the writer takes (the file header)
		reader := NewBlobReader(entry.Entry)
		blob, err := CopyToBlob(self.writer.store, nil, reader, entry.Entry.Size())
		reader.Close()
		if err != nil {
			return false
		}
		ingested.blob, ingested.signed = blob, bytes.Clone(entry.Signed)
	} else {
		entryBytes, err := RecordStreamBytes(entry.Entry)
		if err != nil {
			return false
		}
		ingested.entry = entryBytes
	}
	self.writer.enqueueIngested(logId, ingested)
	return false
}

// Whether an ingested entry with leaf waits or is planned already for logId's next push.
func (self *recordWriter) ingestedQueued(logId Id, leaf [sha256.Size]byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ingestedQueuedWithLock(self.queueWithLock(logId), leaf)
}

// Whether an ingested entry with leaf waits in queue or is in its plan; under stateLock.
func (self *recordWriter) ingestedQueuedWithLock(queue *recordLogQueue, leaf [sha256.Size]byte) bool {
	for _, waiting := range queue.waitingIngested {
		if waiting.header.LeafHash() == leaf {
			return true
		}
	}
	if queue.plan != nil {
		for _, planEntry := range queue.plan.Entries {
			if planEntry.Ingested == nil {
				continue
			}
			if header, err := planEntry.Ingested.header(); err == nil && header.LeafHash() == leaf {
				return true
			}
		}
	}
	return false
}

// Queues an ingested entry for logId's next push, unless one with its leaf waits or is planned already, when the blob
// it may hold goes.
func (self *recordWriter) enqueueIngested(logId Id, ingested *recordIngestedEntry) {
	leaf := ingested.header.LeafHash()
	queued := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		queue := self.queueWithLock(logId)
		if self.ingestedQueuedWithLock(queue, leaf) {
			return false
		}
		if !queue.waitingWithLock() {
			queue.firstWaitingMillis = self.clock.Now().UnixMilli()
		}
		queue.waitingIngested = append(queue.waitingIngested, ingested)
		return true
	}()
	if !queued {
		if ingested.blob != nil {
			ingested.blob.Close()
		}
		return
	}
	self.signal()
}

// A vault merge's ingest of its own merge ref: see the file header's merge rows.
type recordMergeIngest struct {
	// the ingester, which deposited what its merge ref holds
	sidecarId   Id
	logId       Id
	migrationId Id
	// the merge's source vault, the one log besides this one a merged entry may name
	sourceLogId Id
	streams     RecordMergeStreams
	auth        RecordAuthView
	// the source's writers this device vouches for in its merge entry, nil for none (record_merge_vouched.go)
	vouched *recordMergeVouched
	// whether an erasure of this log, as this device read it, names an entry (RecordReader.Erased)
	erased func(ctx context.Context, entryId Id) (bool, error)
	// whether the log's streams, as this device read them, hold a leaf already (RecordReader.Holds)
	holds    func(ctx context.Context, leaf [sha256.Size]byte) (bool, error)
	settings *SidecarRecordSettings
	// the scratch an entry past the bound is held in, under budget (owner decision 815)
	store  SidecarStore
	budget *BlobBudget
	random io.Reader
	alarm  func(alarm *RecordAlarm)
}

// What one pass of a merge's ingest did.
type recordMergeIngestOutcome struct {
	// entries filed in the merge stream, and refused with an alarm
	Filed   int
	Refused int
	// deposits left standing, a read of theirs failing: a later pass takes them
	Left int
}

// A merge stream as its ingester read it before a pass: its head, nil before its first push; the leaves it holds; the
// counter of its newest e/<n>.
type recordMergeStreamRead struct {
	head    *RecordMergeHead
	leaves  map[[sha256.Size]byte]bool
	counter uint64
	// the leaves this pass files, across its deposits, so a leaf two entries of one hold is filed once
	taken map[[sha256.Size]byte]bool
}

// One merged entry a pass files, its bytes as deposited, slot fields out: a keyed one with its key and salt, a header
// alone with none.
type recordMergeFiled struct {
	header *StoredRecordHeader
	entry  *Blob
	key    []byte
	salt   []byte
	leaf   [sha256.Size]byte
}

// One deposit of the merge ref as a pass read it: its entries to file, in order, or left standing for a later pass.
type recordMergeFiling struct {
	depositId Id
	version   uint64
	entries   []*recordMergeFiled
	kept      bool
}

// Closes the blobs a filing holds.
func (self *recordMergeFiling) close() {
	for _, filed := range self.entries {
		filed.entry.Close()
		clear(filed.key)
		clear(filed.salt)
	}
}

// One alarm through the record's sink.
func (self *recordMergeIngest) raise(reason SidecarRecordAlarm, sidecarId Id) {
	if self.alarm != nil {
		self.alarm(&RecordAlarm{Reason: reason, LogId: self.logId, SidecarId: &sidecarId})
	}
}

// 16 random bytes as an Id: a push, slot or CONSUME's push id.
func (self *recordMergeIngest) drawId() (Id, error) {
	return recordDrawId(self.random)
}

// 16 bytes of random, crypto/rand's for nil, as an Id: what the writer's drawId draws.
func recordDrawId(random io.Reader) (Id, error) {
	if random == nil {
		random = cryptorand.Reader
	}
	var id Id
	if _, err := io.ReadFull(random, id[:]); err != nil {
		return Id{}, fmt.Errorf("record: draw: %w", err)
	}
	return id, nil
}

// Reads this ingester's merge stream of the migration: its head, leaves and newest counter (recordMergeStreamRead).
func readRecordMergeStream(ctx context.Context, streams RecordMergeStreams, logId Id, sidecarId Id, migrationId Id) (*recordMergeStreamRead, error) {
	read := &recordMergeStreamRead{leaves: map[[sha256.Size]byte]bool{}, taken: map[[sha256.Size]byte]bool{}}
	heads, err := streams.MergedStreams(ctx, logId)
	if err == nil {
		err = recordMergesJudged(heads)
	}
	if err != nil {
		return nil, err
	}
	for _, head := range heads {
		if head.SidecarId == sidecarId && head.MigrationId == migrationId {
			read.head = head
		}
	}
	if read.head == nil || read.head.Version == 0 {
		return read, nil
	}
	versions, err := streams.ReadMerged(ctx, logId, sidecarId, migrationId, 0)
	if err != nil {
		return nil, err
	}
	defer CloseRecordStreamVersions(versions)
	if !recordMergeHistoryReaches(versions, 0, read.head.Version, read.head.Chain) {
		return nil, fmt.Errorf("%w: the merge stream's history does not reach its head", ErrRecordEntryRefused)
	}
	for _, version := range versions {
		for _, streamEntry := range version.Entries {
			if counter, ok := RecordStreamPathCounter(streamEntry.Path); ok {
				read.counter = max(read.counter, counter)
			}
			// its header's Signed alone, from its framing, so an entry past the working set is never whole here
			signed, err := recordEntrySignedOf(streamEntry.Entry)
			if err != nil {
				return nil, err
			}
			header, _, err := recordSignedHeader(signed)
			if err != nil {
				// what the stream's readers refuse, never this pass's to file again
				continue
			}
			read.leaves[header.LeafHash()] = true
		}
	}
	return read, nil
}

// An entry's header's Signed bytes, read from its framing (recordEntryPlacesOf), its body never read.
func recordEntrySignedOf(source BlobSource) ([]byte, error) {
	places, err := recordEntryPlacesFrom(source)
	if err != nil {
		return nil, err
	}
	return places.signed, nil
}

// recordEntryPlacesOf over a whole entry.
func recordEntryPlacesFrom(source BlobSource) (*recordEntryPlaces, error) {
	reader := NewBlobReader(source)
	defer reader.Close()
	wire := &recordWireReader{source: reader, window: make([]byte, recordWireWindowByteCount)}
	return recordEntryPlacesOf(wire, 0, source.Size())
}

// One pass: the merge stream read, then each standing deposit of the merge ref in version order, its entries copied
// out of the lent batch into blobs and filed in pushes of the stream's own before the next is read, so one batch is
// held at a time, then one CONSUME of every deposit settled. A merge stream its EvsMoved closed takes nothing. The first
// failure to read, push or consume stops the pass, keeping what it did.
func (self *recordMergeIngest) ingest(ctx context.Context) (*recordMergeIngestOutcome, error) {
	outcome := &recordMergeIngestOutcome{}
	stream, err := readRecordMergeStream(ctx, self.streams, self.logId, self.sidecarId, self.migrationId)
	if err != nil {
		return nil, err
	}
	if stream.head != nil && stream.head.Moved != nil {
		return outcome, nil
	}
	settled := []Id{}
	consumedThrough := uint64(0)
	err = self.streams.ReadMergeDeposits(ctx, self.logId, self.sidecarId, self.migrationId, func(deposit *RecordStreamDepositVersion) error {
		filing, err := self.readDeposit(ctx, stream, deposit, outcome)
		if err != nil {
			return err
		}
		defer filing.close()
		if filing.kept {
			outcome.Left += 1
			return nil
		}
		if err := self.file(ctx, stream, filing, outcome); err != nil {
			return err
		}
		settled = append(settled, filing.depositId)
		if outcome.Left == 0 {
			consumedThrough = max(consumedThrough, filing.version)
		}
		return nil
	})
	if err != nil {
		return outcome, err
	}
	if len(settled) == 0 {
		return outcome, nil
	}
	pushId, err := self.drawId()
	if err != nil {
		return outcome, err
	}
	consume := &RecordStreamConsume{PushId: pushId, DepositorSidecarId: self.sidecarId, DepositIds: settled, ConsumedThrough: consumedThrough}
	testHookBarrier("record.merge.consume.before", recordChainIdText(self.logId))
	_, err = self.streams.ConsumeMerge(ctx, self.logId, self.migrationId, consume)
	testHookBarrier("record.merge.consume.after", recordChainIdText(self.logId))
	if code, ok := RecordStreamRefusalCode(err); ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT {
		// consumed already, by an earlier pass whose answer never came
		err = nil
	}
	return outcome, err
}

// The erasure check precedes both duplicate checks. A private index failure ends the visit before
// any filing can be written. It cannot be treated as an absent leaf or an entry with a live key.
func (self *recordMergeIngest) filingState(ctx context.Context, stream *recordMergeStreamRead, keyed bool, id Id, leaf [sha256.Size]byte) (bool, bool, error) {
	if keyed && self.erased != nil {
		erased, err := self.erased(ctx, id)
		if err != nil {
			return false, false, err
		}
		keyed = !erased
	}
	held := stream.leaves[leaf] || stream.taken[leaf]
	if !held && self.holds != nil {
		found, err := self.holds(ctx, leaf)
		if err != nil {
			return false, false, err
		}
		held = found
	}
	return keyed, held, nil
}

// Steps 1 to 6 for one deposit of the merge ref, during its visit: what to file of it, each entry copied out of the
// lent batch, or kept where a read failed.
func (self *recordMergeIngest) readDeposit(ctx context.Context, stream *recordMergeStreamRead, deposit *RecordStreamDepositVersion, outcome *recordMergeIngestOutcome) (*recordMergeFiling, error) {
	filing := &recordMergeFiling{depositId: deposit.DepositId, version: deposit.Version}
	entries, err := recordMergeBatchParse(deposit.Batch, self.settings.DepositByteCount)
	if err != nil && !errors.Is(err, ErrRecordDepositInvalid) {
		filing.kept = true
		return filing, nil
	}
	if err != nil {
		// 1 parse
		self.raise(SidecarRecordAlarmBadEntry, self.sidecarId)
		outcome.Refused += 1
		return filing, nil
	}
	// the pin a push of this pass declares, which a compromise revocation of a writer must not reach
	position := self.auth.Pin().GetVersion()
	for _, entry := range entries {
		// 2 signer and 3 right: merged, no pin judged
		verified, _, err := verifyRecordMergedEntry(self.auth, self.logId, entry.Signed, &self.sourceLogId, position, self.vouched)
		if err != nil {
			writerId := self.sidecarId
			if header, _, parseErr := recordSignedHeader(entry.Signed); parseErr == nil {
				writerId = recordIdOf(header.Header.GetWriterSidecarId())
			}
			self.raise(SidecarRecordAlarmBadEntry, writerId)
			outcome.Refused += 1
			continue
		}
		header := verified.Header
		writerId := recordIdOf(header.Header.GetWriterSidecarId())
		places, err := recordEntryPlacesFrom(entry.Entry)
		if err != nil && !errors.Is(err, ErrRecordDepositInvalid) {
			filing.close()
			return &recordMergeFiling{depositId: deposit.DepositId, version: deposit.Version, kept: true}, nil
		}
		if err != nil || places.bodyApart {
			// a merge stream holds no body file: the merge joins a body apart before it deposits
			self.raise(SidecarRecordAlarmBadEntry, writerId)
			outcome.Refused += 1
			continue
		}
		keyed := entry.Key != nil
		// 4 body
		if keyed {
			if err := recordOpenCheck(header, entry.SealedBody, entry.Key, entry.Salt); err != nil {
				if !errors.Is(err, ErrRecordBodyInvalid) {
					filing.close()
					return &recordMergeFiling{depositId: deposit.DepositId, version: deposit.Version, kept: true}, nil
				}
				self.raise(SidecarRecordAlarmBadEntry, writerId)
				outcome.Refused += 1
				continue
			}
		}
		leaf := header.LeafHash()
		keyed, held, err := self.filingState(ctx, stream, keyed, recordIdOf(header.Header.GetEntryId()), leaf)
		if err != nil {
			filing.close()
			return nil, err
		}
		if held {
			continue
		}
		blob, err := recordMergeEntryBlob(self.store, self.budget, entry.Entry, !keyed, nil)
		if err != nil {
			filing.close()
			return &recordMergeFiling{depositId: deposit.DepositId, version: deposit.Version, kept: true}, nil
		}
		filed := &recordMergeFiled{header: header, entry: blob, leaf: leaf}
		if keyed {
			filed.key, filed.salt = bytes.Clone(entry.Key), bytes.Clone(entry.Salt)
		}
		stream.taken[leaf] = true
		filing.entries = append(filing.entries, filed)
	}
	return filing, nil
}

// Step 8 for one deposit's entries: pushes of at most a push's entries, each from the stream's next e/<n>, the keyed
// ones re-slotted to its slot's rows in order. A push holds a run of the deposit's order that §16.8's order within a
// push keeps (RecordCompareInPush), and the next starts where it would not, so the stream reads in the deposit's
// order: a writer's run goes whole, writers that interleave in time a push a turn.
func (self *recordMergeIngest) file(ctx context.Context, stream *recordMergeStreamRead, filing *recordMergeFiling, outcome *recordMergeIngestOutcome) error {
	pushEntryCount := recordPushEntryCount(self.settings)
	for start := 0; start < len(filing.entries); {
		end := start + 1
		for end < len(filing.entries) && end-start < pushEntryCount &&
			RecordCompareInPush(filing.entries[end-1].header, filing.entries[end].header) < 0 {
			end += 1
		}
		chunk := filing.entries[start:end]
		if err := self.push(ctx, stream, chunk); err != nil {
			return err
		}
		outcome.Filed += len(chunk)
		start = end
	}
	return nil
}

// One push of entries to the merge stream, at the state's pin now.
func (self *recordMergeIngest) push(ctx context.Context, stream *recordMergeStreamRead, entries []*recordMergeFiled) error {
	pushId, err := self.drawId()
	if err != nil {
		return err
	}
	slotId, err := self.drawId()
	if err != nil {
		return err
	}
	push := &RecordStreamPush{PushId: pushId, WriterSidecarId: self.sidecarId, SlotId: slotId, AuthPin: self.auth.Pin()}
	made := []*Blob{}
	rows := [][]byte{}
	defer func() {
		for _, blob := range made {
			blob.Close()
		}
		for _, row := range rows {
			clear(row)
		}
	}()
	counter := stream.counter
	keyIndex := uint32(0)
	for _, filed := range entries {
		counter += 1
		path, err := RecordStreamPath(counter)
		if err != nil {
			return err
		}
		entry := filed.entry
		if filed.key != nil {
			reslotted, _, err := recordEntryReslotSource(self.store, self.budget, filed.entry, &slotId, keyIndex, false)
			if err != nil {
				return err
			}
			made = append(made, reslotted)
			row, err := RecordSlotRowJoin(filed.key, filed.salt)
			if err != nil {
				return err
			}
			rows = append(rows, row)
			push.SlotRows = append(push.SlotRows, &RecordSlotRow{KeyIndex: keyIndex, Row: row})
			entry = reslotted
			keyIndex += 1
		}
		push.Entries = append(push.Entries, &RecordStreamEntry{Path: path, Entry: entry})
	}
	testHookBarrier("record.merge.push.before", recordChainIdText(self.logId))
	_, err = self.streams.AppendMerged(ctx, self.logId, self.migrationId, push)
	testHookBarrier("record.merge.push.after", recordChainIdText(self.logId))
	if err != nil {
		return err
	}
	stream.counter = counter
	for _, filed := range entries {
		stream.leaves[filed.leaf] = true
	}
	return nil
}

// A merge deposit's batch as RecordDepositBatchParse reads a deposit's, but an entry may come keyless, its key and
// salt both empty, as the merge deposits a header the source erased, which then holds no sealed body (record_merge.go).
// One alone past byteCount is a keyed entry's, parsed from its framing. Any failure is ErrRecordDepositInvalid; a
// read that fails is the store's.
func recordMergeBatchParse(source BlobSource, byteCount int) ([]*RecordDepositedEntry, error) {
	if int64(byteCount) < source.Size() {
		entry, err := recordDepositParseAlone(source)
		if err != nil {
			return nil, err
		}
		return []*RecordDepositedEntry{entry}, nil
	}
	batchBytes, err := RecordStreamBytes(source)
	if err != nil {
		return nil, err
	}
	defer clear(batchBytes)
	batch := &protocol.RecordDepositBatch{}
	if err := proto.Unmarshal(batchBytes, batch); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecordDepositInvalid, err)
	}
	if len(batch.GetEntries()) == 0 || recordDepositEntryCount < len(batch.GetEntries()) {
		return nil, fmt.Errorf("%w: %d entries", ErrRecordDepositInvalid, len(batch.GetEntries()))
	}
	if 1 < len(batch.GetEntries()) && byteCount < len(batchBytes) {
		return nil, fmt.Errorf("%w: %d entries in %d bytes", ErrRecordDepositInvalid, len(batch.GetEntries()), len(batchBytes))
	}
	deposited := make([]*RecordDepositedEntry, 0, len(batch.GetEntries()))
	for _, deposit := range batch.GetEntries() {
		keyless := len(deposit.GetKey()) == 0 && len(deposit.GetSalt()) == 0
		if !keyless && (len(deposit.GetKey()) != RecordKeyByteCount || len(deposit.GetSalt()) != RecordSaltByteCount) {
			return nil, fmt.Errorf("%w: a key of %d bytes and a salt of %d", ErrRecordDepositInvalid, len(deposit.GetKey()), len(deposit.GetSalt()))
		}
		fields := &recordEntryFields{}
		if err := fields.parse(deposit.GetEntry()); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecordDepositInvalid, err)
		}
		if len(fields.keySlotId) != 0 || fields.keyIndex != 0 {
			return nil, fmt.Errorf("%w: a deposited entry names a slot", ErrRecordDepositInvalid)
		}
		if keyless && (len(fields.sealedBody) != 0 || fields.bodyApart) {
			return nil, fmt.Errorf("%w: a keyless entry with a body", ErrRecordDepositInvalid)
		}
		entry := &RecordDepositedEntry{
			Entry:      BlobOf(bytes.Clone(deposit.GetEntry())),
			Signed:     fields.signed,
			SealedBody: BlobOf(fields.sealedBody),
		}
		if !keyless {
			testHookSecret("record_entry_key", deposit.GetKey())
			testHookSecret("record_entry_salt", deposit.GetSalt())
			entry.Key, entry.Salt = bytes.Clone(deposit.GetKey()), bytes.Clone(deposit.GetSalt())
		}
		deposited = append(deposited, entry)
	}
	return deposited, nil
}

// A merged entry's bytes as a merge files them, from an entry as stored: every field as it came but key_slot_id and
// key_index, which its next slot names; for a header alone (keyless) its sealed_body and body_apart too; and a body
// that sat apart (joined) inline as its sealed_body, body_apart out. Written a field at a time into a blob of store's
// under budget, so no entry is whole here past it (owner decision 815). The fields are refused as
// recordEntryFields.parse refuses them, as ErrRecordDepositInvalid.
func recordMergeEntryBlob(store SidecarStore, budget *BlobBudget, source BlobSource, keyless bool, joined BlobSource) (*Blob, error) {
	reader := NewBlobReader(source)
	defer reader.Close()
	wire := &recordWireReader{source: reader, window: make([]byte, recordWireWindowByteCount)}
	if _, err := recordEntryPlacesOf(wire, 0, source.Size()); err != nil {
		return nil, err
	}
	writer := NewBlobWriter(store, budget)
	defer writer.Abort()
	err := wire.walk(0, source.Size(), false, func(field *recordWireField) error {
		switch field.number {
		case recordEntryKeySlotIdField, recordEntryKeyIndexField:
			return nil
		case recordEntrySealedBodyField, recordEntryBodyApartField:
			if keyless || joined != nil {
				return nil
			}
		}
		_, err := io.Copy(writer, io.NewSectionReader(reader, field.start, field.end-field.start))
		return err
	})
	if err != nil {
		return nil, err
	}
	if joined != nil && !keyless {
		head := protowire.AppendTag(nil, recordEntrySealedBodyField, protowire.BytesType)
		head = protowire.AppendVarint(head, uint64(joined.Size()))
		if _, err := writer.Write(head); err != nil {
			return nil, err
		}
		if _, err := io.Copy(writer, io.NewSectionReader(joined, 0, joined.Size())); err != nil {
			return nil, err
		}
	}
	return writer.Blob()
}
