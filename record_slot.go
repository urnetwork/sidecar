// The writer's plans and slots, on every leg: what a push or deposit will carry, journaled before it first goes, and
// the stream's counter. In the record component's sealed directory:
//
//	push/<log_id>     the one plan outstanding for the log: its push id, its slot id or deposit id, the pin it
//	                  declares, and each entry's place, a stream path and key index, or a seq for a deposit
//	stream/<log_id>   the newest counter this writer's stream holds, which a commit raises
//	ingested/<log_id>/<counter>
//	                  an ingested entry past DepositByteCount, as deposited, which the log's plan names at that
//	                  counter: written before the plan, removed once it settles, and one no plan names, a kill's
//	                  leftover, at the writer's start or when the log next journals one
//
// A plan names this writer's own entries by seq, whose bytes and keys the chain's journal holds until the commit is
// acknowledged, and carries an ingested entry, its bytes, key and salt (RECORD-M3-04), since the deposit it came from
// is consumed only after: whole, or, past DepositByteCount, by its file, its header's Signed beside it, so neither the
// writer nor its plan holds such an entry whole, and its push takes it as a blob (owner decision 815). Push, slot and
// deposit ids are random per push statement (§11.6): a retry of the plan keeps them, and a plan built again after a
// refusal draws new ones. A slot object holds one row a key, key || salt, 64 B, at its key_index, 0 for the first entry
// of the push, so 64 rows wrapped at 104 B stay inside 8 KiB (§16.8).
//
// The stream's counter, from 1, names each entry's path (record_route.go); in a stream that holds no ingested entry it
// equals seq. A counter the file has lost, or one evs refused the paths of, is read back from the stream itself: the
// signed file creations retain their counters even after a later removal.
//
// Safe for concurrent use, through the writer's locks.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"slices"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The plan, counter and ingested entry files' format values.
const (
	recordPlanDirectory     = "push"
	recordCounterDirectory  = "stream"
	recordIngestedDirectory = "ingested"
	recordPlanVersion       = 1
	recordCounterVersion    = 1
)

// One push or deposit, planned for a log.
type recordPushPlan struct {
	Version int  `json:"version"`
	LogId   Id   `json:"log_id"`
	Deposit bool `json:"deposit"`
	PushId  Id   `json:"push_id"`
	// A remote Community plan keeps this identity across new statements and interrupted delivery.
	Order *recordPlanOrder `json:"order,omitempty"`
	// a stream push's slot object, zero for a push of bodies alone
	SlotId Id `json:"slot_id"`
	// a deposit's id in its ref
	DepositId  Id     `json:"deposit_id"`
	PinVersion uint64 `json:"pin_version"`
	PinChain   []byte `json:"pin_chain"`
	// in the push's order: (writer, seq); none in a push of bodies alone
	Entries []*recordPlanEntry `json:"entries"`
	// held bodies the push carries, whose headers went before (DESIGN-COMPUTE §24.5)
	Bodies []*recordPlanBody `json:"bodies,omitempty"`
	// Process-local charge for a dispatched plan. Never changes durable or signed bytes.
	historyBytes   int64
	historyCharged bool
}

// One entry's place in a plan.
type recordPlanEntry struct {
	// this writer's own entry, by its seq in the journal; 0 for an ingested one
	Seq      uint64              `json:"seq,omitempty"`
	Ingested *recordPlanIngested `json:"ingested,omitempty"`
	// a stream push's path and key index
	Path     string `json:"path,omitempty"`
	Counter  uint64 `json:"counter,omitempty"`
	KeyIndex uint32 `json:"key_index"`
	// DESIGN-COMPUTE §24.5: a body-apart entry's body file in this push, s/<counter>; or, held at a cap, none, and the
	// body waits in the writer's body store once the push commits
	BodyPath string `json:"body_path,omitempty"`
	BodyHeld bool   `json:"body_held,omitempty"`
}

// A held body a stream push carries beside its entries (DESIGN-COMPUTE §24.5), from the writer's body store.
type recordPlanBody struct {
	Seq     uint64 `json:"seq"`
	Counter uint64 `json:"counter"`
	Path    string `json:"path"`
}

// An ingested entry as a plan carries it: its RecordEntry bytes as deposited, or past DepositByteCount the file that
// holds them, with their size, SHA-256 and header's Signed; its key and salt; and the deposit.
type recordPlanIngested struct {
	Entry     []byte `json:"entry,omitempty"`
	EntryFile string `json:"entry_file,omitempty"`
	// A path conflict can move the stream entry while its local sealed file keeps its original name.
	FileCounter    uint64 `json:"file_counter,omitempty"`
	EntryByteCount int64  `json:"entry_byte_count,omitempty"`
	EntrySha256    []byte `json:"entry_sha256,omitempty"`
	Signed         []byte `json:"signed,omitempty"`
	Key            []byte `json:"key"`
	Salt           []byte `json:"salt"`
	DepositorId    Id     `json:"depositor_id"`
	DepositId      Id     `json:"deposit_id"`
	// an entry past DepositByteCount in the blob this process holds it in, the plan's until it settles; nil for one
	// a plan read back after a restart names by its file alone
	blob *Blob
}

// One entry an ingester hands the writer (RECORD-M3-04): verified, its body opened, its bytes as deposited, or past
// DepositByteCount a blob holding them and its header's Signed (owner decision 815).
type recordIngestedEntry struct {
	entry       []byte
	blob        *Blob
	signed      []byte
	key         []byte
	salt        []byte
	header      *StoredRecordHeader
	depositorId Id
	depositId   Id
}

// The header of a planned ingested entry, from its bytes or, journaled apart, its Signed.
func (self *recordPlanIngested) header() (*StoredRecordHeader, error) {
	signedBytes := self.Signed
	if self.EntryFile == "" {
		split, _, err := recordEntrySplit(self.Entry)
		if err != nil {
			return nil, err
		}
		signedBytes = split
	}
	header, _, err := recordSignedHeader(signedBytes)
	return header, err
}

// The waiting form of a planned ingested entry, parsed again, for a plan refused before it committed: one journaled
// apart takes the blob the plan held, or its file read back. False for one that no longer parses or reads, which the
// caller drops: its deposit is still unconsumed, so the next ingest takes it again.
func (self *recordWriter) waitingIngestedOf(planned *recordPlanIngested) (*recordIngestedEntry, bool) {
	header, err := planned.header()
	if err != nil {
		return nil, false
	}
	waiting := &recordIngestedEntry{
		key:         bytes.Clone(planned.Key),
		salt:        bytes.Clone(planned.Salt),
		header:      header,
		depositorId: planned.DepositorId,
		depositId:   planned.DepositId,
	}
	if planned.EntryFile == "" {
		waiting.entry = bytes.Clone(planned.Entry)
		return waiting, true
	}
	waiting.signed = bytes.Clone(planned.Signed)
	waiting.blob, planned.blob = planned.blob, nil
	if waiting.blob == nil {
		read, err := self.readIngestedEntry(planned, nil)
		if err != nil {
			return nil, false
		}
		waiting.blob = read
	}
	return waiting, true
}

// An ingested entry's file name: its stream counter in 20 decimal digits.
func recordIngestedName(logId Id, counter uint64) string {
	return fmt.Sprintf("%s/%s/%0*d", recordIngestedDirectory, recordChainIdText(logId), recordChainSeqDigitCount, counter)
}

// Journals each ingested entry plan holds in a blob in its own file, named by the plan at its counter, a chunk at a
// time: first taking away any file a kill left under the log, since no plan of the log stands while one is built.
func (self *recordWriter) journalIngestedEntries(plan *recordPushPlan) error {
	if !slices.ContainsFunc(plan.Entries, func(planEntry *recordPlanEntry) bool {
		return planEntry.Ingested != nil && planEntry.Ingested.blob != nil
	}) {
		return nil
	}
	if err := self.removeIngestedEntries(recordIngestedDirectory+"/"+recordChainIdText(plan.LogId)+"/", nil); err != nil {
		return err
	}
	for _, planEntry := range plan.Entries {
		planned := planEntry.Ingested
		if planned == nil || planned.blob == nil {
			continue
		}
		name := recordIngestedName(plan.LogId, planEntry.Counter)
		writer, err := self.store.Create(name)
		if err != nil {
			return fmt.Errorf("record: an ingested entry: %w", err)
		}
		digest := sha256.New()
		reader := planned.blob.Reader()
		_, err = io.Copy(io.MultiWriter(writer, digest), reader)
		reader.Close()
		if err == nil {
			err = writer.Commit()
		}
		writer.Close()
		if err != nil {
			return fmt.Errorf("record: an ingested entry: %w", err)
		}
		planned.EntryFile, planned.EntryByteCount, planned.EntrySha256 = name, planned.blob.Size(), digest.Sum(nil)
	}
	return nil
}

// A planned ingested entry's file read back into a blob under budget (nil a private one), which the caller closes,
// held to the size and SHA-256 the plan names: ErrRecordChainCorrupt for one that is not.
func (self *recordWriter) readIngestedEntry(planned *recordPlanIngested, budget *BlobBudget) (*Blob, error) {
	return recordReadFileBlob(self.store, budget, &recordBodyFile{name: planned.EntryFile, byteCount: planned.EntryByteCount, sha256: planned.EntrySha256})
}

// Removes the ingested entry files under prefix whose names keep does not hold.
func (self *recordWriter) removeIngestedEntries(prefix string, keep map[string]bool) error {
	entries, err := self.store.List(prefix)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if keep[entry.Name] {
			continue
		}
		if err := self.store.Remove(entry.Name); err != nil {
			return fmt.Errorf("record: an ingested entry: %w", err)
		}
	}
	return nil
}

// Takes away a settled plan's ingested entry files and closes the blobs it held them in: a file that stays is a
// leftover the writer's start or the log's next journaling takes away, so a failure here holds nothing back.
func (self *recordWriter) settleIngestedEntries(plan *recordPushPlan) {
	for _, planEntry := range plan.Entries {
		planned := planEntry.Ingested
		if planned == nil || planned.EntryFile == "" {
			continue
		}
		if err := self.store.Remove(planned.EntryFile); err != nil {
			self.log.Warningf("[record]log %s kept an ingested entry's file: %s", plan.LogId, err)
		}
		if planned.blob != nil {
			planned.blob.Close()
			planned.blob = nil
		}
	}
}

// The plan's own seqs, ascending.
func (self *recordPushPlan) ownSeqs() []uint64 {
	seqs := []uint64{}
	for _, entry := range self.Entries {
		if entry.Ingested == nil {
			seqs = append(seqs, entry.Seq)
		}
	}
	slices.Sort(seqs)
	return seqs
}

// The highest stream counter the plan takes, 0 for a deposit.
func (self *recordPushPlan) lastCounter() uint64 {
	var counter uint64
	for _, entry := range self.Entries {
		counter = max(counter, entry.Counter)
	}
	return counter
}

// The plan file of a log.
func recordPlanName(logId Id) string {
	return recordPlanDirectory + "/" + recordChainIdText(logId)
}

// The counter file of a log.
func recordCounterName(logId Id) string {
	return recordCounterDirectory + "/" + recordChainIdText(logId)
}

// Every journaled plan, refusing one that does not decode or whose name is not its log's.
func (self *recordWriter) readPlans() ([]*recordPushPlan, error) {
	entries, err := self.store.List(recordPlanDirectory + "/")
	if err != nil {
		return nil, err
	}
	plans := []*recordPushPlan{}
	for _, entry := range entries {
		content, err := self.chain.readFile(entry.Name)
		if err != nil {
			return nil, err
		}
		plan := &recordPushPlan{}
		if err := recordChainDecode(content, plan); err != nil || plan.Version != recordPlanVersion || recordPlanName(plan.LogId) != entry.Name ||
			len(plan.Entries) == 0 && (plan.Deposit || len(plan.Bodies) == 0) {
			return nil, fmt.Errorf("%w: plan %s", ErrRecordChainCorrupt, entry.Name)
		}
		// an ingested entry journaled apart is at its counter's name, of the size and hash it names
		for _, planEntry := range plan.Entries {
			if planEntry == nil || !plan.Deposit && planEntry.Counter == 0 {
				return nil, fmt.Errorf("%w: an invalid entry in plan %s", ErrRecordChainCorrupt, entry.Name)
			}
			planned := planEntry.Ingested
			if planned == nil || planned.EntryFile == "" {
				continue
			}
			counter := planned.FileCounter
			if counter == 0 {
				counter = planEntry.Counter
			}
			if planned.EntryFile != recordIngestedName(plan.LogId, counter) ||
				planned.EntryByteCount <= 0 || len(planned.EntrySha256) != sha256.Size || len(planned.Entry) != 0 || len(planned.Signed) == 0 {
				return nil, fmt.Errorf("%w: plan %s names an ingested entry's file it may not", ErrRecordChainCorrupt, entry.Name)
			}
		}
		plans = append(plans, plan)
	}
	return plans, nil
}

// The counter file's document.
type recordCounterDocument struct {
	Version int    `json:"version"`
	LogId   Id     `json:"log_id"`
	Counter uint64 `json:"counter"`
	// The same writer's durable chain when this counter committed. Older counter files have no such evidence.
	Chain *recordChainHeadDocument `json:"chain,omitempty"`
}

// Records the committed path counter and the durable chain that accounts for the files through it.
func (self *recordWriter) writeCounter(logId Id, counter uint64) error {
	return retryStaleSidecarStore(context.Background(), self.store, func() error { return self.writeCounterOnce(logId, counter) })
}

// writeCounter in a batch begun before it reads the head, which may name an entry whose sync is still to come: the
// counter's follows it in the network's log, so the counter is never durable without it.
func (self *recordWriter) writeCounterOnce(logId Id, counter uint64) error {
	batch := NewSidecarStoreBatch(self.store)
	head, err := self.chain.Head(logId)
	if err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		counter = max(counter, self.queueWithLock(logId).counter)
	}()
	content, err := json.Marshal(&recordCounterDocument{
		Version: recordCounterVersion, LogId: logId, Counter: counter,
		Chain: &recordChainHeadDocument{Version: recordChainFileVersion, LogId: logId, WriterSidecarId: self.sidecarId, Seq: head.Seq, Leaf: head.Leaf[:]},
	})
	if err != nil {
		return err
	}
	batch.Put(self.store, recordCounterName(logId), content)
	if err := batch.Commit(); err != nil {
		return fmt.Errorf("record: counter: %w", err)
	}
	return nil
}

// The last stream counter this writer durably recorded for the log.
func (self *RecordChainStore) storedCounter(logId Id) (*recordCounterDocument, error) {
	content, err := self.readFile(recordCounterName(logId))
	if err != nil {
		return nil, err
	}
	document := &recordCounterDocument{}
	if content == nil {
		return document, nil
	}
	if err := recordChainDecode(content, document); err != nil || document.Version != recordCounterVersion || document.LogId != logId {
		return nil, fmt.Errorf("%w: counter of log %s", ErrRecordChainCorrupt, logId)
	}
	if head := document.Chain; head != nil && (head.Version != recordChainFileVersion || head.LogId != logId ||
		head.WriterSidecarId != self.writerSidecarId || len(head.Leaf) != sha256.Size) {
		return nil, fmt.Errorf("%w: counter's chain of log %s", ErrRecordChainCorrupt, logId)
	}
	return document, nil
}

// The log's counter: the queue's, the file's, or read back from this writer's own stream.
func (self *recordWriter) loadCounter(ctx context.Context, logId Id) (uint64, error) {
	counter, loaded := func() (uint64, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		queue := self.queueWithLock(logId)
		return queue.counter, queue.counterLoaded
	}()
	if loaded {
		return counter, nil
	}
	fileCounter, err := self.chain.storedCounter(logId)
	if err != nil {
		return 0, err
	}
	streamCounter, err := RecordStreamCounter(ctx, self.boundStreams(), logId, self.sidecarId)
	if err != nil {
		return 0, err
	}
	counter = max(fileCounter.Counter, streamCounter)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	queue := self.queueWithLock(logId)
	queue.counter = max(queue.counter, counter)
	queue.counterLoaded = true
	return queue.counter, nil
}

// The highest file counter allocated in the writer's own stream, zero before its first file.
func RecordStreamCounter(ctx context.Context, streams RecordStreams, logId Id, writerSidecarId Id) (uint64, error) {
	read := &recordWriterStreamRead{logId: logId, writerSidecarId: writerSidecarId}
	if err := read.read(ctx, streams); err != nil {
		return 0, err
	}
	return read.counter, nil
}

// 16 random bytes as an Id: a push, slot or deposit id, drawn per push statement.
func (self *recordWriter) drawId() (Id, error) {
	random := self.random
	if random == nil {
		random = cryptorand.Reader
	}
	var id Id
	if _, err := io.ReadFull(random, id[:]); err != nil {
		return Id{}, fmt.Errorf("record: draw: %w", err)
	}
	return id, nil
}

// A plan of logId that carries nothing yet, with its push id, its pin and its place in the binding's queue, where that
// has one; and the context that goes with that place.
func (self *recordWriter) newPlan(ctx context.Context, auth RecordAuthView, logId Id) (context.Context, *recordPushPlan, error) {
	pin := auth.Pin()
	if pin == nil {
		return ctx, nil, fmt.Errorf("record: no auth pin to declare")
	}
	var order *recordPlanOrder
	if binding, ok := self.boundStreams().(recordQueueBinding); ok {
		var err error
		ctx, order, err = binding.newRecordOrder(ctx)
		if err != nil {
			return ctx, nil, err
		}
	}
	pushId, err := self.drawId()
	if err != nil {
		return ctx, nil, err
	}
	return ctx, &recordPushPlan{
		Version:    recordPlanVersion,
		Order:      order,
		LogId:      logId,
		PushId:     pushId,
		PinVersion: pin.GetVersion(),
		PinChain:   bytes.Clone(pin.GetChain()),
	}, nil
}

// Takes the bodies held of logId into a plan of their own and journals it, as buildPlan does a batch of entries: for a
// log with no entry due, whose bodies would else wait for the next one. Nil while they are held, or none fits the
// store's room.
func (self *recordWriter) buildBodiesPlan(ctx context.Context, auth RecordAuthView, logId Id) (*recordPushPlan, error) {
	if self.bodiesStay(logId, true) {
		return nil, nil
	}
	_, plan, err := self.newPlan(ctx, auth, logId)
	if err != nil {
		return nil, err
	}
	held, err := self.planHeldBodies(plan)
	if err != nil {
		return nil, err
	}
	if !held {
		// under pumpLock, as each body held anew is
		self.setBodiesHeld(logId, false)
	}
	if len(plan.Bodies) == 0 {
		return nil, nil
	}
	if err := self.installPlan(plan); err != nil {
		return nil, err
	}
	return plan, nil
}

// Takes the next batch of logId's waiting entries into a plan and journals it, or answers nil when none can go now.
// Own entries go in seq order from the lowest, so the chain reaches evs in order.
func (self *recordWriter) buildPlan(ctx context.Context, auth RecordAuthView, logId Id, deposit bool) (*recordPushPlan, error) {
	ctx, plan, err := self.newPlan(ctx, auth, logId)
	if err != nil {
		return nil, err
	}
	plan.Deposit = deposit
	var counter uint64
	if !deposit {
		loaded, err := self.loadCounter(ctx, logId)
		if err != nil {
			return nil, err
		}
		counter = loaded
	}
	placeId, err := self.drawId()
	if err != nil {
		return nil, err
	}
	if deposit {
		plan.DepositId = placeId
	} else {
		plan.SlotId = placeId
	}

	// take entries alone, so no seal lands between a seq taken and the next one left
	self.sealLock.Lock()
	taken, takenIngested := func() ([]*RecordSealedEntry, []*recordIngestedEntry) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		queue := self.queueWithLock(logId)
		seqs := queue.durableSeqsWithLock()
		taken := []*RecordSealedEntry{}
		takenIngested := []*recordIngestedEntry{}
		if deposit {
			taken = recordDepositTake(queue, seqs, self.settings.DepositByteCount)
		} else {
			limit := recordPushEntryCount(self.settings)
			for _, seq := range seqs {
				if limit <= len(taken) {
					break
				}
				taken = append(taken, queue.waitingSeqEntries[seq])
			}
			for _, ingested := range queue.waitingIngested {
				if limit <= len(taken)+len(takenIngested) {
					break
				}
				takenIngested = append(takenIngested, ingested)
			}
		}
		for _, entry := range taken {
			delete(queue.waitingSeqEntries, entry.Seq)
			delete(queue.ridingSeqs, entry.Seq)
			queue.planSeqEntries[entry.Seq] = entry
		}
		queue.pruneRidingWithLock()
		queue.waitingIngested = queue.waitingIngested[len(takenIngested):]
		return taken, takenIngested
	}()
	self.sealLock.Unlock()
	if len(taken)+len(takenIngested) == 0 {
		return nil, nil
	}

	type candidate struct {
		header   *StoredRecordHeader
		own      *RecordSealedEntry
		ingested *recordIngestedEntry
	}
	candidates := []*candidate{}
	for _, entry := range taken {
		header, err := entry.Header()
		if err != nil {
			self.restoreTaken(logId, taken, takenIngested)
			return nil, err
		}
		candidates = append(candidates, &candidate{header: header, own: entry})
	}
	for _, ingested := range takenIngested {
		candidates = append(candidates, &candidate{header: ingested.header, ingested: ingested})
	}
	// §16.8's order row: by writer, then seq, whatever the statement's token order
	slices.SortStableFunc(candidates, func(a *candidate, b *candidate) int {
		return RecordCompareInPush(a.header, b.header)
	})
	// A restored writer can build a plan before the session component opens.
	holdBodies := self.bodiesStay(logId, slices.ContainsFunc(candidates, func(row *candidate) bool {
		return row.own != nil && row.header.Kind().BodyApart()
	}))
	for index, candidate := range candidates {
		planEntry := &recordPlanEntry{}
		if candidate.own != nil {
			planEntry.Seq = candidate.own.Seq
		} else {
			planEntry.Ingested = &recordPlanIngested{
				Entry:       candidate.ingested.entry,
				Key:         candidate.ingested.key,
				Salt:        candidate.ingested.salt,
				DepositorId: candidate.ingested.depositorId,
				DepositId:   candidate.ingested.depositId,
				blob:        candidate.ingested.blob,
			}
			if candidate.ingested.blob != nil {
				planEntry.Ingested.Signed = candidate.ingested.signed
			}
		}
		if !deposit {
			planEntry.Counter = counter + uint64(index) + 1
			path, err := RecordStreamPath(planEntry.Counter)
			if err != nil {
				self.restoreTaken(logId, taken, takenIngested)
				return nil, err
			}
			planEntry.Path = path
			planEntry.KeyIndex = uint32(index)
			// DESIGN-COMPUTE §24.5: a body-apart entry's body at s/<n>, unless held; an ingested one's always rides
			apart := candidate.header.Kind().BodyApart()
			if candidate.own != nil && apart && holdBodies {
				planEntry.BodyHeld = true
			} else if apart {
				if planEntry.BodyPath, err = RecordBodyPath(planEntry.Counter); err != nil {
					self.restoreTaken(logId, taken, takenIngested)
					return nil, err
				}
			}
		}
		plan.Entries = append(plan.Entries, planEntry)
	}
	if !deposit && !holdBodies {
		// held bodies whose headers went before ride beside these entries
		if _, err := self.planHeldBodies(plan); err != nil {
			self.restoreTaken(logId, taken, takenIngested)
			return nil, err
		}
	}
	// an ingested entry past DepositByteCount in its own file, written before the plan that names it
	if err := self.journalIngestedEntries(plan); err != nil {
		self.restoreTaken(logId, taken, takenIngested)
		return nil, err
	}
	if err := self.installPlan(plan); err != nil {
		self.restoreTaken(logId, taken, takenIngested)
		return nil, err
	}
	return plan, nil
}

// Publishing the pointer follows the durable replacement, including when a refusal spends only the statement.
func (self *recordWriter) installPlan(plan *recordPushPlan) error {
	content, err := json.Marshal(plan)
	if err == nil {
		testHookBarrier("record.plan.before", recordChainIdText(plan.LogId))
		err = self.chain.writeFile(recordPlanName(plan.LogId), content)
		testHookBarrier("record.plan.after", recordChainIdText(plan.LogId))
	}
	clear(content)
	if err != nil {
		return fmt.Errorf("record: plan: %w", err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	queue := self.queueWithLock(plan.LogId)
	queue.plan, queue.pathsRefused = plan, false
	return nil
}

// Returns entries a plan took to the waiting set, when the plan was never journaled.
func (self *recordWriter) restoreTaken(logId Id, taken []*RecordSealedEntry, takenIngested []*recordIngestedEntry) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	queue := self.queueWithLock(logId)
	for _, entry := range taken {
		delete(queue.planSeqEntries, entry.Seq)
		queue.waitingSeqEntries[entry.Seq] = entry
	}
	queue.waitingIngested = append(slices.Clone(takenIngested), queue.waitingIngested...)
}

// A RecordEntry's fields as stored (§16.8), read from its wire form so neither the header's Signed nor sealed_body is
// re-encoded: what a reader verifies, and what an ingester re-slots with every other byte as it came.
type recordEntryFields struct {
	signed     []byte
	sealedBody []byte
	keySlotId  []byte
	keyIndex   uint32
	version    uint32
	// DESIGN-COMPUTE §24.5's body_apart: sealed_body is empty and the body sits at s/<n> (format 1's reservation)
	bodyApart bool
	// every field but key_slot_id and key_index, as stored, in order
	kept []byte
}

// Reads entryBytes field by field, refusing a field repeated, a known field in another wire type, and an entry with
// no header: a repeated header would merge two Signed messages, and which bytes were signed would be unclear.
func (self *recordEntryFields) parse(entryBytes []byte) error {
	return self.parseFields(entryBytes, true)
}

// A reader needs the same fields and checks as a rewrite. Only a rewrite needs the original
// wire bytes of all the fields outside the slot.
func (self *recordEntryFields) parseFields(entryBytes []byte, keepForRewrite bool) error {
	seen := map[protowire.Number]bool{}
	for rest := entryBytes; 0 < len(rest); {
		number, wireType, tagLength := protowire.ConsumeTag(rest)
		if tagLength < 0 {
			return fmt.Errorf("%w: a record entry's tag", ErrRecordStoredInvalid)
		}
		valueLength := protowire.ConsumeFieldValue(number, wireType, rest[tagLength:])
		if valueLength < 0 {
			return fmt.Errorf("%w: a record entry's field %d", ErrRecordStoredInvalid, number)
		}
		field := rest[:tagLength+valueLength]
		value := rest[tagLength : tagLength+valueLength]
		rest = rest[tagLength+valueLength:]
		switch number {
		case recordEntryHeaderField, recordEntrySealedBodyField, recordEntryKeySlotIdField:
			if wireType != protowire.BytesType || seen[number] {
				return fmt.Errorf("%w: a record entry's field %d twice or not bytes", ErrRecordStoredInvalid, number)
			}
			content, _ := protowire.ConsumeBytes(value)
			switch number {
			case recordEntryHeaderField:
				self.signed = bytes.Clone(content)
			case recordEntrySealedBodyField:
				self.sealedBody = bytes.Clone(content)
			default:
				self.keySlotId = bytes.Clone(content)
			}
		case recordEntryVersionField, recordEntryKeyIndexField:
			if wireType != protowire.VarintType || seen[number] {
				return fmt.Errorf("%w: a record entry's field %d twice or not a varint", ErrRecordStoredInvalid, number)
			}
			varint, _ := protowire.ConsumeVarint(value)
			if varint > uint64(^uint32(0)) {
				return fmt.Errorf("%w: a record entry's field %d past 32 bits", ErrRecordStoredInvalid, number)
			}
			if number == recordEntryVersionField {
				self.version = uint32(varint)
			} else {
				self.keyIndex = uint32(varint)
			}
		case recordEntryBodyApartField:
			if wireType != protowire.VarintType || seen[number] {
				return fmt.Errorf("%w: a record entry's body_apart twice or not a varint", ErrRecordStoredInvalid)
			}
			varint, _ := protowire.ConsumeVarint(value)
			self.bodyApart = varint != 0
		}
		seen[number] = true
		if keepForRewrite && number != recordEntryKeySlotIdField && number != recordEntryKeyIndexField {
			self.kept = append(self.kept, field...)
		}
	}
	if self.signed == nil {
		return fmt.Errorf("%w: a record entry with no header", ErrRecordStoredInvalid)
	}
	if self.bodyApart && len(self.sealedBody) != 0 {
		return fmt.Errorf("%w: a record entry whose body is apart and inline", ErrRecordStoredInvalid)
	}
	return nil
}

// A whole entry's bytes, its sealed body inline, as a deposit carries one, filed apart as its ingester's stream holds a
// body-apart kind's (DESIGN-COMPUTE §24.5): the entry with sealed_body out and body_apart set, its key slot named, and
// the sealed body alone. Every other field stays as stored.
func recordEntrySplitApart(entryBytes []byte, slotId *Id, keyIndex uint32) ([]byte, []byte, error) {
	entry := &recordEntryFields{}
	if err := entry.parse(entryBytes); err != nil {
		return nil, nil, err
	}
	apart := []byte{}
	for rest := entry.kept; 0 < len(rest); {
		number, wireType, tagLength := protowire.ConsumeTag(rest)
		valueLength := protowire.ConsumeFieldValue(number, wireType, rest[tagLength:])
		field := rest[:tagLength+valueLength]
		rest = rest[tagLength+valueLength:]
		if number != recordEntrySealedBodyField && number != recordEntryBodyApartField {
			apart = append(apart, field...)
		}
	}
	if slotId != nil {
		apart = protowire.AppendTag(apart, recordEntryKeySlotIdField, protowire.BytesType)
		apart = protowire.AppendBytes(apart, slotId[:])
	}
	if keyIndex != 0 {
		apart = protowire.AppendTag(apart, recordEntryKeyIndexField, protowire.VarintType)
		apart = protowire.AppendVarint(apart, uint64(keyIndex))
	}
	apart = protowire.AppendTag(apart, recordEntryBodyApartField, protowire.VarintType)
	apart = protowire.AppendVarint(apart, 1)
	return apart, entry.sealedBody, nil
}

// The RecordEntry's stored Signed bytes and sealed_body.
func recordEntrySplit(entryBytes []byte) ([]byte, []byte, error) {
	entry := &recordEntryFields{}
	if err := entry.parse(entryBytes); err != nil {
		return nil, nil, err
	}
	return entry.signed, entry.sealedBody, nil
}

// entryBytes with its key_slot_id and key_index set to name another slot's row, every other field as it came: an
// ingester's copy of a deposited entry in its own stream (RECORD.md section 5.4's stream row). slotId nil and keyIndex 0
// leave the slot fields out, as a deposit's are.
func recordEntryReslot(entryBytes []byte, slotId *Id, keyIndex uint32) ([]byte, error) {
	entry := &recordEntryFields{}
	if err := entry.parse(entryBytes); err != nil {
		return nil, err
	}
	reslotted := bytes.Clone(entry.kept)
	if slotId != nil {
		reslotted = protowire.AppendTag(reslotted, recordEntryKeySlotIdField, protowire.BytesType)
		reslotted = protowire.AppendBytes(reslotted, slotId[:])
	}
	if keyIndex != 0 {
		reslotted = protowire.AppendTag(reslotted, recordEntryKeyIndexField, protowire.VarintType)
		reslotted = protowire.AppendVarint(reslotted, uint64(keyIndex))
	}
	return reslotted, nil
}

// recordEntryReslot of an entry too large to hold whole, from its framing in source, or with apart its
// recordEntrySplitApart: the entry a push sends written to a blob of store's under budget a field at a time, every other
// byte as it came, and apart its sealed body, a view of source. The fields are refused as recordEntryFields.parse refuses them
// (recordEntryPlacesOf), as ErrRecordDepositInvalid (owner decision 815).
func recordEntryReslotSource(store SidecarStore, budget *BlobBudget, source BlobSource, slotId *Id, keyIndex uint32, apart bool) (*Blob, BlobSource, error) {
	reader := NewBlobReader(source)
	defer reader.Close()
	wire := &recordWireReader{source: reader, window: make([]byte, recordWireWindowByteCount)}
	places, err := recordEntryPlacesOf(wire, 0, source.Size())
	if err != nil {
		return nil, nil, err
	}
	writer := NewBlobWriter(store, budget)
	defer writer.Abort()
	err = wire.walk(0, source.Size(), false, func(field *recordWireField) error {
		switch field.number {
		case recordEntryKeySlotIdField, recordEntryKeyIndexField:
			return nil
		case recordEntrySealedBodyField, recordEntryBodyApartField:
			if apart {
				return nil
			}
		}
		_, err := io.Copy(writer, io.NewSectionReader(reader, field.start, field.end-field.start))
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	tail := []byte{}
	if slotId != nil {
		tail = protowire.AppendTag(tail, recordEntryKeySlotIdField, protowire.BytesType)
		tail = protowire.AppendBytes(tail, slotId[:])
	}
	if keyIndex != 0 {
		tail = protowire.AppendTag(tail, recordEntryKeyIndexField, protowire.VarintType)
		tail = protowire.AppendVarint(tail, uint64(keyIndex))
	}
	if apart {
		tail = protowire.AppendTag(tail, recordEntryBodyApartField, protowire.VarintType)
		tail = protowire.AppendVarint(tail, 1)
	}
	if _, err := writer.Write(tail); err != nil {
		return nil, nil, err
	}
	entry, err := writer.Blob()
	if err != nil {
		return nil, nil, err
	}
	if !apart {
		return entry, nil, nil
	}
	body := BlobSection(source, 0, 0)
	if places.sealedBody != nil {
		body = BlobSection(source, places.sealedBody.value, places.sealedBody.byteCount())
	}
	return entry, body, nil
}

// The header a Signed's stored bytes carry, checked as ParseStoredRecordHeader checks it, and that Signed.
func recordSignedHeader(signedBytes []byte) (*StoredRecordHeader, *bridge.Signed, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, nil, fmt.Errorf("%w: a header's Signed: %v", ErrRecordStoredInvalid, err)
	}
	header, err := ParseStoredRecordHeader(signed.GetBody())
	if err != nil {
		return nil, nil, err
	}
	return header, signed, nil
}
