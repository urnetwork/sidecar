//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One private ordinary reader, immutable while leased. A public RecordReader has
// aliases that can still request an entire detached result without an error
// channel. Never attach this sink to such a reader.
type recordPayloadGeneration struct {
	reader      *RecordReader
	logId       Id
	store       SidecarStore
	parent      *sealedStore
	name        string
	headers     *Blob
	moreHeaders []*Blob
	rows        []recordPayloadRef
	leaves      recordPayloadLeaves
	complete    bool
	visible     int
	published   bool
	archive     *recordPayloadArchive
	pinHost     *recordPinHost
	writerQueue *evsRecordQueueOwner

	lock       sync.Mutex
	refs       int
	retired    bool
	refreshing bool
	done       chan struct{}
	cleanupErr error
	// The log's own erasure maps are the journal. Readers fail until
	// the final active reference has applied those withdrawals.
	withdrawn     bool
	withdrawalErr error
}

// Where one row's payload lives in a generation: its inline note or entry, the header and committed blobs, and its
// place in them.
type recordPayloadRef struct {
	note      *recordInlineNote
	entry     *RecordReadEntry
	headers   *Blob
	committed *Blob
	inner     BlobSource
	offset    int64
	size      int
	bodySize  int // inline display bytes, -1 for no Body
	inline    bool
	wrapped   bool
	// Verified before compacting. A charge beyond this field's range
	// refuses the selected page on an owner with display admission.
	displayHeader uint32
	continues     *Id
}

// The projection owns the byte slices. A large body's sources are borrowed
// through the visit. The projection has no copy list or mutable header alias.
type recordPayloadValue struct {
	EntryId                         Id
	Kind                            RecordKind
	State                           RecordEntryState
	BodyInvalid, BodyGeneric        bool
	SignedBytes, Body, Sealed, Salt []byte
	BodyBlob, CommittedBlob         BlobSource
}

// A private payload generation of logId, synced once and closed again if that first sync fails.
func newRecordPayloadGeneration(ctx context.Context, args *RecordReaderArgs, logId Id) (*recordPayloadGeneration, error) {
	generation, err := newRecordPayloadOwner(args, logId, nil)
	if err != nil {
		return nil, err
	}
	if err := generation.sync(ctx); err != nil {
		if cleanup := generation.close(); cleanup != nil {
			err = errors.Join(err, cleanup)
		}
		return nil, err
	}
	return generation, nil
}

// Reserve the log before any read. An archive owner may retry its first
// publication on this same reader. No lease precedes that publication.
func newRecordPayloadOwner(args *RecordReaderArgs, logId Id, limits *recordPayloadArchiveLimits) (*recordPayloadGeneration, error) {
	if args == nil || !recordPinsOnDisk(args.Store) || args.FetchEveryBody != nil {
		return nil, errors.New("record: a payload snapshot needs a native sealed store and no fetch hook")
	}
	if limits != nil && limits.displayBytes < 0 {
		return nil, ErrBlobTooLarge
	}
	parent := scratchStoreOf(args.Store).(*sealedStore)
	name := "payload-" + recordChainIdText(NewEvsSlotId())
	store, err := parent.Directory(name, "")
	if err != nil {
		return nil, err
	}
	generation := &recordPayloadGeneration{
		parent: parent, name: name, store: store, refs: 1, done: make(chan struct{}),
		reader: NewRecordReader(args), logId: logId,
	}
	log := generation.reader.readLog(logId)
	log.payloadReserved = true
	log.withdrawWithLock = generation.withdrawWithLock
	log.readLiveHold = generation.readLiveHold
	log.readDisplay = generation.readDisplay
	log.sessionTotalsWithLock = generation.sessionTotalsWithLock
	if limits != nil {
		generation.archive = newRecordPayloadArchive(generation.reader, *limits)
		log.readPolicies = generation.readPolicies
		if limits.notePageBytes > 0 {
			log.notes = &recordNoteFacts{}
			log.leafEntries = nil
			generation.leaves.batch = blobChunkByteCount / recordPayloadLeafWidth
		}
	}
	return generation, nil
}

var errRecordPayloadBusy = errors.New("record: payload snapshot in use")

// Refresh the existing reader only while no lease can observe its mutable
// entries. Reentrancy from a stream, alarm or visitor must never self-wait.
// A failed sync retires this reader, including on panic, except for
// retryable archive or enrolled pin work after a successful seal.
func (generation *recordPayloadGeneration) sync(ctx context.Context) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	generation.lock.Lock()
	if generation.retired {
		generation.lock.Unlock()
		return ErrBlobClosed
	}
	if err := generation.withdrawalErr; err != nil {
		generation.lock.Unlock()
		return err
	}
	if generation.withdrawn || generation.refreshing || generation.refs != 1 {
		generation.lock.Unlock()
		return errRecordPayloadBusy
	}
	generation.refreshing = true
	generation.refs++
	generation.lock.Unlock()
	finished, committed, retry := false, false, false
	defer func() {
		if !finished {
			generation.close()
		}
		generation.lock.Lock()
		generation.refreshing = false
		if generation.retired && err == nil && !committed {
			err = ErrBlobClosed
		}
		generation.lock.Unlock()
		// A close after the archive commit joins cleanup through wait.
		// Observers cannot run and then report a failed publication.
		if cleanup := generation.release(); cleanup != nil && !committed {
			err = errors.Join(err, cleanup)
		}
	}()
	start := len(generation.rows)
	budget := NewBlobBudget(0)
	writer := NewBlobWriter(generation.store, budget)
	defer writer.Abort()
	reader := generation.reader
	log := reader.readLog(generation.logId)
	payloads := &recordPayloadSink{
		log: log, store: generation.store, budget: budget,
		capture: func(entry *RecordReadEntry, committed *Blob, inner BlobSource) error {
			// Publish the reference internally first so every failure path owns the blob.
			ref := recordPayloadRef{
				entry: entry, committed: committed, inner: inner, offset: writer.size, size: len(entry.SignedBytes),
				inline: entry.Body != nil || entry.Sealed != nil, wrapped: entry.Sealed != nil, bodySize: -1,
			}
			if entry.Body != nil {
				ref.bodySize = len(entry.Body)
			}
			if log.notes != nil && generation.archive.displayBudget != nil && entry.Kind() == RecordKindNote {
				ref.displayHeader = recordDisplayHeaderCharge(entry.Header)
			}
			if entry.Kind() == RecordKindContext && entry.Body != nil {
				body := &protocol.ContextBody{}
				if proto.Unmarshal(entry.Body, body) == nil && len(body.GetContinuesRunId()) == len(Id{}) {
					id := recordIdOf(body.GetContinuesRunId())
					ref.continues = &id
				}
			}
			generation.rows = append(generation.rows, ref)
			if archive := generation.archive; archive != nil && entry.Kind() == RecordKindRetention && entry.Body != nil {
				archive.sizes[entry] = len(entry.Body)
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, err := writer.Write(entry.SignedBytes); err != nil {
				return err
			}
			if notes := log.notes; notes != nil {
				notes.compact(reader, entry)
				if notes.header != nil && entry.Header == notes.header {
					generation.rows[len(generation.rows)-1].compactBody()
				}
			}
			entry.SignedBytes = nil
			clear(entry.Body)
			clear(entry.Sealed)
			entry.Body, entry.Sealed = nil, nil
			if log.notes != nil {
				return generation.indexLeaf(ctx)
			}
			return nil
		},
		seal: func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			for i := range generation.rows {
				ref := &generation.rows[i]
				// The entry lost visibility under the reader lock. Close its
				// detached blob here, before comparing pins or admitting any lease.
				if ref.entry.State.KeyGone() {
					ref.continues, ref.inner = nil, nil
					if err := ref.closeBody(); err != nil {
						return err
					}
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(generation.rows) == start {
				return nil
			}
			// Only this sync's new rows need envelope storage. Keep the
			// existing chunks intact across changes and unchanged refreshes.
			headers, err := writer.Blob()
			if err != nil {
				return err
			}
			if generation.headers == nil {
				generation.headers = headers
			} else {
				generation.moreHeaders = append(generation.moreHeaders, headers)
			}
			for i := start; i < len(generation.rows); i++ {
				generation.rows[i].headers = headers
			}
			return ctx.Err()
		},
	}
	if log.notes != nil {
		payloads.lookupLeaf = generation.lookupLeaf
	}
	if archive := generation.archive; archive != nil {
		if generation.published {
			payloads.bodyStates = archive.before
		}
		var entries []*RecordReadEntry
		defer func() { clearRecordRetentionRows(entries) }()
		prepare := func() error {
			var err error
			entries, err = generation.prepareArchive(ctx, &retry)
			return err
		}
		if host := generation.pinHost; host != nil {
			payloads.pinSession = host
			seal := payloads.seal
			payloads.seal = func() error {
				if err := seal(); err != nil {
					return err
				}
				// Even a failed durable Commit can leave a newer file.
				// Retry against the installed generation, on this reader.
				archive.pending, retry = true, true
				return nil
			}
			payloads.preparePin = func() error {
				if err := host.check(); err != nil {
					return err
				}
				if err := prepare(); err != nil {
					return err
				}
				return generation.archiveDecision(ctx, &retry, nil)
			}
		}
		payloads.publish = func(complete bool) error {
			if generation.pinHost == nil {
				if err := prepare(); err != nil {
					return err
				}
			}
			return generation.publishArchive(ctx, log, entries, complete, &committed, &retry)
		}
	}
	if err := reader.syncLog(ctx, generation.logId, payloads); err != nil {
		finished = retry && err != errRecordPayloadMode
		return err
	}
	if !committed {
		generation.complete = log.complete
		if err := ctx.Err(); err != nil {
			return err
		}
		generation.visible, generation.published = len(generation.rows), true
	}
	finished = true
	return nil
}

// Stop new leases without waiting on a visitor calling close itself. The
// final borrower reports any deferred cleanup failure to its own caller.
func (self *recordPayloadGeneration) close() error {
	self.lock.Lock()
	if self.retired {
		self.lock.Unlock()
		return nil
	}
	if self.writerQueue != nil {
		self.writerQueue.stop()
	}
	self.retired = true
	self.lock.Unlock()
	return self.release()
}

// Takes a reference on the generation, after checking the pin host's session where there is one.
func (self *recordPayloadGeneration) acquire() error {
	if self.pinHost != nil {
		if err := self.pinHost.check(); err != nil {
			return err
		}
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.retired {
		return ErrBlobClosed
	}
	if self.withdrawalErr != nil {
		return self.withdrawalErr
	}
	if self.withdrawn || self.refreshing || !self.published {
		return errRecordPayloadBusy
	}
	self.refs++
	return nil
}

// Drops a reference acquire took.
func (self *recordPayloadGeneration) release() error {
	_, err := self.dropReference(nil)
	return err
}

// The last operation owns cleanup. Borrowed reads check their own
// lifetime and withdrawal at this same release point.
func (self *recordPayloadGeneration) finish() error {
	withdrawn, err := self.dropReference(nil)
	if !withdrawn {
		return err
	}
	if err != nil {
		return errors.Join(errRecordPayloadBusy, err)
	}
	return errRecordPayloadBusy
}

// A lease can itself request withdrawal or retirement. Never wait for
// another reference. Drain only as the last user, holding that reference
// until the detached sources have closed.
func (self *recordPayloadGeneration) dropReference(borrow *recordPayloadBorrow) (bool, error) {
	self.lock.Lock()
	withdrawn := self.revokedWithLock() || borrow != nil && borrow.source == nil
	var failure error
	for self.withdrawn && !self.retired && self.refs == 2 && !self.refreshing {
		self.refreshing = true
		self.lock.Unlock()
		problem := self.applyWithdrawals()
		self.lock.Lock()
		self.refreshing = false
		if problem != nil {
			failure = errors.Join(failure, problem)
			self.withdrawalErr = errors.Join(self.withdrawalErr, problem)
		}
	}
	self.refs--
	last := self.refs == 0
	self.lock.Unlock()
	if !last {
		return withdrawn, failure
	}
	err := self.withdrawalErr
	if self.headers != nil {
		if problem := self.headers.Close(); problem != nil {
			err = errors.Join(err, problem)
		}
	}
	for _, part := range self.moreHeaders {
		if problem := part.Close(); err == nil {
			err = problem
		}
	}
	for _, ref := range self.rows {
		recordClearOpenedBytes(ref.entry)
		if problem := ref.closeBody(); err == nil {
			err = problem
		}
	}
	if problem := self.leaves.drop(len(self.leaves.runs)); problem != nil {
		err = errors.Join(err, problem)
	}
	self.leaves.runs = nil
	self.rows, self.headers, self.moreHeaders = nil, nil, nil
	self.reader, self.store, self.archive = nil, nil, nil
	// Also remove chunks abandoned by a failed writer or interrupted body open.
	if cleanup := self.removeScratch(); cleanup != nil {
		err = errors.Join(err, cleanup)
	}
	self.cleanupErr = err
	close(self.done)
	return withdrawn, err
}

// Join retirement from outside a callback, after stopping new work.
func (self *recordPayloadGeneration) wait(ctx context.Context) error {
	select {
	case <-self.done:
		return self.cleanupErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// The published prefix stays readable for existing projections even
// while an archive update waits for a retry.
func (self *recordPayloadGeneration) holdInputs() (map[Id]Id, map[Id][]Id, error) {
	inputs, err := self.holdSnapshot(context.Background(), false)
	if err != nil {
		return nil, nil, err
	}
	return inputs.agents, inputs.continues, nil
}

// A fresh expiry decision requires a current, complete vault.
func (self *recordPayloadGeneration) readLiveHold(ctx context.Context) (*recordLiveHoldInputs, error) {
	return self.holdSnapshot(ctx, true)
}

// The live-hold inputs read from the generation under one reference; current asks for a current, complete vault.
func (self *recordPayloadGeneration) holdSnapshot(ctx context.Context, current bool) (inputs *recordLiveHoldInputs, err error) {
	if err = self.acquire(); err != nil {
		return nil, err
	}
	defer func() {
		if cleanup := self.finish(); cleanup != nil {
			inputs = nil
			if err == nil {
				err = cleanup
			} else {
				err = errors.Join(err, cleanup)
			}
		}
	}()
	if current && (!self.complete || self.archive != nil && self.archive.pending) {
		return nil, errRecordPayloadBusy
	}
	inputs = &recordLiveHoldInputs{agents: map[Id]Id{}, continues: map[Id][]Id{}}
	for _, ref := range self.rows[:self.visible] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		header := ref.entry.Header.Header
		if len(header.GetRunId()) != len(Id{}) {
			continue
		}
		runId := recordIdOf(header.GetRunId())
		switch ref.entry.Kind() {
		case RecordKindSessionEntry:
			if id := header.GetAgentId(); len(id) == len(Id{}) {
				inputs.agents[runId] = recordIdOf(id)
			}
		case RecordKindContext:
			if ref.continues != nil {
				inputs.continues[runId] = append(inputs.continues[runId], *ref.continues)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if current {
		// No lease across status calls. The reader's revision catches
		// changes that drained completely inside one of those calls.
		reader := self.reader
		reader.stateLock.Lock()
		log := reader.logs[self.logId]
		revision := log.searchRevision
		reader.stateLock.Unlock()
		inputs.current = func() error {
			reader.stateLock.Lock()
			defer reader.stateLock.Unlock()
			self.lock.Lock()
			defer self.lock.Unlock()
			return self.currentWithLock(reader, log, revision)
		}
		if err := inputs.current(); err != nil {
			return nil, err
		}
	}
	return inputs, nil
}

// Caller holds reader.stateLock followed by the owner lock. An update
// can change copies even on a failed, row-count-neutral archive retry.
func (self *recordPayloadGeneration) currentWithLock(reader *RecordReader, log *recordReadLog, revision uint64) error {
	if err := self.currentPrefixWithLock(reader, log, revision); err != nil {
		return err
	}
	if !self.complete || !log.complete {
		return errRecordPayloadBusy
	}
	return nil
}

// A run card pins a single stream at its last verified push. Another
// stream may be behind even after a successful archive publication.
func (self *recordPayloadGeneration) currentPrefixWithLock(reader *RecordReader, log *recordReadLog, revision uint64) error {
	if self.retired {
		return ErrBlobClosed
	}
	if self.withdrawalErr != nil {
		return self.withdrawalErr
	}
	if self.pinHost != nil {
		if err := self.pinHost.check(); err != nil {
			return err
		}
	}
	if self.withdrawn || self.refreshing || !self.published ||
		self.archive != nil && self.archive.pending || reader != self.reader || reader.logs[self.logId] != log ||
		log.searchRevision != revision {
		return errRecordPayloadBusy
	}
	return nil
}

// The reader lock protects copy listings and erasure state. The owner
// lock excludes retirement, refresh and drainage of the detached sizes.
// Neither lock nor a lease crosses a cap source callback.
func (self *recordPayloadGeneration) sessionTotalsWithLock(reader *RecordReader, log *recordReadLog) (recordSessionTotals, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	revision := log.searchRevision
	if err := self.currentWithLock(reader, log, revision); err != nil {
		return recordSessionTotals{}, err
	}
	if self.visible != len(self.rows) || self.visible != len(log.ordered) {
		return recordSessionTotals{}, errRecordPayloadBusy
	}
	var totals recordSessionTotals
	for i := range self.rows {
		ref := &self.rows[i]
		if ref.entry != log.ordered[i] || ref.size <= 0 {
			return recordSessionTotals{}, errRecordPayloadBusy
		}
		totals.add(ref.entry, ref.storedBytes())
	}
	totals.publish = func(commit func() error) error {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		self.lock.Lock()
		defer self.lock.Unlock()
		if err := self.currentWithLock(reader, log, revision); err != nil {
			return err
		}
		return commit()
	}
	return totals, nil
}

// Walk in order, or select the first matching id. Stage results until the
// entire walk succeeds. A visitor error stands. Otherwise a false visit
// stops successfully unless the context ended. The row limit includes every
// detached byte slice, even both representations of an agent body.
func (self *recordPayloadGeneration) walk(ctx context.Context, id *Id, limit int64, visit func(*recordPayloadValue) (bool, error)) (err error) {
	if err = self.acquire(); err != nil {
		return err
	}
	defer func() {
		if cleanup := self.finish(); cleanup != nil {
			err = errors.Join(err, cleanup)
		}
	}()
	var headers *BlobReader
	var part *Blob
	defer func() {
		if headers != nil {
			headers.Close()
		}
	}()
	for _, ref := range self.rows[:self.visible] {
		if err := ctx.Err(); err != nil {
			return err
		}
		if id != nil && ref.entry.EntryId != *id {
			continue
		}
		if self.revoked() {
			return errRecordPayloadBusy
		}
		if ref.headers != part {
			if headers != nil {
				headers.Close()
			}
			part = ref.headers
			headers = NewBlobReader(part)
		}
		value, err := ref.read(headers, limit)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			value.discard()
			return err
		}
		value.State = self.visibleState(ref.entry)
		more, err := self.visit(value, visit)
		if err != nil {
			return err
		}
		if !more || id != nil {
			return ctx.Err()
		}
	}
	return ctx.Err()
}

// The row's payload value, its body and salt within limit bytes; ErrBlobTooLarge past them.
func (self *recordPayloadRef) read(headers *BlobReader, limit int64) (*recordPayloadValue, error) {
	entry := self.entry
	if limit < int64(self.size) || limit-int64(self.size) < int64(len(entry.Salt)) {
		return nil, ErrBlobTooLarge
	}
	limit -= int64(self.size) + int64(len(entry.Salt))
	var inner, sealed BlobSource
	if self.inline && self.hasCommitted() {
		inner = self.inner
		if self.wrapped {
			sealed = self.committed
		}
	}
	for _, source := range []BlobSource{inner, sealed} {
		if source != nil {
			if limit < source.Size() {
				return nil, ErrBlobTooLarge
			}
			limit -= source.Size()
		}
	}
	value := &recordPayloadValue{
		EntryId: entry.EntryId, Kind: entry.Kind(), State: entry.State,
		BodyInvalid: entry.BodyInvalid, BodyGeneric: entry.BodyGeneric,
		SignedBytes: make([]byte, self.size),
	}
	if err := recordReadFull(headers, value.SignedBytes, self.offset); err != nil {
		return nil, err
	}
	if !self.inline && self.committed != nil {
		value.CommittedBlob = BlobSection(self.committed, 0, self.committed.Size())
		if self.inner != nil {
			value.BodyBlob = BlobSection(self.inner, 0, self.inner.Size())
		}
	}
	var err error
	if inner != nil {
		if value.Body, err = RecordStreamBytes(inner); err != nil {
			return nil, err
		}
	}
	if sealed != nil {
		if value.Sealed, err = RecordStreamBytes(sealed); err != nil {
			clear(value.Body)
			return nil, err
		}
	}
	value.Salt = bytes.Clone(entry.Salt)
	return value, nil
}
