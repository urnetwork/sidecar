//go:build !ios_extension

// The index files of a record log pushed beside it (§11.14's companion row; §16.10's run card; DESIGN-DETAILS 1.2.6 and
// 15.2.9; DESIGN-COMPUTE §39.10; SEARCH-M10-14; FILE-11): one host a bound record, which writes what this device's own
// stream of each log gives the log's ur/index, its entries' documents, a run's card and a document a turn, sealed and
// padded as every index file is.
//
//	when     at once when a run's first entry or the coverage entry that ends it commits; else CardInterval after the
//	         last push while an entry waits (15.2.9's when row); CardInterval after a start too, for what the process
//	         before left, which this writer's own coverage row in the index says; and at Flush, before the device exits
//	who      this device, for the streams it writes: its vault's, and a team record's or other ledger's where it writes
//	         one. Another device's stream is its own writer's, and a backfill's where that one skips it
//	not      outside §19.11's format2 gate; with the index off; a log whose payloads a private generation holds; and a
//	         vault some of whose history the person redacted, or whose redactions this device cannot read: a search
//	         reads such a vault from this device's own copy alone (search_member_history.go), so an index would hold
//	         words no search may show
//	merge    a desktop or the daemon that holds every slot of its ring merges the buckets due and builds again; a phone
//	         only while it charges on Wi-Fi (§11.14's devices row)
//	again    what an erasure left of this device's runs and its eraser did not enter, AgainAge later
//	         (record_index_again.go)
//	failure  what does not push is built again from the log after CardInterval. Nothing of it stops a record's push
//
// It runs on a goroutine of its own, so a build never holds the record's push loop. The record's own search reads what
// is not pushed yet from the local copy (search_member_record.go). No path, title or body goes into a log line (I-13).
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What a host runs on.
type recordIndexArgs struct {
	record *SidecarRecord
	client *EvsClient
	auth   func() RecordAuthView
	// Whether this device may merge now.
	mayMerge func() bool
	// Whether a log's index may hold what this device would write there now.
	admits func(logId Id, kind protocol.RepoKind) bool
	// §16.10's cadence, SidecarRecordSettings.CardInterval.
	interval time.Duration
	// Nil takes the defaults.
	settings *RecordIndexSettings
	clock    Clock
	log      Logger
}

// One log's index work.
type recordIndexLog struct {
	// An entry of this device's stream may wait for its documents.
	owed  bool
	dueAt time.Time
	// A push since the last build began asked for one at once.
	pressed bool
	// The last build that ended, for the interval between two.
	builtAt time.Time
	// The runs whose first entry this process has seen commit.
	runIds map[Id]bool
	// How far the reader had read the log's erasure ref at the last look, and whether what those ERASEs left of this
	// device's runs is still to be looked at (record_index_again.go).
	erasureVersion uint64
	againOwed      bool
}

// The index host of one bound record.
type recordIndexHost struct {
	args     *recordIndexArgs
	settings *RecordIndexSettings
	wake     chan struct{}
	done     chan struct{}
	// Held while a build runs: one at a time, a Flush's among them.
	building chan struct{}
	// One build of a log: whether every entry's document is in, and whether another goes on at once.
	build func(ctx context.Context, logId Id) (done bool, more bool, err error)

	stateLock sync.Mutex
	logs      map[Id]*recordIndexLog
	// Whether the start's look has found the logs this device writes.
	begun bool
}

// A host over args, whose work Run does.
func newRecordIndexHost(args *recordIndexArgs) (*recordIndexHost, error) {
	if args == nil || args.record == nil || args.client == nil || args.auth == nil || args.interval <= 0 {
		return nil, errInvalidSettings
	}
	copied := *args
	copied.clock, copied.log = clockOrReal(args.clock), loggerOrDefault(args.log)
	settings := args.settings
	if settings == nil {
		settings = DefaultRecordIndexSettings()
	}
	if settings.RunCount <= 0 || settings.LookInterval <= 0 || settings.FlushTimeout <= 0 {
		return nil, errInvalidSettings
	}
	host := &recordIndexHost{args: &copied, settings: settings, wake: make(chan struct{}, 1), done: make(chan struct{}), building: make(chan struct{}, 1), logs: map[Id]*recordIndexLog{}}
	host.build = host.buildStream
	return host, nil
}

// Builds what is due until ctx ends.
func (self *recordIndexHost) Run(ctx context.Context) {
	defer close(self.done)
	for ctx.Err() == nil {
		lookAt := self.begin()
		next := self.step(ctx)
		for _, lookAt := range []time.Time{lookAt, self.lookAgainAt()} {
			if !lookAt.IsZero() && (next.IsZero() || lookAt.Before(next)) {
				next = lookAt
			}
		}
		var timer <-chan time.Time
		if !next.IsZero() {
			timer = ClockAfterAt(self.args.clock, next)
		}
		select {
		case <-ctx.Done():
		case <-self.wake:
		case <-timer:
		}
	}
}

// Owes each log this device writes its own stream in a build once the interval has passed, once a start, and answers
// when to look again: the record is bound before the network's state can be read, and until then no log is known. The
// zero time once it looked.
func (self *recordIndexHost) begin() time.Time {
	begun := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.begun
	}()
	if begun {
		return time.Time{}
	}
	now := self.args.clock.Now()
	auth := self.args.auth()
	if auth.Pin() == nil {
		return now.Add(self.settings.LookInterval)
	}
	writer := self.args.record.writer.sidecarId
	logIds := recordDirectLogs(auth, writer)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.begun = true
	for _, logId := range logIds {
		// a log already here had a push, whose build takes in the whole stream
		if recordKeepsStream(auth, writer, logId) && self.logs[logId] == nil {
			self.logs[logId] = &recordIndexLog{owed: true, dueAt: now.Add(self.args.interval), runIds: map[Id]bool{}}
		}
	}
	return time.Time{}
}

// Hears a push into this device's stream of logId, on the goroutine that pushed.
func (self *recordIndexHost) pushed(logId Id, headers []*StoredRecordHeader) {
	now := self.args.clock.Now()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		log := self.logs[logId]
		if log == nil {
			log = &recordIndexLog{runIds: map[Id]bool{}}
			self.logs[logId] = log
		}
		dueAt := now
		if self.beginsOrEndsWithLock(log, headers) {
			log.pressed = true
		} else if !log.builtAt.IsZero() {
			dueAt = log.builtAt.Add(self.args.interval)
		}
		if !log.owed || dueAt.Before(log.dueAt) {
			log.dueAt = dueAt
		}
		log.owed = true
	}()
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Whether headers hold a run's first entry or the coverage entry that ends one.
func (self *recordIndexHost) beginsOrEndsWithLock(log *recordIndexLog, headers []*StoredRecordHeader) bool {
	moves := false
	for _, header := range headers {
		runId, err := IdFromBytes(header.Header.GetRunId())
		if err != nil || runId == (Id{}) {
			continue
		}
		if header.Kind() == RecordKindCoverage {
			moves = true
			delete(log.runIds, runId)
			continue
		}
		if !log.runIds[runId] {
			moves = true
			if self.settings.RunCount <= len(log.runIds) {
				clear(log.runIds)
			}
			log.runIds[runId] = true
		}
	}
	return moves
}

// Builds each log that is due, and answers when the next is, the zero time for none.
func (self *recordIndexHost) step(ctx context.Context) time.Time {
	self.noteErasures()
	now := self.args.clock.Now()
	due := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		due := []Id{}
		for logId, log := range self.logs {
			if log.owed && !now.Before(log.dueAt) {
				due = append(due, logId)
			}
		}
		return due
	}()
	slices.SortFunc(due, func(a Id, b Id) int { return a.Cmp(b) })
	for _, logId := range due {
		if ctx.Err() != nil {
			return time.Time{}
		}
		if err := self.settle(ctx, logId); err != nil && ctx.Err() == nil {
			self.args.log.Infof("[record]the index files of %s wait: %s", logId, err)
		}
	}
	// an ERASE that a build above read is looked at AgainAge from now, not from the next step, up to AgainAge away
	self.noteErasures()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	next := time.Time{}
	for _, log := range self.logs {
		if log.owed && (next.IsZero() || log.dueAt.Before(next)) {
			next = log.dueAt
		}
	}
	return next
}

// Waits for the build under way, and answers what lets the next one run; an error where ctx ends first.
func (self *recordIndexHost) holdBuilds(ctx context.Context) (func(), error) {
	select {
	case self.building <- struct{}{}:
		return func() { <-self.building }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Builds what each log owes now, before the device exits (15.2.9's when row; 1.2.6): the first failure, every log
// tried. A build under way has its log off the list already, and is waited for: the device may exit once this returns.
func (self *recordIndexHost) Flush(ctx context.Context) error {
	release, err := self.holdBuilds(ctx)
	if err != nil {
		return err
	}
	owed := func() []Id {
		defer release()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		owed := []Id{}
		for logId, log := range self.logs {
			if log.owed {
				owed = append(owed, logId)
			}
		}
		return owed
	}()
	slices.SortFunc(owed, func(a Id, b Id) int { return a.Cmp(b) })
	errs := []error{}
	for _, logId := range owed {
		errs = append(errs, self.settle(ctx, logId))
	}
	return errors.Join(errs...)
}

// Builds a log until nothing of it waits, or something holds it, and sets when it is due again.
func (self *recordIndexHost) settle(ctx context.Context, logId Id) error {
	release, err := self.holdBuilds(ctx)
	if err != nil {
		return err
	}
	defer release()
	take := func(owed bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		log := self.logs[logId]
		now := self.args.clock.Now()
		log.builtAt = now
		if owed || log.owed {
			// what waits, and what a push brought while the build ran, unless that is due sooner; a run that began or
			// ended meanwhile is due now
			if log.owed = true; log.pressed {
				log.dueAt = now
			} else if !now.Before(log.dueAt) {
				log.dueAt = now.Add(self.args.interval)
			}
		}
	}
	for {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			log := self.logs[logId]
			log.owed, log.pressed = false, false
		}()
		done, more, err := self.build(ctx, logId)
		if err != nil || !more {
			take(err != nil || !done)
			return err
		}
	}
}

// One build of a log's index push: whether every entry's document is in, and whether another build goes on at once,
// this one having stopped at its bound.
func (self *recordIndexHost) buildStream(ctx context.Context, logId Id) (done bool, more bool, err error) {
	client, record := self.args.client, self.args.record
	if auth := self.args.auth(); auth.Pin() == nil || !auth.Writes(logId, record.writer.sidecarId) || !auth.Reads(logId, record.writer.sidecarId) {
		return false, false, nil
	}
	if !client.Format2Admitted() || record.reader.readLog(logId).payloadReserved {
		return false, false, nil
	}
	repo := client.Repo(logId)
	kind, err := repo.repoKind()
	if err != nil {
		return false, false, err
	}
	if !recordEraseIndexedKind(kind) {
		return true, false, nil
	}
	if self.args.admits != nil && !self.args.admits(logId, kind) {
		return false, false, nil
	}
	if err := record.reader.Sync(ctx, logId); err != nil {
		return false, false, err
	}
	if self.args.admits != nil && !self.args.admits(logId, kind) {
		// the read brought a redaction made on another of the person's devices
		return false, false, nil
	}
	stream := self.stream(logId)
	if stream == nil {
		return true, false, nil
	}
	writers, err := self.writers(ctx, repo, kind, stream)
	if err != nil {
		return false, false, err
	}
	outcome, err := writers.builder.backfill(ctx)
	if errors.Is(err, errIndexNoFreeSlot) && self.args.mayMerge != nil && self.args.mayMerge() {
		if err := indexMergeDue(ctx, writers.merger, self.args.clock); err != nil {
			return false, false, err
		}
		outcome, err = writers.builder.backfill(ctx)
	}
	if err != nil {
		return false, false, err
	}
	if outcome.skipped == indexBackfillSkipOff {
		return true, false, nil
	}
	for _, ref := range outcome.refs {
		switch {
		case max(ref.h, ref.coverage.indexedThrough) == ref.pin:
		case outcome.committed != nil && writers.content.stoppedAt(ref.h):
			// the build's bound, not the log's end
			return false, true, nil
		default:
			// a document an erasure holds waits for its CUT
			return false, false, nil
		}
	}
	if version, owed := self.againOwed(logId); owed {
		settled, err := self.enterAgain(ctx, logId, kind, writers)
		if err != nil || !settled {
			return false, false, err
		}
		self.againDone(logId, version)
	}
	return true, false, nil
}

// This device's own stream of a log as the reader holds it, nil before its first push there.
func (self *recordIndexHost) stream(logId Id) *RecordReadStream {
	streams, _ := self.args.record.reader.Streams(logId)
	for _, stream := range streams {
		if stream.StreamSidecarId == self.args.record.writer.sidecarId && stream.RefId != (Id{}) && 0 < len(stream.Pushes) {
			return stream
		}
	}
	return nil
}

// What writes a log's index from this device's stream: the stream's content, the builder of its companion push, the
// merger its ring asks for when it is full, and what enters again the documents an erasure listed.
type recordIndexWriters struct {
	content *indexRecordContent
	builder *IndexBackfiller
	merger  *IndexMerger
	eraser  *IndexEraser
}

// The writers of one build, on the repo's current key.
func (self *recordIndexHost) writers(ctx context.Context, repo *EvsRepo, kind protocol.RepoKind, stream *RecordReadStream) (*recordIndexWriters, error) {
	client, record := self.args.client, self.args.record
	format := DefaultIndexFormatSettings()
	repoKey, err := client.args.Gkm.EnsureWritable(ctx, repo.repoId)
	if err != nil {
		return nil, err
	}
	refKey, err := indexRefKey(repoKey)
	if err != nil {
		return nil, err
	}
	padKey := func(ctx context.Context) (*indexPadKey, error) { return indexNewPadKey(repoKey) }
	isAdmin, err := repo.indexAdmins()
	if err != nil {
		return nil, err
	}
	store := newIndexEvsStore(repo, nil, true)
	refId, err := store.refId(ctx)
	if err != nil {
		return nil, err
	}
	streams := record.reader.streams()
	log, err := newIndexRecordLog(record.reader, streams, repo.repoId, kind, nil, format)
	if err != nil {
		return nil, err
	}
	content, err := newIndexRecordContent(&indexRecordContentArgs{
		log: log, reader: record.reader, streamSidecarId: stream.StreamSidecarId, refId: stream.RefId, settings: self.settings.Content,
	})
	if err != nil {
		return nil, err
	}
	builder, err := indexNewBackfiller(&indexBackfillArgs{
		store: store, repoId: repo.repoId, refId: refId, repoKind: kind, companion: true, isAdmin: isAdmin, format: format,
		tables: indexLinkedTables(), clock: self.args.clock, writer: record.writer.sidecarId, refKey: bytes.Clone(refKey),
		contents: []indexContentRef{content}, mayMerge: self.args.mayMerge != nil && self.args.mayMerge(), padKey: padKey, cards: content, own: true,
	})
	if err != nil {
		return nil, err
	}
	merger, err := indexNewMerger(&indexMergerArgs{
		store: store, repoId: repo.repoId, refId: refId, repoKind: kind, companion: true, isAdmin: isAdmin, format: format,
		padKey: padKey, tables: indexLinkedTables(), clock: self.args.clock,
	})
	if err != nil {
		return nil, err
	}
	eraser, err := indexNewEraser(&indexEraserArgs{
		store: store, eraseStore: store, repoId: repo.repoId, refId: refId, repoKind: kind, companion: true, isAdmin: isAdmin, format: format,
		eraser: record.writer.sidecarId, refKey: bytes.Clone(refKey), tables: indexLinkedTables(), mayMerge: self.args.mayMerge, padKey: padKey,
		clock: self.args.clock, log: self.args.log,
	})
	if err != nil {
		return nil, err
	}
	return &recordIndexWriters{content: content, builder: builder, merger: merger, eraser: eraser}, nil
}

// Pushes the record's index files through client until the function answered is called. A host that writes no index
// (BindSearchWrites) pushes none here either.
func (self *Sidecar) bindRecordIndex(ctx context.Context, record *SidecarRecord, client *EvsClient) (func(), error) {
	host, err := newRecordIndexHost(&recordIndexArgs{
		record: record, client: client, auth: record.writer.auth, mayMerge: self.mayMergeIndexes,
		admits: func(logId Id, kind protocol.RepoKind) bool {
			return self.searchOf().writes.Load() && !self.historyView(record, logId, kind).localOnly()
		},
		interval: self.settings.Record.CardInterval, settings: self.settings.RecordIndex, clock: self.clock, log: self.log,
	})
	if err != nil {
		return nil, err
	}
	record.setIndexing(host)
	record.writer.setPushedHook(host.pushed)
	ctx, cancel := context.WithCancel(ctx)
	go host.Run(ctx)
	return func() {
		record.writer.setPushedHook(nil)
		record.setIndexing(nil)
		cancel()
		<-host.done
	}, nil
}

// Whether this device may merge an index now: a daemon's host always, another device on Wi-Fi while charging (§11.14's
// devices row).
func (self *Sidecar) mayMergeIndexes() bool {
	conditions, _ := self.SearchConditions()
	foreground, _ := self.SearchForeground()
	current := searchConditionsOf(conditions, foreground, self.settings.Search.RemoteServe)
	return current.DaemonHost || current.OnCharge() && !current.Metered() && !current.Paused()
}

// Sets the host of the record's index files, nil for none.
func (self *SidecarRecord) setIndexing(host *recordIndexHost) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.indexing = host
}

// Pushes the index files this device's streams owe now (15.2.9's when row): what a host calls before it sleeps or
// exits. Nothing where no index is bound.
func (self *SidecarRecord) FlushIndex(ctx context.Context) error {
	host := func() *recordIndexHost {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		host, _ := self.indexing.(*recordIndexHost)
		return host
	}()
	if host == nil {
		return nil
	}
	return host.Flush(ctx)
}
