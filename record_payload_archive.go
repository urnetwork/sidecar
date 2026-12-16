//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

// Explicit bounds on one archive preparation, independent of body limits.
// Nil at construction keeps the existing observer-free owner.
type recordPayloadArchiveLimits struct {
	// One preview, including repeated IDs, all candidate rows and
	// copies consulted for context counts and selected signed lengths.
	previewTargets     int
	previewRows        int
	previewCopies      int
	previewHeaderBytes int64

	// Per recovery metadata snapshot. Zero admits no positive charge.
	journalCopies    int
	journalPathBytes int64
	journalStreams   int
	// Each document listing charges all request IDs, including misses
	// and repeats. All points share one copy and path allowance.
	documentIds int

	// One reread charges all named, missing and erased IDs and prior
	// pushes. Its journalCopies allowance covers old and new keys.
	rereadIds    int
	rereadPushes int

	// One re-entry fold counts every copy of each candidate, including
	// other streams' slot keys, then only the selected inline bodies.
	cardCopies int
	cardBytes  int64

	// One notice snapshot counts every selected inline row and its
	// stored body, including malformed requests and duplicate answers.
	noticeRows  int
	noticeBytes int64

	rows  int
	bytes int
	// A positive allowance also admits compact notes. This bounds the sum
	// of their signed envelope lengths on one selected display page.
	notePageBytes int64
	// Positive bytes bound the aggregate staging reservations of this
	// owner's display calls. Zero preserves the envelope-only limit.
	displayBytes int64
}

// A single fixed archive slot on a private, exclusively updated log. The
// reader has no aliases, fetches or other admitted observers. Local
// withdrawal invalidates the preparation before the commit decision.
type recordPayloadArchive struct {
	observer  recordArchiveObserver
	retention *RecordRetention
	limits    recordPayloadArchiveLimits
	// One budget across simultaneous leases and successive refreshes.
	displayBudget *BlobBudget
	// An inline Body existed, including a present empty one. A generic
	// Sealed-only entry and an above-threshold body have no such value.
	sizes map[*RecordReadEntry]int
	// The first reversible change per affected entry since publication.
	before map[*RecordReadEntry]RecordEntryState
	// A failed preparation can leave newer copy times even in the
	// published prefix. No fresh policy decision until retry commits.
	pending bool
}

// An archive pass over reader within limits, observing with reader's auth, clock and settings and the default retention
// settings.
func newRecordPayloadArchive(reader *RecordReader, limits recordPayloadArchiveLimits) *recordPayloadArchive {
	archive := &recordPayloadArchive{
		observer: recordArchiveObserver{
			reader: reader, auth: reader.authNow, clock: reader.clock,
			recordSettings: reader.settings, settings: DefaultRecordRetentionSettings(),
			stateLock: &sync.Mutex{}, alarmedEntryIds: map[Id]bool{},
		},
		limits: limits,
		sizes:  map[*RecordReadEntry]int{},
		before: map[*RecordReadEntry]RecordEntryState{},
	}
	if limits.displayBytes > 0 {
		archive.displayBudget = NewBlobBudget(limits.displayBytes)
	}
	return archive
}

// Install the single archive slot while assembling a private record, before
// creating any reader aliases or registering any other observer. Never
// replace a record's existing reader, pin owner, or ordinary hook order.
func newRecordPayloadRetention(record *SidecarRecord, logId Id, limits recordPayloadArchiveLimits,
	subkeys *SidecarAgentSubkeySettings) (*recordPayloadGeneration, error) {
	if record == nil || record.writer == nil || record.writer.settings == nil || record.reader != nil ||
		record.log != nil || record.retention != nil || len(record.tendHooks) != 0 {
		return nil, errRecordPayloadMode
	}
	writer := record.writer
	generation, err := newRecordPayloadOwner(&RecordReaderArgs{
		SidecarId:    writer.sidecarId,
		Store:        writer.store,
		Streams:      writer.boundStreams,
		Auth:         writer.auth,
		Alarm:        writer.alarm,
		Clock:        writer.clock,
		Settings:     writer.settings,
		Log:          writer.log,
		AgentSubkeys: subkeys,
	}, logId, &limits)
	if err != nil {
		return nil, err
	}
	record.reader = generation.reader
	generation.archive.retention = record.installRetention(&recordRetentionStart{
		logId:   logId,
		refresh: generation.startRetention,
	})
	return generation, nil
}

// A committed mark stands even if its observer retires this owner. The
// timer is a separate decision. Its random source may also initiate close.
func (self *recordPayloadGeneration) startRetention(ctx context.Context, now time.Time) (time.Time, error) {
	if err := self.sync(ctx); err != nil {
		if err == context.Canceled || err == context.DeadlineExceeded {
			return time.Time{}, err
		}
		// Tick can log this error. Keep scratch paths private.
		return time.Time{}, &recordPolicyReadError{cause: err}
	}
	self.lock.Lock()
	if self.retired {
		self.lock.Unlock()
		return time.Time{}, ErrBlobClosed
	}
	retention := self.archive.retention
	self.lock.Unlock()

	due := now.Add(retention.delay())
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.retired {
		return time.Time{}, ErrBlobClosed
	}
	retention.setDue(self.logId, due)
	return due, nil
}

// Header, kind and id never change. Body availability can change without
// a fetch. Erasures and expiries always supersede the previous state, and
// seal already retired their bodies and continuation metadata.
func (self *recordPayloadGeneration) visibleState(entry *RecordReadEntry) RecordEntryState {
	if self.archive != nil && !entry.State.KeyGone() {
		if state, ok := self.archive.before[entry]; ok {
			return state
		}
	}
	return entry.State
}

// The update already has exclusive ownership during publication. A
// post-Sync caller holds a lease over the same references. Both use the
// exact inline-body input and the same bounds.
func (self *recordPayloadGeneration) stagePolicies(ctx context.Context) (entries []*RecordReadEntry, err error) {
	archive := self.archive
	ready := false
	defer func() {
		if !ready {
			clearRecordRetentionRows(entries)
			entries = nil
		}
	}()
	remaining := archive.limits.bytes
	for i := range self.rows {
		ref := &self.rows[i]
		entry := ref.entry
		if entry.Kind() != RecordKindRetention {
			continue
		}
		if err := ctx.Err(); err != nil {
			return entries, err
		}
		if self.revoked() {
			return entries, errRecordPayloadBusy
		}
		if archive.limits.rows <= len(entries) {
			return entries, ErrBlobTooLarge
		}
		row := recordRetentionRow(entry, nil)
		entries = append(entries, row)
		size, present := archive.sizes[entry]
		if !present || entry.State.KeyGone() || entry.State == RecordEntryForked || entry.BodyInvalid {
			continue
		}
		if remaining < size {
			return entries, ErrBlobTooLarge
		}
		remaining -= size
		if ref.committed == nil || ref.inner == nil || ref.inner.Size() != int64(size) {
			return entries, io.ErrUnexpectedEOF
		}
		row.Body = make([]byte, size)
		if size != 0 {
			n, err := ref.inner.ReadAt(row.Body, 0)
			if err != nil && err != io.EOF {
				return entries, err
			}
			if n != size {
				return entries, io.ErrUnexpectedEOF
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return entries, err
	}
	ready = true
	return entries, nil
}

// The lease ends before the caller evaluates the detached snapshot. A
// failed retry can have changed metadata without adding rows, so neither
// the row count nor the prior published completeness is a freshness test.
func (self *recordPayloadGeneration) readPolicies(ctx context.Context) (entries []*RecordReadEntry, err error) {
	if err = self.acquire(); err != nil {
		return nil, err
	}
	defer func() {
		if cleanup := self.finish(); cleanup != nil {
			clearRecordRetentionRows(entries)
			entries, err = nil, errors.Join(err, cleanup)
		}
	}()
	if self.archive.pending {
		return nil, errRecordPayloadBusy
	}
	entries, err = self.stagePolicies(ctx)
	if err != nil {
		return nil, err
	}
	self.lock.Lock()
	retired := self.retired
	self.lock.Unlock()
	if retired {
		clearRecordRetentionRows(entries)
		return nil, ErrBlobClosed
	}
	return entries, nil
}

// Called with syncLock and update ownership after erasures, sealing
// and pin comparisons. Stage once, before an enrolled durable write.
// The update owns and clears the detached rows on every exit.
func (self *recordPayloadGeneration) prepareArchive(ctx context.Context, retry *bool) ([]*RecordReadEntry, error) {
	reader := self.reader
	reader.stateLock.Lock()
	unsupported := reader.fetchEveryBody != nil || len(reader.syncHooks) != 0
	reader.stateLock.Unlock()
	if unsupported {
		return nil, errRecordPayloadMode
	}
	self.archive.pending = true
	entries, err := self.stagePolicies(ctx)
	if err != nil {
		*retry = true
	}
	return entries, err
}

// Validate after staging and again at completion. A retirement after
// writer admission can leave a durable pin but cannot publish a new
// snapshot. No session admission spans a reader lock wait or observer.
func (self *recordPayloadGeneration) archiveDecision(ctx context.Context, retry *bool, commit func()) error {
	reader := self.reader
	done := ctx.Done()
	err := func() error {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		self.lock.Lock()
		defer self.lock.Unlock()
		if self.retired {
			return ErrBlobClosed
		}
		if self.pinHost != nil {
			if err := self.pinHost.enter(); err != nil {
				return err
			}
			defer self.pinHost.leave()
		}
		if self.withdrawn {
			*retry = true
			return errRecordPayloadBusy
		}
		select {
		case <-done:
			*retry = true
			return context.Canceled
		default:
		}
		if reader.fetchEveryBody != nil || len(reader.syncHooks) != 0 {
			return errRecordPayloadMode
		}
		if commit != nil {
			commit()
		}
		return nil
	}()
	if err == context.Canceled {
		return ctx.Err()
	}
	return err
}

// Publishes the generation's rows and the log's completeness once the archive decision admits it.
func (self *recordPayloadGeneration) publishArchive(ctx context.Context, log *recordReadLog, entries []*RecordReadEntry, complete bool, committed, retry *bool) error {
	archive := self.archive
	if err := self.archiveDecision(ctx, retry, func() {
		archive.pending = false
		log.complete = complete
		self.visible, self.published, self.complete = len(self.rows), true, complete
		if len(archive.before) != 0 {
			archive.before = map[*RecordReadEntry]RecordEntryState{}
		}
		*committed = true
	}); err != nil {
		return err
	}
	// Use the live writer binding and the retention service's alarm
	// history at this slot, after completion and before admitting leases.
	observer := archive.observer
	if archive.retention != nil {
		observer = archive.retention.observer()
	}
	observer.mark(self.logId, entries)
	return nil
}
