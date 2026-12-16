//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"strings"
)

// Each query is one private, read-only snapshot. A caller doing a CUT
// takes the stream map once, then uses fresh point reads in caller order.
// A late scan must never be substituted for those point reads.
type recordPayloadJournalRead uint8

const (
	recordPayloadJournalHeader recordPayloadJournalRead = iota + 1
	recordPayloadJournalKeys
	recordPayloadJournalDocument
	recordPayloadJournalLate
	recordPayloadJournalStreams
	recordPayloadJournalPreview
	recordPayloadJournalReread
)

// One journal read of a private generation: which read, the entry it points at, and a dry run's targets.
type recordPayloadJournalQuery struct {
	read    recordPayloadJournalRead
	entryId Id

	// Dry run only. Preserve the requested order and multiplicity.
	targets []Id
	indexed bool

	// Borrowed only during the read of an existing journal.
	journal *recordEraseJournal

	// One document listing shares its limits and published revision
	// across the initial stream map and all later point reads.
	listing *recordPayloadDocumentListing

	// Late scan only. The caller supplies its existing first attribution
	// and exclusions. These maps remain caller-owned and unmodified.
	named     map[Id]Id
	journaled map[Id]bool
	held      map[RecordSlotKey]bool
}

// What a point lookup found of one entry: whether it is there, its position, and which of its header and fields it has.
type recordPayloadJournalMetadata struct {
	// Point lookup. A first match can have no header or no copies.
	entryId   Id
	found     bool
	ordinal   int
	hasHeader bool
	hasFields bool
	kind      RecordKind
	runId     Id
	hasRun    bool
	keys      []RecordSlotKey
	documents []recordPayloadJournalCopy

	// Separate late and stream snapshots.
	late []recordPayloadJournalLateKey
	refs map[Id]Id

	preview *recordPayloadPreview
	reread  []recordEraseRereadPoint
}

// One copy of an entry as the journal records it: its key slot, stream, version and path.
type recordPayloadJournalCopy struct {
	key      RecordSlotKey
	streamId Id
	version  uint64
	path     string
}

// A key slot the late pass removes, with the erasure and the entry it belongs to.
type recordPayloadJournalLateKey struct {
	erasureId Id
	entryId   Id
	key       RecordSlotKey
}

// The requested log is never redirected. No Sync, admin or recovery
// role decision is implied. Finish the lease before checking the live
// route again, then reject a change inside that last callback.
func (self *recordPayloadEnrollment) journalMetadata(ctx context.Context, logId Id, query recordPayloadJournalQuery) (*recordPayloadJournalMetadata, error) {
	owner := self.owner
	if owner.logId != logId {
		return nil, errRecordPayloadMode
	}
	if err := self.checkVault(false); err != nil {
		return nil, err
	}
	reader := self.record.reader
	done := ctx.Done()
	var log *recordReadLog
	var revision uint64
	var out *recordPayloadJournalMetadata
	err := func() (err error) {
		if err := owner.acquire(); err != nil {
			return err
		}
		defer func() {
			if cleanup := owner.finish(); err == nil {
				err = cleanup
			}
		}()
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		owner.lock.Lock()
		defer owner.lock.Unlock()
		log = reader.logs[logId]
		if log == nil || log.logId != logId || !log.payloadReserved || owner.archive == nil ||
			owner.pinHost == nil || owner.pinHost.payload != owner || reader.pinSession != owner.pinHost {
			return errRecordPayloadMode
		}
		revision = log.searchRevision
		if err := owner.currentPrefixWithLock(reader, log, revision); err != nil {
			return err
		}
		if owner.visible != len(owner.rows) || owner.visible != len(log.ordered) {
			return errRecordPayloadBusy
		}
		for i, entry := range log.ordered {
			select {
			case <-done:
				return context.Canceled
			default:
			}
			if entry == nil || owner.rows[i].entry != entry {
				return errRecordPayloadBusy
			}
		}
		switch query.read {
		case recordPayloadJournalPreview:
			out, err = query.previewWithLock(owner, log, done)
		case recordPayloadJournalReread:
			out, err = query.rereadWithLock(log, owner.archive.limits, done)
		default:
			out, err = query.snapshotWithLock(log, owner.archive.limits, done)
		}
		return err
	}()
	routeErr := self.checkVault(false)
	if err != nil {
		return nil, recordCardFailure(ctx, err)
	}
	if routeErr != nil {
		return nil, routeErr
	}
	err = func() error {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		owner.lock.Lock()
		defer owner.lock.Unlock()
		select {
		case <-done:
			return context.Canceled
		default:
		}
		return owner.currentPrefixWithLock(reader, log, revision)
	}()
	if err != nil {
		return nil, recordCardFailure(ctx, err)
	}
	return out, nil
}

// Pure scalar projections under the reader and owner locks. No callbacks,
// storage access or borrowing of a retained row or copy.
func (query recordPayloadJournalQuery) snapshotWithLock(log *recordReadLog, limits recordPayloadArchiveLimits, done <-chan struct{}) (*recordPayloadJournalMetadata, error) {
	select {
	case <-done:
		return nil, context.Canceled
	default:
	}
	if query.listing != nil {
		if err := query.listing.admit(query.read, log, limits); err != nil {
			return nil, err
		}
	}
	switch query.read {
	case recordPayloadJournalHeader, recordPayloadJournalKeys, recordPayloadJournalDocument:
		return query.pointWithLock(log, limits, done)
	case recordPayloadJournalLate:
		return query.lateWithLock(log, limits.journalCopies, done)
	case recordPayloadJournalStreams:
		if len(log.streamPushes) > limits.journalStreams {
			return nil, ErrBlobTooLarge
		}
		refs := make(map[Id]Id, len(log.streamPushes))
		for id := range log.streamPushes {
			select {
			case <-done:
				return nil, context.Canceled
			default:
			}
			refs[id] = log.streamRefIds[id]
		}
		return &recordPayloadJournalMetadata{refs: refs}, nil
	default:
		return nil, errRecordPayloadMode
	}
}

// The metadata of the query's entry in log, within limits; stops when done closes. The caller holds the reader lock.
func (query recordPayloadJournalQuery) pointWithLock(log *recordReadLog, limits recordPayloadArchiveLimits, done <-chan struct{}) (*recordPayloadJournalMetadata, error) {
	out := &recordPayloadJournalMetadata{}
	for i, entry := range log.ordered {
		select {
		case <-done:
			return nil, context.Canceled
		default:
		}
		if entry.EntryId != query.entryId {
			continue
		}
		// The compact common header does not hold the entry ID.
		out.entryId, out.found, out.ordinal = entry.EntryId, true, i
		if entry.Header != nil {
			out.hasHeader, out.kind = true, entry.Kind()
			out.hasFields = entry.Header.Header != nil
			if id := entry.Header.Header.GetRunId(); len(id) == len(Id{}) {
				out.runId, out.hasRun = Id(id), true
			}
		}
		// A headerless first match still supplies its keys to planning,
		// but cannot contribute a document.
		if query.read == recordPayloadJournalHeader || query.read == recordPayloadJournalDocument && !out.hasFields {
			return out, nil
		}
		if len(entry.Copies) > limits.journalCopies {
			return nil, ErrBlobTooLarge
		}
		if query.read == recordPayloadJournalKeys {
			// Keep zero slots and duplicates. Planning and reread have
			// different filters and the caller preserves their order.
			out.keys = make([]RecordSlotKey, 0, len(entry.Copies))
		} else {
			if query.listing != nil {
				if err := query.listing.charge(entry.Copies, done); err != nil {
					return nil, err
				}
			}
			out.documents = make([]recordPayloadJournalCopy, 0, len(entry.Copies))
		}
		remaining := limits.journalPathBytes
		for _, location := range entry.Copies {
			select {
			case <-done:
				return nil, context.Canceled
			default:
			}
			if location == nil {
				return nil, errRecordPayloadBusy
			}
			key := RecordSlotKey{SlotId: location.SlotId, KeyIndex: location.KeyIndex}
			if query.read == recordPayloadJournalKeys {
				out.keys = append(out.keys, key)
				continue
			}
			if remaining < int64(len(location.Path)) {
				return nil, ErrBlobTooLarge
			}
			remaining -= int64(len(location.Path))
			out.documents = append(out.documents, recordPayloadJournalCopy{
				key: key, streamId: location.StreamSidecarId, version: location.Version, path: strings.Clone(location.Path),
			})
		}
		return out, nil
	}
	return out, nil
}

// Count every eligible row's copies before filtering slots. Membership in
// the local set is global to this ordered scan, across erasure groups.
// The first occurrence keeps the key. Grouping and sorting stay external.
func (query recordPayloadJournalQuery) lateWithLock(log *recordReadLog, remaining int, done <-chan struct{}) (*recordPayloadJournalMetadata, error) {
	out := &recordPayloadJournalMetadata{}
	seen := map[RecordSlotKey]bool{}
	for _, entry := range log.ordered {
		select {
		case <-done:
			return nil, context.Canceled
		default:
		}
		erasure, named := query.named[entry.EntryId]
		if !named || query.journaled[erasure] || entry.Header == nil || entry.Kind().Class() == RecordClassLog {
			continue
		}
		if len(entry.Copies) > remaining {
			return nil, ErrBlobTooLarge
		}
		remaining -= len(entry.Copies)
		for _, location := range entry.Copies {
			select {
			case <-done:
				return nil, context.Canceled
			default:
			}
			if location == nil {
				return nil, errRecordPayloadBusy
			}
			key := RecordSlotKey{SlotId: location.SlotId, KeyIndex: location.KeyIndex}
			if key.SlotId == (Id{}) || query.held[key] || seen[key] {
				continue
			}
			seen[key] = true
			out.late = append(out.late, recordPayloadJournalLateKey{erasureId: erasure, entryId: entry.EntryId, key: key})
		}
	}
	return out, nil
}
