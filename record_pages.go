package sidecar

import (
	"bytes"
	"context"
)

// Reads a verified log a page at a time. Sync updates the shared
// reader. EntriesPage selects up to limit entries starting at the
// zero-based offset from and counts the log in the same snapshot. It does
// no sync or fetch. As with RecordReader.EntriesPage, an error returns no
// entries or count, and large body handles remain reader-owned.
type RecordPageReader interface {
	Sync(ctx context.Context, logId Id) error
	EntriesPage(ctx context.Context, logId Id, from int, limit int) ([]*RecordReadEntry, int, error)
}

// Pages over the current enrollment and the same reader as Record.
// It opens no second reader and does not run Sync. The result also supports
// DisplayPage for clients that only show RecordDisplayEntry fields.
func (self *Sidecar) RecordPages() (RecordPageReader, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	return enrolledRecordPages{reader: record.reader}, nil
}

// Keep the concrete reader and its bulk accessors out of the method set
// even when a caller inspects the dynamic value.
type enrolledRecordPages struct {
	reader interface {
		RecordPageReader
		displayPage(ctx context.Context, logId Id, from int, limit int) ([]*RecordDisplayEntry, int, error)
	}
}

// Syncs logId through the enrolled reader.
func (self enrolledRecordPages) Sync(ctx context.Context, logId Id) error {
	return self.reader.Sync(ctx, logId)
}

// The enrolled reader's page of logId, as RecordReader.EntriesPage gives it.
func (self enrolledRecordPages) EntriesPage(ctx context.Context, logId Id, from int, limit int) ([]*RecordReadEntry, int, error) {
	return self.reader.EntriesPage(ctx, logId, from, limit)
}

// The fields the page Worker shows of an entry. As
// with EntriesPage, the verified header is shared. Body holds detached
// inline bytes only where the display uses them.
type RecordDisplayEntry struct {
	EntryId        Id
	Header         *StoredRecordHeader
	State          RecordEntryState
	Flagged        bool
	BodyInvalid    bool
	PushTimeMillis int64
	Skewed         bool
	CopyCount      int
	Body           []byte
	// What this device knows of the writer's right (record_unchecked.go): an unchecked row is shown named so.
	Right RecordEntryRight
	// The device whose merge vouches for the row's writer, zero for any other row (record_merge_vouched.go).
	VouchedBy Id
	// The device whose ERASE hides the row's text, zero for any other row (record_hidden.go).
	HiddenBy Id
}

// Display rows with the same bounds, order and snapshot as EntriesPage, and
// among them the entries EntriesPage leaves out because their writer's right
// was not judged, each row's Right saying so. It
// omits the signed envelope, salt, wrapper, copy records and blob handles.
func (self enrolledRecordPages) DisplayPage(ctx context.Context, logId Id, from int, limit int) ([]*RecordDisplayEntry, int, error) {
	return self.reader.displayPage(ctx, logId, from, limit)
}

// A page of display rows of logId, with EntriesPage's bounds and snapshot and a detached copy of each valid body.
func (self *RecordReader) displayPage(ctx context.Context, logId Id, from int, limit int) ([]*RecordDisplayEntry, int, error) {
	return recordReaderPage(ctx, self, logId, from, limit, (*recordReadLog).shownWithLock, func(entry *RecordReadEntry) *RecordDisplayEntry {
		row := recordDisplayFields(entry)
		if !entry.BodyInvalid {
			row.Body = bytes.Clone(entry.Body)
		}
		return row
	}, func(log *recordReadLog) ([]*RecordDisplayEntry, int, error) {
		if log.readDisplay == nil {
			return nil, 0, errRecordPayloadMode
		}
		return log.readDisplay(ctx, self, log, from, limit)
	})
}

// The display row of entry without its body: the verified header shared and its copies counted.
func recordDisplayFields(entry *RecordReadEntry) *RecordDisplayEntry {
	return &RecordDisplayEntry{
		EntryId: entry.EntryId, Header: entry.Header, State: entry.State,
		Flagged: entry.Flagged, BodyInvalid: entry.BodyInvalid, PushTimeMillis: entry.PushTimeMillis,
		Skewed: entry.Skewed, CopyCount: len(entry.Copies), Right: entry.Right, VouchedBy: entry.VouchedBy, HiddenBy: entry.HiddenBy,
	}
}
