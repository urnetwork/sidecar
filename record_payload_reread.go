//go:build !js && !ios_extension && !sidecar_http

package sidecar

import "context"

// The runner owns this journal throughout the read. Use exactly its
// usual refresh point, with no lease spanning the refresh itself.
func (self *recordPayloadEnrollment) rereadJournalPoints(ctx context.Context, eraser *RecordEraser, journal *recordEraseJournal) ([]recordEraseRereadPoint, error) {
	if self.record != eraser.record || journal == nil || journal.LogId != self.owner.logId {
		return nil, errRecordPayloadMode
	}
	if err := self.syncJournal(ctx, journal); err != nil {
		return nil, err
	}
	snapshot, err := self.journalMetadata(ctx, journal.LogId, recordPayloadJournalQuery{
		read: recordPayloadJournalReread, journal: journal,
	})
	if err != nil {
		return nil, err
	}
	// Only a resident lookup returns nil on success.
	if snapshot.reread == nil || len(snapshot.reread) != len(journal.EntryIds) {
		return nil, errRecordPayloadBusy
	}
	return snapshot.reread, nil
}

// One allowance for the entire operation. Include the existing keys
// used to seed the caller's held set. Each requested first match pays
// for all its keys before filtering, even repeated and zero-slot keys.
// The metadata lease validates the route, prefix and row identities.
func (query recordPayloadJournalQuery) rereadWithLock(log *recordReadLog, limits recordPayloadArchiveLimits, done <-chan struct{}) (*recordPayloadJournalMetadata, error) {
	journal := query.journal
	if journal == nil || journal.LogId != log.logId {
		return nil, errRecordPayloadMode
	}
	remaining := limits.rereadIds
	for _, ids := range [...][]Id{journal.EntryIds, journal.Missing, journal.Erased} {
		if len(ids) > remaining {
			return nil, ErrBlobTooLarge
		}
		remaining -= len(ids)
	}
	if len(journal.Erases) > limits.rereadPushes {
		return nil, ErrBlobTooLarge
	}
	for _, push := range journal.Erases {
		select {
		case <-done:
			return nil, context.Canceled
		default:
		}
		if push == nil {
			return nil, errRecordPayloadBusy
		}
		if len(push.Keys) > limits.journalCopies {
			return nil, ErrBlobTooLarge
		}
		limits.journalCopies -= len(push.Keys)
		for _, key := range push.Keys {
			select {
			case <-done:
				return nil, context.Canceled
			default:
			}
			if key == nil {
				return nil, errRecordPayloadBusy
			}
		}
	}
	points := make([]recordEraseRereadPoint, len(journal.EntryIds))
	for i, entryId := range journal.EntryIds {
		q := recordPayloadJournalQuery{read: recordPayloadJournalKeys, entryId: entryId}
		point, err := q.snapshotWithLock(log, limits, done)
		if err != nil {
			return nil, err
		}
		limits.journalCopies -= len(point.keys)
		points[i] = recordEraseRereadPoint{found: point.found, keys: point.keys}
	}
	return &recordPayloadJournalMetadata{reread: points}, nil
}
