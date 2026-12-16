//go:build !js && !ios_extension && !sidecar_http

package sidecar

import "context"

// One documentsOf call, consumed synchronously. The refs and each
// detached point are taken separately, from the same published prefix.
type recordPayloadDocumentListing struct {
	log      *recordReadLog
	revision uint64
	ids      int
	copies   int
	paths    int64
}

// Called inside journalMetadata. The stream query checks journalStreams
// before allocating its map and reads only the verified push-map domain.
func (self *recordPayloadDocumentListing) admit(read recordPayloadJournalRead, log *recordReadLog, limits recordPayloadArchiveLimits) error {
	switch read {
	case recordPayloadJournalStreams:
		if self.log != nil || self.ids < 0 {
			return errRecordPayloadMode
		}
		if self.ids > limits.documentIds {
			return ErrBlobTooLarge
		}
		self.log, self.revision = log, log.searchRevision
		self.copies, self.paths = limits.journalCopies, limits.journalPathBytes
	case recordPayloadJournalDocument:
		if self.log != log || self.revision != log.searchRevision || self.ids == 0 {
			return errRecordPayloadBusy
		}
		self.ids--
	default:
		return errRecordPayloadMode
	}
	return nil
}

// Before allocating any of this point's locations, account for all
// copies and paths, even when the selector will reject them later.
func (self *recordPayloadDocumentListing) charge(copies []*RecordEntryCopy, done <-chan struct{}) error {
	if len(copies) > self.copies {
		return ErrBlobTooLarge
	}
	self.copies -= len(copies)
	for _, c := range copies {
		select {
		case <-done:
			return context.Canceled
		default:
		}
		if c == nil {
			return errRecordPayloadBusy
		}
		if int64(len(c.Path)) > self.paths {
			return ErrBlobTooLarge
		}
		self.paths -= int64(len(c.Path))
	}
	return nil
}

// No refresh here. Each caller has its own read schedule. Only the
// selected vault uses this operation, on the same enrolled reader.
func (self *recordPayloadEnrollment) journalDocuments(ctx context.Context, eraser *RecordEraser, logId Id, count int) (*recordEraseDocumentReads, error) {
	if self.record != eraser.record || self.owner.logId != logId {
		return nil, errRecordPayloadMode
	}
	listing := &recordPayloadDocumentListing{ids: count}
	streams, err := self.journalMetadata(ctx, logId, recordPayloadJournalQuery{
		read: recordPayloadJournalStreams, listing: listing,
	})
	if err != nil {
		return nil, err
	}
	read := &recordEraseDocumentReads{refs: streams.refs}
	read.point = func(id Id) (*recordEraseDocumentPoint, error) {
		point, err := self.journalMetadata(ctx, logId, recordPayloadJournalQuery{
			read: recordPayloadJournalDocument, entryId: id, listing: listing,
		})
		if err != nil || !point.found || !point.hasFields {
			return nil, err
		}
		return &recordEraseDocumentPoint{
			kind: point.kind, runId: point.runId, hasRun: point.hasRun,
			// The private selector reads just the slot pair. DocKey
			// uses the entry path, version and stream of this copy.
			copies: func(yield func(*RecordEntryCopy) bool) {
				for _, c := range point.documents {
					if !yield(&RecordEntryCopy{
						StreamSidecarId: c.streamId, Version: c.version, Path: c.path,
						SlotId: c.key.SlotId, KeyIndex: c.key.KeyIndex,
					}) {
						return
					}
				}
			},
		}, nil
	}
	done := ctx.Done()
	read.current = func() error {
		if err := self.checkVault(false); err != nil {
			return err
		}
		err := func() error {
			reader, owner := self.record.reader, self.owner
			reader.stateLock.Lock()
			defer reader.stateLock.Unlock()
			owner.lock.Lock()
			defer owner.lock.Unlock()
			select {
			case <-done:
				return context.Canceled
			default:
			}
			return owner.currentPrefixWithLock(reader, listing.log, listing.revision)
		}()
		return recordCardFailure(ctx, err)
	}
	return read, nil
}
