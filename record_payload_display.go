//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"io"
)

// A scratch error can name a private file. Return only the known
// condition, never a wrapper exposing backend text or a path error.
func recordDisplayError(err error) error {
	if err == nil {
		return nil
	}
	if err == errRecordNotePageLimit || err == errRecordDisplayLimit {
		return ErrBlobTooLarge
	}
	for _, known := range [...]error{
		context.Canceled, context.DeadlineExceeded, ErrSidecarClosed,
		ErrBlobClosed, errRecordPayloadBusy, ErrSidecarStoreLocked, io.ErrUnexpectedEOF,
	} {
		if errors.Is(err, known) {
			return known
		}
	}
	return ErrSidecarStoreFailed
}

// Bounds were checked by recordReaderPage. Copy only the selected
// metadata under the reader lock. The lease keeps its sources stable
// until every selected inline body has been copied and checked.
func (self *recordPayloadGeneration) readDisplay(ctx context.Context, reader *RecordReader, log *recordReadLog, from, limit int) (page []*RecordDisplayEntry, total int, err error) {
	defer func() {
		if errors.Is(err, context.Canceled) {
			if ended := ctx.Err(); ended != nil {
				err = ended
			}
		}
		err = recordDisplayError(err)
	}()
	if err := self.acquire(); err != nil {
		return nil, 0, err
	}
	// Hold the shared reservation through lease cleanup and disposal of
	// rejected page bodies, even if a callback retires the whole owner.
	var budget *BlobBudget
	var reserved int64
	defer func() {
		if budget != nil {
			budget.give(reserved)
		}
	}()
	var staged []*RecordDisplayEntry
	defer func() {
		if cleanup := self.finish(); cleanup != nil {
			page, total, err = nil, 0, errors.Join(err, cleanup)
		}
		if page == nil {
			for _, row := range staged {
				clear(row.Body)
			}
		}
	}()
	done := ctx.Done()
	var revision uint64
	var start int
	if err := func() error {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		self.lock.Lock()
		defer self.lock.Unlock()
		select {
		case <-done:
			return context.Canceled
		default:
		}
		revision = log.searchRevision
		if err := self.currentWithLock(reader, log, revision); err != nil {
			return err
		}
		total = self.visible
		if total != len(self.rows) || total != len(log.ordered) {
			return errRecordPayloadBusy
		}
		start = min(from, total)
		count := min(limit, total-start)
		charge, err := self.displayChargeWithLock(log, start, count, done)
		if err != nil {
			return err
		}
		if charge != 0 {
			if self.archive.displayBudget == nil || !self.archive.displayBudget.take(charge) {
				return errRecordPayloadBusy
			}
			budget, reserved = self.archive.displayBudget, charge
		}
		select {
		case <-done:
			return context.Canceled
		default:
		}
		staged = make([]*RecordDisplayEntry, 0, count)
		for i := start; i < start+count; i++ {
			select {
			case <-done:
				return context.Canceled
			default:
			}
			row := recordDisplayFields(log.ordered[i])
			if notes := log.notes; notes != nil && notes.header != nil && row.Header == notes.header {
				// Never admit the common facts as a display header.
				row.Header = nil
			}
			staged = append(staged, row)
		}
		return nil
	}(); err != nil {
		return nil, 0, err
	}
	current := func() error {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		self.lock.Lock()
		defer self.lock.Unlock()
		select {
		case <-done:
			return context.Canceled
		default:
		}
		return self.currentWithLock(reader, log, revision)
	}
	for i, row := range staged {
		ref := &self.rows[start+i]
		if row.Header == nil && ref.entry.Header != nil {
			// A withdrawn note still displays its verified header.
			if err := current(); err != nil {
				return nil, 0, err
			}
			header, err := ref.noteHeader()
			if err != nil {
				return nil, 0, err
			}
			row.Header = header
		}
		if ref.bodySize < 0 || row.BodyInvalid || row.State.KeyGone() {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if err := current(); err != nil {
			return nil, 0, err
		}
		if !ref.inline || !ref.hasCommitted() || ref.inner == nil || ref.inner.Size() != int64(ref.bodySize) {
			return nil, 0, io.ErrUnexpectedEOF
		}
		row.Body = make([]byte, ref.bodySize)
		if len(row.Body) != 0 {
			n, err := ref.inner.ReadAt(row.Body, 0)
			if err != nil && err != io.EOF {
				return nil, 0, err
			}
			if n != len(row.Body) {
				return nil, 0, io.ErrUnexpectedEOF
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	// No I/O or callback between the last validation and admission.
	if err := current(); err != nil {
		return nil, 0, err
	}
	return staged, total, nil
}
