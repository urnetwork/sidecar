//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
)

// Tick can log a failed scan. Keep scratch paths out of the message.
type recordNoticeReadError struct {
	cause error
}

// A fixed message, so no path or backend detail reaches a display.
func (self *recordNoticeReadError) Error() string {
	return "record: could not read the approval notice snapshot"
}

// The read's cause, for errors.Is and errors.As.
func (self *recordNoticeReadError) Unwrap() error {
	return self.cause
}

// The error a notice read reports: a cancellation as ctx's own error where ctx ended, the known refusals as they are,
// and anything else wrapped as a recordNoticeReadError.
func recordNoticeFailure(ctx context.Context, err error) error {
	switch err {
	case context.Canceled:
		if ended := ctx.Err(); ended != nil {
			return ended
		}
		return err
	case context.DeadlineExceeded, ErrEvsNoConfig, ErrRecordNotReader, ErrSidecarClosed, ErrBlobClosed, errRecordPayloadBusy, errRecordPayloadMode:
		return err
	}
	return &recordNoticeReadError{cause: err}
}

// The writer's own enrolled vault only. Sync exactly once, then take a
// complete snapshot. Release the lease before rechecking the live route.
// A callback in that check may invalidate an otherwise successful read.
func (self *recordPayloadEnrollment) approvalNoticeRequests(ctx context.Context) (map[Id]*approvalNoticeRequest, error) {
	if err := self.sync(ctx); err != nil {
		return nil, recordNoticeFailure(ctx, err)
	}
	requests, current, err := self.owner.noticeSnapshot(ctx, self.record.reader)
	if err == nil {
		// With the lease released and before the rechecks, since the
		// authorization view calls out too.
		judgeApprovalNotices(self.record.writer.auth(), requests)
	}
	// Retire a stale binding even on failure. Retain the read error.
	routeErr := self.checkVault(false)
	if err != nil {
		return nil, recordNoticeFailure(ctx, err)
	}
	if routeErr != nil {
		return nil, routeErr
	}
	if err := current(); err != nil {
		return nil, recordNoticeFailure(ctx, err)
	}
	return requests, nil
}

// Immutable during a lease. Only the three notice kinds use these rows.
// Their complete verified headers remain resident even on compact logs.
type recordNoticeInput struct {
	header *StoredRecordHeader
	inner  BlobSource
	size   int
}

// Pass, Repair and Check share one passLock on the installed notices part.
// Count the entire selected input once. The reusable buffer holds at most
// the largest selected body. Each request keeps scalars and, until judge
// has read them, copies of its body and of the answers that may close it,
// so at most the counted input. A failure clears the copies here.
func (self *recordPayloadGeneration) noticeSnapshot(ctx context.Context, reader *RecordReader) (
	requests map[Id]*approvalNoticeRequest, current func() error, err error,
) {
	if err := self.acquire(); err != nil {
		return nil, nil, err
	}
	taken := map[Id]*approvalNoticeRequest{}
	defer func() {
		// Translate the locked Done check outside the locks, before
		// joining a simultaneous withdrawal or cleanup failure.
		if err == context.Canceled {
			if ended := ctx.Err(); ended != nil {
				err = ended
			}
		}
		if cleanup := self.finish(); cleanup != nil {
			requests, current, err = nil, nil, errors.Join(err, cleanup)
		}
		if err != nil {
			for _, request := range taken {
				request.dropCopies()
			}
		}
	}()
	done := ctx.Done()
	var log *recordReadLog
	var revision uint64
	var rows []recordNoticeInput
	var largest int
	if err := func() error {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		self.lock.Lock()
		defer self.lock.Unlock()
		log = reader.logs[self.logId]
		if log == nil || !log.payloadReserved || self.archive == nil {
			return errRecordPayloadMode
		}
		revision = log.searchRevision
		if err := self.currentWithLock(reader, log, revision); err != nil {
			return err
		}
		if self.visible != len(self.rows) || self.visible != len(log.ordered) {
			return errRecordPayloadBusy
		}
		limits := self.archive.limits
		remaining := limits.noticeBytes
		for i := range self.rows {
			select {
			case <-done:
				return context.Canceled
			default:
			}
			ref := &self.rows[i]
			entry := log.ordered[i]
			if ref.entry != entry {
				return errRecordPayloadBusy
			}
			switch entry.Kind() {
			case RecordKindApproval, RecordKindApprovalDecision, RecordKindApprovalCancel:
			default:
				continue
			}
			if ref.bodySize < 0 || entry.State.KeyGone() {
				continue
			}
			if len(rows) >= limits.noticeRows || remaining < int64(ref.bodySize) {
				return ErrBlobTooLarge
			}
			remaining -= int64(ref.bodySize)
			if !ref.inline || ref.committed == nil || ref.inner == nil {
				return io.ErrUnexpectedEOF
			}
			largest = max(largest, ref.bodySize)
			rows = append(rows, recordNoticeInput{header: entry.Header, inner: ref.inner, size: ref.bodySize})
		}
		return nil
	}(); err != nil {
		return nil, nil, err
	}
	// No caller operation between the final route and currency checks.
	current = func() error {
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
	buffer := make([]byte, largest)
	defer clear(buffer)
	for pass := range 2 {
		for _, row := range rows {
			if (pass == 0) != (row.header.Kind() == RecordKindApproval) {
				continue
			}
			if err := current(); err != nil {
				return nil, nil, err
			}
			if row.inner.Size() != int64(row.size) {
				return nil, nil, io.ErrUnexpectedEOF
			}
			body := buffer[:row.size]
			if len(body) > 0 {
				if err := current(); err != nil {
					return nil, nil, err
				}
				n, err := row.inner.ReadAt(body, 0)
				if err != nil && err != io.EOF {
					return nil, nil, err
				}
				if n != len(body) {
					return nil, nil, io.ErrUnexpectedEOF
				}
			}
			entry := &RecordReadEntry{Header: row.header, Body: body}
			if pass != 0 {
				approvalNoticeTakeAnswer(taken, entry)
			} else if approvalId, ok := approvalNoticeTakeRequest(taken, entry); ok {
				taken[approvalId].stored = bytes.Clone(body)
			}
			clear(body)
		}
	}
	if err := current(); err != nil {
		return nil, nil, err
	}
	return taken, current, nil
}
