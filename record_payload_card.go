//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Only a card on this exact vault uses selected payloads. Other logs
// keep the original stream and its ordinary reader refresh.
func (self *recordPayloadEnrollment) cardStream(stream *indexRecordReaderStream) recordReenterStream {
	if stream.logId != self.owner.logId {
		return nil
	}
	return &recordPayloadCardStream{indexRecordReaderStream: stream, binding: self}
}

// A card stream over a binding's private generation, read through the binding rather than the bulk interface.
type recordPayloadCardStream struct {
	*indexRecordReaderStream
	binding *recordPayloadEnrollment
}

// Never expose stripped rows through the bulk interface.
func (self *recordPayloadCardStream) Entries(context.Context, uint64) ([]*indexRecordEntry, error) {
	return nil, errRecordPayloadMode
}

// Scrub a private source failure only after releasing metadata locks.
// In particular, no backend can turn a fault into an index skip.
func recordCardFailure(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	for _, known := range [...]error{ErrEvsNoConfig, ErrRecordNotReader, ErrRecordStreamsUnavailable, ErrBlobTooLarge, errRecordPayloadMode} {
		if errors.Is(err, known) {
			return known
		}
	}
	err = recordDisplayError(err)
	if err == context.Canceled && ctx.Err() == context.DeadlineExceeded {
		return context.DeadlineExceeded
	}
	return err
}

// The stream's head after a sync through the binding; refused for any reader but the binding's and for a log that is
// not a vault.
func (self *recordPayloadCardStream) head(ctx context.Context) (head uint64, err error) {
	defer func() { err = recordCardFailure(ctx, err) }()
	if self.reader != self.binding.record.reader || self.logKind != protocol.RepoKind_REPO_KIND_VAULT {
		return 0, errRecordPayloadMode
	}
	if err := self.binding.sync(ctx); err != nil {
		return 0, err
	}
	reader, owner := self.binding.record.reader, self.binding.owner
	done := ctx.Done()
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	owner.lock.Lock()
	defer owner.lock.Unlock()
	select {
	case <-done:
		return 0, context.Canceled
	default:
	}
	log := reader.logs[self.logId]
	if log == nil || !log.payloadReserved {
		return 0, errRecordPayloadMode
	}
	if err := owner.currentPrefixWithLock(reader, log, log.searchRevision); err != nil {
		return 0, err
	}
	if owner.visible != len(owner.rows) || owner.visible != len(log.ordered) {
		return 0, errRecordPayloadBusy
	}
	return self.versionWithLock(log), nil
}

// Same last stream push as Streams, without copying chains or leaves.
func (self *recordPayloadCardStream) versionWithLock(log *recordReadLog) uint64 {
	if pushes := log.streamPushes[self.streamSidecarId]; len(pushes) != 0 {
		return pushes[len(pushes)-1].Version
	}
	return 0
}

// A withdrawal or a stale route is a hard failure, even if the ordinary
// fold would have returned a skippable blocked or version error. Never
// let a private file error masquerade as one of the index's skip reasons.
func (self *recordPayloadCardStream) readCard(ctx context.Context, pin uint64, args *indexRunCardArgs) (*IndexDocument, uint64, error) {
	if self.reader != self.binding.record.reader || self.logKind != protocol.RepoKind_REPO_KIND_VAULT ||
		args.logKind != self.logKind || self.logId != self.binding.owner.logId {
		return nil, 0, errRecordPayloadMode
	}
	if err := self.binding.checkVault(false); err != nil {
		return nil, 0, err
	}
	doc, c, current, err := self.fold(ctx, pin, args)
	routeErr := self.binding.checkVault(false)
	if err != nil && err != errIndexCardBlocked && err != errIndexCardVersionSpace {
		return nil, c, err
	}
	if routeErr != nil {
		return nil, c, routeErr
	}
	if stale := current(); stale != nil {
		return nil, c, stale
	}
	return doc, c, err
}

// Snapshot matching copies under the metadata locks. The lease keeps
// private sources stable across the unlocked epoch test and body reads.
func (self *recordPayloadCardStream) fold(ctx context.Context, pin uint64, args *indexRunCardArgs) (
	doc *IndexDocument, c uint64, current func() error, err error,
) {
	reader, owner := self.binding.record.reader, self.binding.owner
	if err := owner.acquire(); err != nil {
		return nil, 0, nil, recordCardFailure(ctx, err)
	}
	defer func() {
		if cleanup := owner.finish(); cleanup != nil && (err == nil || err == errIndexCardBlocked || err == errIndexCardVersionSpace) {
			doc, err = nil, recordCardFailure(ctx, cleanup)
		}
	}()
	done := ctx.Done()
	var log *recordReadLog
	var revision uint64
	var behind error
	var remaining int64
	refs := map[*indexRecordEntry]*recordPayloadRef{}
	sources := indexRunCardSources(args.logKind)
	if err := func() error {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		owner.lock.Lock()
		defer owner.lock.Unlock()
		log = reader.logs[self.logId]
		if log == nil || !log.payloadReserved || owner.archive == nil {
			return errRecordPayloadMode
		}
		revision = log.searchRevision
		if err := owner.currentPrefixWithLock(reader, log, revision); err != nil {
			return err
		}
		if owner.visible != len(owner.rows) || owner.visible != len(log.ordered) {
			return errRecordPayloadBusy
		}
		if head := self.versionWithLock(log); head < pin {
			behind = fmt.Errorf("%w: read to %d of %d", errIndexRecordBehind, head, pin)
			return behind
		}
		copies := owner.archive.limits.cardCopies
		remaining = owner.archive.limits.cardBytes
		for i, entry := range log.ordered {
			select {
			case <-done:
				return context.Canceled
			default:
			}
			ref := &owner.rows[i]
			if ref.entry != entry {
				return errRecordPayloadBusy
			}
			if entry.State == RecordEntryLost || entry.Header == nil || !slices.Contains(sources, entry.Kind()) {
				continue
			}
			run, ok := (&indexRecordEntry{header: entry.Header.Header}).runId()
			if !ok || run != args.runId {
				continue
			}
			for _, copy := range entry.Copies {
				if copy.StreamSidecarId != self.streamSidecarId || copy.Version > pin {
					continue
				}
				if len(entry.Copies) > copies {
					return ErrBlobTooLarge
				}
				copies -= len(entry.Copies)
				start := len(args.entries)
				args.entries = self.appendCopies(args.entries, entry, pin)
				for _, row := range args.entries[start:] {
					row.body = nil
					refs[row] = ref
				}
				break
			}
		}
		return nil
	}(); err != nil {
		if behind != nil {
			return nil, 0, nil, behind
		}
		return nil, 0, nil, recordCardFailure(ctx, err)
	}
	current = func() (err error) {
		defer func() { err = recordCardFailure(ctx, err) }()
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
	}
	defer func() {
		for _, row := range args.entries {
			clear(row.body)
			row.body = nil
		}
	}()
	doc, c, err = indexFoldRunCard(args, func(folded []*indexRecordEntry) error {
		// Preflight the whole selection before Size, ReadAt or body
		// allocation. Transcript contributes only header metadata.
		for _, row := range folded {
			ref := refs[row]
			if row.unreadable || row.kind() == RecordKindTranscript || ref.bodySize < 0 {
				continue
			}
			if remaining < int64(ref.bodySize) {
				return ErrBlobTooLarge
			}
			remaining -= int64(ref.bodySize)
			if !ref.inline || !ref.hasCommitted() || ref.inner == nil {
				return io.ErrUnexpectedEOF
			}
		}
		for _, row := range folded {
			ref := refs[row]
			if row.unreadable || row.kind() == RecordKindTranscript || ref.bodySize < 0 {
				continue
			}
			if err := current(); err != nil {
				return err
			}
			if ref.inner.Size() != int64(ref.bodySize) {
				return io.ErrUnexpectedEOF
			}
			if err := current(); err != nil {
				return err
			}
			row.body = make([]byte, ref.bodySize)
			if len(row.body) != 0 {
				n, err := ref.inner.ReadAt(row.body, 0)
				if err != nil && err != io.EOF {
					return recordCardFailure(ctx, err)
				}
				if n != len(row.body) {
					return io.ErrUnexpectedEOF
				}
			}
		}
		return current()
	})
	return doc, c, current, err
}
