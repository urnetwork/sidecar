//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"fmt"
	"io"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Scalar staging only. A compact note needs its verified signed header
// for the capture time. Every other item has its timestamp in memory.
type recordPayloadPreviewPoint struct {
	ordinal int
	compact bool
	item    RecordErasePlanItem
}

// An erase plan's preview of one log at one revision: the entries asked for and the points found for them.
type recordPayloadPreview struct {
	log      *recordReadLog
	revision uint64
	ids      []Id
	points   []recordPayloadPreviewPoint
	found    int
}

// Called from the existing metadata lease with both locks. Count every
// target, even missing and repeated IDs. A context comparison borrows the
// ordered rows and their stream IDs only while the reader lock is held.
// Charge the whole comparison input again for each such call.
func (query recordPayloadJournalQuery) previewWithLock(owner *recordPayloadGeneration, log *recordReadLog, done <-chan struct{}) (*recordPayloadJournalMetadata, error) {
	limits := owner.archive.limits
	if len(query.targets) > limits.previewTargets {
		return nil, ErrBlobTooLarge
	}
	p := &recordPayloadPreview{
		log: log, revision: log.searchRevision, ids: slices.Clone(query.targets),
		points: make([]recordPayloadPreviewPoint, 0, len(query.targets)),
	}
	rows, copies, headers := limits.previewRows, limits.previewCopies, limits.previewHeaderBytes
	for _, id := range p.ids {
		q := recordPayloadJournalQuery{read: recordPayloadJournalHeader, entryId: id}
		point, err := q.snapshotWithLock(log, limits, done)
		if err != nil {
			return nil, err
		}
		if !point.found {
			p.points = append(p.points, recordPayloadPreviewPoint{ordinal: -1})
			continue
		}
		if !point.hasFields {
			return nil, errRecordPayloadBusy
		}
		entry := log.ordered[point.ordinal]
		selected := recordPayloadPreviewPoint{
			ordinal: point.ordinal,
			item: RecordErasePlanItem{
				EntryId: id, Kind: point.kind, TimeMillis: entry.Header.Header.GetTimeMillis(),
				CopyCount: len(entry.Copies), Erased: recordEraseGone(entry.State),
				WriterSidecarId: recordIdOf(entry.Header.Header.GetWriterSidecarId()),
			},
		}
		if log.notes != nil && log.notes.header == entry.Header {
			size := owner.rows[point.ordinal].size
			if size <= 0 {
				return nil, io.ErrUnexpectedEOF
			}
			if int64(size) > headers {
				return nil, ErrBlobTooLarge
			}
			headers -= int64(size)
			selected.compact = true
		}
		if query.indexed && point.kind == RecordKindContext && point.hasRun {
			if len(log.ordered) > rows {
				return nil, ErrBlobTooLarge
			}
			rows -= len(log.ordered)
			for _, candidate := range log.ordered {
				select {
				case <-done:
					return nil, context.Canceled
				default:
				}
				if len(candidate.Copies) > copies {
					return nil, ErrBlobTooLarge
				}
				copies -= len(candidate.Copies)
				for _, location := range candidate.Copies {
					if location == nil {
						return nil, errRecordPayloadBusy
					}
				}
			}
		}
		p.points = append(p.points, selected)
		p.found++
		if point.kind.Class() == RecordClassLog {
			// The refusal belongs at its original place in caller order.
			break
		}
	}
	return &recordPayloadJournalMetadata{preview: p}, nil
}

// Replay only against the same published metadata. Another stream can
// still be behind, as in the resident Plan. The generation guard also
// rejects pending work that changed copies without changing row count.
func (p *recordPayloadPreview) currentWithLock(binding *recordPayloadEnrollment, done <-chan struct{}) error {
	select {
	case <-done:
		return context.Canceled
	default:
	}
	g, reader := binding.owner, binding.record.reader
	if err := g.currentPrefixWithLock(reader, p.log, p.revision); err != nil {
		return err
	}
	if g.visible != len(g.rows) || g.visible != len(p.log.ordered) || reader.pinSession != g.pinHost {
		return errRecordPayloadBusy
	}
	return nil
}

// Checks that the preview is still current for binding, under the reader's and the generation's locks.
func (p *recordPayloadPreview) current(binding *recordPayloadEnrollment, done <-chan struct{}) error {
	reader, g := binding.record.reader, binding.owner
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	g.lock.Lock()
	defer g.lock.Unlock()
	return p.currentWithLock(binding, done)
}

// Context headers are never compacted. The shared counter reads the
// sequence only for a context, and the common run and kind for a note.
// No index or storage call runs under either metadata lock.
func (p *recordPayloadPreview) kept(binding *recordPayloadEnrollment, done <-chan struct{}, ordinal int, kind protocol.RepoKind) (int, error) {
	reader, g := binding.record.reader, binding.owner
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	g.lock.Lock()
	defer g.lock.Unlock()
	if err := p.currentWithLock(binding, done); err != nil {
		return 0, err
	}
	return recordEraseKeptContextCount(kind, p.log.ordered, p.log.ordered[ordinal], p.ids), nil
}

// The envelope can be read only with a current lease. The existing
// decoder checks position, signed leaf, kind, entry ID and log ID.
func (p *recordPayloadPreview) signedTime(binding *recordPayloadEnrollment, done <-chan struct{}, ordinal int) (millis int64, err error) {
	g := binding.owner
	if err := g.acquire(); err != nil {
		return 0, err
	}
	defer func() {
		if cleanup := g.finish(); cleanup != nil && err == nil {
			millis, err = 0, cleanup
		}
	}()
	if err := p.current(binding, done); err != nil {
		return 0, err
	}
	header, err := g.rows[ordinal].noteHeader()
	if err != nil {
		return 0, err
	}
	if err := p.current(binding, done); err != nil {
		return 0, err
	}
	return header.Header.GetTimeMillis(), nil
}

// Plan already checked arguments, ancestry and current administration.
// Replace its one Sync only on the selected vault, then open the same
// index before taking the bounded metadata snapshot.
func (self *recordPayloadEnrollment) previewPlan(ctx context.Context, eraser *RecordEraser, ids []Id) (result *RecordErasePlan, err error) {
	if self.record != eraser.record {
		return nil, errRecordPayloadMode
	}
	logId := self.owner.logId
	if err := self.sync(ctx); err != nil {
		return nil, recordCardFailure(ctx, err)
	}
	index, err := eraser.indexOf(ctx, logId)
	if err != nil {
		self.checkVault(false)
		return nil, err
	}
	snapshot, err := self.journalMetadata(ctx, logId, recordPayloadJournalQuery{
		read: recordPayloadJournalPreview, targets: ids, indexed: index != nil,
	})
	if err != nil {
		return nil, err
	}
	p := snapshot.preview
	done := ctx.Done()
	defer func() {
		route := self.checkVault(false)
		if err != nil {
			result = nil
		} else if route != nil {
			result, err = nil, route
		} else if stale := p.current(self, done); stale != nil {
			result, err = nil, recordCardFailure(ctx, stale)
		}
	}()
	plan := &RecordErasePlan{LogId: logId}
	if p.found > 0 {
		plan.Items = make([]*RecordErasePlanItem, 0, p.found)
	}
	if missing := len(p.points) - p.found; missing > 0 {
		plan.Missing = make([]Id, 0, missing)
	}
	for i, point := range p.points {
		if point.ordinal < 0 {
			plan.Missing = append(plan.Missing, p.ids[i])
			continue
		}
		item := point.item
		if item.Kind.Class() == RecordClassLog {
			return nil, fmt.Errorf("%w: entry %s", ErrRecordEraseLogClass, item.EntryId)
		}
		if point.compact {
			item.TimeMillis, err = p.signedTime(self, done, point.ordinal)
			if err != nil {
				return nil, recordCardFailure(ctx, err)
			}
			if err := self.checkVault(false); err != nil {
				return nil, err
			}
		}
		if index != nil && item.Kind == RecordKindContext {
			if err := p.current(self, done); err != nil {
				return nil, recordCardFailure(ctx, err)
			}
			kind := index.LogKind()
			if err := self.checkVault(false); err != nil {
				return nil, err
			}
			item.KeptContextCount, err = p.kept(self, done, point.ordinal, kind)
			if err != nil {
				return nil, recordCardFailure(ctx, err)
			}
		}
		plan.Items = append(plan.Items, &item)
	}
	return plan, nil
}
