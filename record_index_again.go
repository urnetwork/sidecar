//go:build !ios_extension

// What an erasure leaves of a run in a log's index, entered again by the run's own device (DESIGN-DETAILS 15.2.9's
// again row, 15.2.10's step 5; FILE-11). An erasure's CUT lists the card and the turns of every run it took an entry
// of, and its eraser enters them again without that entry. One that could not, a phone past what it may fetch, a device
// that stopped or one at the storage limit, leaves a finished run out of wide searches for good: nothing of it moves
// again. So the device that wrote the run, which holds it whole, looks AgainAge after it reads an ERASE, and enters what
// the set lists and nobody entered.
//
//	kept     nothing: the entries an erasure took are the reader's, and the set names the documents. A start looks once
//	due      AgainAge after the newest CUT that lists the document, so its eraser goes first
//	waits    a run an ERASE took from whose erasure has no CUT yet, or none that old: looked at again after CardInterval
//	once     what already stands above the list is left (IndexEraser.Reenter)
//	read     only the runs whose erasure the set lists still: a log keeps every run that lost an entry, for good, and a
//	         look comes after each ERASE and at each start

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Owes a look at each log whose erasure ref this device's reader read further since the last look, AgainAge from now.
func (self *recordIndexHost) noteErasures() {
	now := self.args.clock.Now()
	reader := self.args.record.reader
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for logId, log := range self.logs {
		version := reader.erasuresRead(logId)
		if version <= log.erasureVersion {
			continue
		}
		log.erasureVersion, log.againOwed = version, true
		if dueAt := now.Add(self.settings.AgainAge); !log.owed || dueAt.Before(log.dueAt) {
			log.dueAt = dueAt
		}
		log.owed = true
	}
}

// When to look for new ERASEs though nothing else is due, the zero time while no log is known. The look reads memory
// alone.
func (self *recordIndexHost) lookAgainAt() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.logs) == 0 {
		return time.Time{}
	}
	return self.args.clock.Now().Add(max(self.args.interval, self.settings.AgainAge))
}

// Whether a look at what an erasure left of logId is owed, and through which version of its erasure ref.
func (self *recordIndexHost) againOwed(logId Id) (uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return 0, false
	}
	return log.erasureVersion, log.againOwed
}

// Takes a look that left nothing waiting, unless the reader read another ERASE since version.
func (self *recordIndexHost) againDone(logId Id, version uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if log := self.logs[logId]; log != nil && log.erasureVersion == version {
		log.againOwed = false
	}
}

// Enters again the documents of this device's runs that an erasure listed and nobody entered since; false while one
// waits for its erasure's CUT, for the CUT's age or for room.
func (self *recordIndexHost) enterAgain(ctx context.Context, logId Id, kind protocol.RepoKind, writers *recordIndexWriters) (bool, error) {
	content := writers.content
	erasedRuns := func() []*recordErasedRun {
		return self.args.record.reader.streamErasedRuns(logId, content.args.streamSidecarId, indexRunCardSources(kind)...)
	}
	if len(erasedRuns()) == 0 {
		return true, nil
	}
	view, err := writers.eraser.loadView(ctx)
	if errors.Is(err, errIndexCollected) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	guard, err := indexNewEpochGuard(view)
	if err != nil {
		return false, err
	}
	// after the index's head, as step 2a has it: an ERASE whose CUT this head follows is applied here
	if err := content.ReadErasures(ctx); err != nil {
		return false, err
	}
	head, err := content.Head(ctx)
	if err != nil {
		return false, err
	}
	keyCuts := recordIndexKeyCuts(view.erasureSet)
	erasures := content.args.log.heldErasures()
	erasedAtEpoch := newIndexRecordErasures(erasures, view.erasureSet).erasedAtEpoch
	cutThroughMs := self.args.clock.Now().Add(-self.settings.AgainAge).UnixMilli()
	args := &IndexReenterArgs{Erasures: erasures}
	runIds, settled := recordIndexAgainRuns(erasedRuns(), erasures, view.erasureSet)
	for _, runId := range runIds {
		stream := &recordIndexRunStream{content: content, runId: runId}
		entries, err := stream.Entries(ctx, head.version)
		if err != nil {
			return false, err
		}
		sources := indexRunCardSources(kind)
		if slices.ContainsFunc(entries, func(entry *indexRecordEntry) bool {
			return entry.keyGone && slices.Contains(sources, entry.kind()) && !erasedAtEpoch(entry)
		}) {
			// an ERASE took one of its entries just now, whose CUT is still to come
			settled = false
			continue
		}
		take := func(name []byte, turn bool) error {
			key, err := indexDocKey(writers.eraser.args.refKey, content.RefId(), name, 0)
			if err != nil {
				return err
			}
			cut := keyCuts[key]
			switch {
			case cut == nil:
				return nil
			case cutThroughMs < cut.cutMs:
				settled = false
				return nil
			}
			args.ErasureId = cut.erasureId
			args.Cards = append(args.Cards, &IndexReenterCard{Key: key, Turn: turn, Stream: stream, RunId: runId, Head: func(ctx context.Context) (uint64, error) {
				head, err := content.Head(ctx)
				if err != nil {
					return 0, err
				}
				return head.version, nil
			}})
			return nil
		}
		if err := take(indexRunCardName(runId), false); err != nil {
			return false, err
		}
		for _, turn := range indexFileTurns(&indexRunCardArgs{
			logKind: kind, entries: entries, runId: runId, epoch: guard.epoch(), erasedAtEpoch: erasedAtEpoch,
			settings: content.args.log.settings, format: content.args.log.format,
		}) {
			if err := take(indexTurnName(runId, turn.nodeId), true); err != nil {
				return false, err
			}
		}
	}
	if len(args.Cards) == 0 {
		return settled, nil
	}
	result, err := writers.eraser.Reenter(ctx, args)
	if errors.Is(err, errIndexNoFreeSlot) && self.args.mayMerge != nil && self.args.mayMerge() {
		if err := indexMergeDue(ctx, writers.merger, self.args.clock); err != nil {
			return false, err
		}
		result, err = writers.eraser.Reenter(ctx, args)
	}
	if err != nil {
		return false, err
	}
	return settled && !result.Waiting, nil
}

// The runs of which set may list a document, in order; settled is false where an ERASE took an entry of one whose CUT is
// still to come, which lists its card again. The rest, whose every erasure left the set, have nothing listed.
func recordIndexAgainRuns(runs []*recordErasedRun, erasures []*RecordStreamErasure, set *protocol.IndexErasureSet) (runIds []Id, settled bool) {
	cut, listed := newIndexRecordErasures(erasures, set), indexErasuresListed(erasures, set)
	settled = true
	for _, run := range runs {
		if slices.ContainsFunc(run.entries, func(entry *indexRecordEntry) bool { return !cut.erasedAtEpoch(entry) }) {
			settled = false
			continue
		}
		if slices.ContainsFunc(run.entries, func(entry *indexRecordEntry) bool { return cut.names(entry, listed) }) {
			runIds = append(runIds, run.runId)
		}
	}
	return runIds, settled
}

// The newest CUT that lists a document.
type recordIndexKeyCut struct {
	erasureId Id
	cutMs     int64
}

// The newest CUT of each document set lists.
func recordIndexKeyCuts(set *protocol.IndexErasureSet) map[[indexIdByteCount]byte]*recordIndexKeyCut {
	cuts := map[[indexIdByteCount]byte]*recordIndexKeyCut{}
	for _, erasure := range set.GetErasures() {
		erasureId, err := IdFromBytes(erasure.GetErasureId())
		if err != nil {
			continue
		}
		for _, document := range erasure.GetDocs() {
			if len(document.GetDocKey()) != indexIdByteCount {
				continue
			}
			key := [indexIdByteCount]byte(document.GetDocKey())
			if held := cuts[key]; held == nil || held.cutMs < erasure.GetCutMs() {
				cuts[key] = &recordIndexKeyCut{erasureId: erasureId, cutMs: erasure.GetCutMs()}
			}
		}
	}
	return cuts
}

// One run of this device's stream as a fold reads it: that run's entries alone, copied as each fold asks, so a run
// entered again never copies the log.
type recordIndexRunStream struct {
	content *indexRecordContent
	runId   Id
}

var _ indexRecordStream = (*recordIndexRunStream)(nil)

// See indexRecordStream.
func (self *recordIndexRunStream) LogKind() protocol.RepoKind {
	return self.content.args.log.logKind
}

// See indexRecordStream.
func (self *recordIndexRunStream) RefId() Id {
	return self.content.args.refId
}

// See indexRecordStream.
func (self *recordIndexRunStream) Entries(ctx context.Context, refVersion uint64) ([]*indexRecordEntry, error) {
	log := self.content.args.log
	entries := self.content.args.reader.streamRunEntries(log.logId, self.content.args.streamSidecarId, self.runId, 0, refVersion, indexRecordReadKinds(log.logKind)...)
	if err := self.content.readApart(ctx, self.runId, entries); err != nil {
		return nil, err
	}
	return (&indexRecordMovedStream{content: self.content, entries: entries}).Entries(ctx, refVersion)
}
