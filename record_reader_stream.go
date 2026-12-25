//go:build !ios_extension

// What an index of one writer's stream reads of its log (DESIGN-DETAILS 15.2.9; evs_index_record_content.go): what the
// stream gained since a version, listed without a body, and one run's entries with theirs, so a push that indexes a few
// new entries copies those and never the log. Each answer is the caller's own copy.

package sidecar

import (
	"context"
	"math"
	"slices"
)

// The run an entry belongs to, false for none and for an entry with no header.
func recordEntryRunId(entry *RecordReadEntry) (Id, bool) {
	if entry == nil || entry.Header == nil || entry.Header.Header == nil {
		return Id{}, false
	}
	runId, err := IdFromBytes(entry.Header.Header.GetRunId())
	return runId, err == nil && runId != (Id{})
}

// Whether the entry has a copy in streamSidecarId's stream at a version in (after, through].
func (self *RecordReadEntry) copiedIn(streamSidecarId Id, after uint64, through uint64) bool {
	if self == nil {
		return false
	}
	for _, entryCopy := range self.Copies {
		if entryCopy.StreamSidecarId == streamSidecarId && after < entryCopy.Version && entryCopy.Version <= through {
			return true
		}
	}
	return false
}

// The entries streamSidecarId's stream gained at versions in (after, through], and every other it holds through there
// of a run one of those belongs to, in the log's read order and without a body, a salt or signed bytes.
func (self *RecordReader) streamMoved(logId Id, streamSidecarId Id, after uint64, through uint64) []*RecordReadEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil
	}
	runIds := map[Id]bool{}
	for _, entry := range log.ordered {
		if runId, ok := recordEntryRunId(entry); ok && entry.copiedIn(streamSidecarId, after, through) {
			runIds[runId] = true
		}
	}
	entries := []*RecordReadEntry{}
	for _, entry := range log.ordered {
		runId, ok := recordEntryRunId(entry)
		if !entry.copiedIn(streamSidecarId, after, through) && !(ok && runIds[runId] && entry.copiedIn(streamSidecarId, 0, through)) {
			continue
		}
		bare := *entry
		bare.SignedBytes, bare.Body, bare.BodyBlob, bare.CommittedBlob, bare.Salt, bare.Sealed = nil, nil, nil, nil, nil, nil
		entries = append(entries, bare.clone())
	}
	return entries
}

// The entries of runId, of kinds or of every kind for none, that streamSidecarId's stream holds through version
// through, with the bodies held here; for the zero run, the entries of no run it gained at versions in (after, through].
func (self *RecordReader) streamRunEntries(logId Id, streamSidecarId Id, runId Id, after uint64, through uint64, kinds ...RecordKind) []*RecordReadEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil
	}
	if runId != (Id{}) {
		after = 0
	}
	entries := []*RecordReadEntry{}
	for _, entry := range log.ordered {
		if len(kinds) != 0 && (entry == nil || entry.Header == nil || !slices.Contains(kinds, entry.Kind())) {
			continue
		}
		if held, _ := recordEntryRunId(entry); held == runId && entry.copiedIn(streamSidecarId, after, through) {
			entries = append(entries, entry.clone())
		}
	}
	return entries
}

// Shows visit each session entry of runId whose body is held apart and not read, with its body, held to its header as
// FetchBodies holds it, and keeps none (DESIGN-COMPUTE §24.5). visit must not keep the entry, nor sync or fetch the log.
func (self *RecordReader) visitRunBodies(ctx context.Context, logId Id, runId Id, visit func(entry *RecordReadEntry) error) error {
	_, err := self.fetchBodies(ctx, logId, recordBodySelection{
		sessionRunId: &runId,
		selects:      func(entry *RecordReadEntry) bool { return entry.Kind() == RecordKindSessionEntry },
		visit:        visit,
	})
	return err
}

// How far this reader has read logId's erasure ref, 0 for a log it never read.
func (self *RecordReader) erasuresRead(logId Id) uint64 {
	if self == nil {
		return 0
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if log := self.logs[logId]; log != nil {
		return log.erasureVersion
	}
	return 0
}

// The runs of which streamSidecarId's stream holds an entry of kinds whose key is gone, each once, in the log's read
// order.
func (self *RecordReader) streamErasedRuns(logId Id, streamSidecarId Id, kinds ...RecordKind) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil
	}
	runIds := []Id{}
	held := map[Id]bool{}
	for _, entry := range log.ordered {
		runId, ok := recordEntryRunId(entry)
		if !ok || held[runId] || !entry.State.KeyGone() || !slices.Contains(kinds, entry.Kind()) || !entry.copiedIn(streamSidecarId, 0, math.MaxUint64) {
			continue
		}
		held[runId] = true
		runIds = append(runIds, runId)
	}
	return runIds
}
