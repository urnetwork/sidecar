//go:build !ios_extension && !sidecar_http

// Resolve turns only from a complete, verified reader for the caller's
// own vault. A change of epoch, membership or reader during ranking drops
// the result. A cached name is never sufficient evidence of read access.
package sidecar

import (
	"context"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A device's held history, including the revision used for this fold.
type fileHistory struct {
	turns []*fileTurn
	valid func() bool
}

// The person's own record as one read of it stands: what this device holds, under the retention and the erasures that
// hold now.
type fileRecordView struct {
	logId    Id
	revision uint64
	reader   *RecordReader
	visible  func(kind RecordKind, copy *RecordEntryCopy) bool
	body     func(kind RecordKind, body []byte) ([]byte, error)
	// Whether nothing of it has changed since.
	valid func() bool
}

// Respect retention per contributing copy, using the same signed time
// and searchable lifetime as an ordinary record search.
func (self *Sidecar) fileRecordView(ctx context.Context) *fileRecordView {
	record, err := self.Record()
	if err != nil {
		return nil
	}
	writer := record.writer
	vault, err := recordVaultRoute(writer.auth(), writer.sidecarId)
	if err != nil || vault.deposit {
		return nil
	}
	projection := self.historyView(record, vault.logId, protocol.RepoKind_REPO_KIND_VAULT)
	if !projection.valid() {
		return nil
	}
	retention := record.Retention()
	policy, err := retention.observer().readGoverning(ctx, vault.logId)
	if err != nil {
		return nil
	}
	reader := record.Reader()
	var revision uint64
	log := func() *recordReadLog {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		current := reader.logs[vault.logId]
		if current == nil || !current.complete {
			return nil
		}
		revision = current.searchRevision
		return current
	}()
	if log == nil {
		return nil
	}
	now := self.clock.Now()
	return &fileRecordView{logId: vault.logId, revision: revision, reader: reader, body: projection.body, visible: func(kind RecordKind, copy *RecordEntryCopy) bool {
		return memberSearchCopyVisible(now, retention.settings.Day, policy[kind.Class()], copy)
	}, valid: func() bool {
		if !projection.valid() {
			return false
		}
		current, err := recordVaultRoute(writer.auth(), writer.sidecarId)
		if err != nil || current.deposit || current.logId != vault.logId {
			return false
		}
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		return reader.logs[vault.logId] == log && log.complete && log.searchRevision == revision
	}}
}

// Gives take each readable entry of kinds, with its body as a member may see it. False when the read was cut off.
func (self *fileRecordView) visit(ctx context.Context, take func(entry *RecordReadEntry, body []byte), kinds ...RecordKind) bool {
	entries, _ := self.reader.EntriesOfKinds(self.logId, 0, kinds...)
	for _, entry := range entries {
		if ctx.Err() != nil {
			return false
		}
		if entry == nil || entry.Header == nil || entry.State != RecordEntryLive || entry.BodyInvalid || entry.BodyGeneric {
			continue
		}
		body, err := self.body(entry.Kind(), entry.Body)
		if err != nil {
			return false
		}
		take(entry, body)
	}
	return true
}

// The words and links of the person's sessions, nil where the record can't be read.
func (self *Sidecar) fileHistory(ctx context.Context) *fileHistory {
	view := self.fileRecordView(ctx)
	if view == nil {
		return nil
	}
	type streamRun struct {
		writer Id
		run    Id
	}
	groups := map[streamRun][]*indexRecordEntry{}
	if !view.visit(ctx, func(entry *RecordReadEntry, body []byte) {
		runId, err := IdFromBytes(entry.Header.Header.GetRunId())
		if err != nil || runId == (Id{}) {
			return
		}
		for _, copy := range entry.Copies {
			if !view.visible(entry.Kind(), copy) {
				continue
			}
			key := streamRun{writer: copy.StreamSidecarId, run: runId}
			groups[key] = append(groups[key], &indexRecordEntry{entryId: entry.EntryId, header: entry.Header.Header, path: copy.Path, version: copy.Version, body: body})
		}
	}, RecordKindSessionEntry, RecordKindToolCall, RecordKindTranscript) {
		return nil
	}
	history := &fileHistory{valid: view.valid}
	for key, entries := range groups {
		turns := indexFileTurns(&indexRunCardArgs{logKind: protocol.RepoKind_REPO_KIND_VAULT, runId: key.run, entries: entries, settings: DefaultIndexRecordSettings(), erasedAtEpoch: func(*indexRecordEntry) bool { return false }})
		for _, turn := range turns {
			turn.private = true
		}
		history.turns = append(history.turns, turns...)
	}
	return history
}

// An external harness supplies its own target and permission guards. They
// remain authoritative even when a turn matches a previously readable file.
func (self *Sidecar) FindRepoFiles(ctx context.Context, args FileFindArgs, repos []*FileFindRepo, now time.Time, tainted bool) (*FileFindResult, error) {
	return self.findFiles(ctx, args, repos, now, tainted, false)
}

// Only the local owner can request files in the daemon's attached folders.
// An external harness searches its own files.
func (self *Sidecar) findFiles(ctx context.Context, args FileFindArgs, repos []*FileFindRepo, now time.Time, tainted, local bool) (*FileFindResult, error) {
	if args.Untrusted == "include" && !tainted {
		return nil, errHarnessDesignNotAllowed
	}
	var candidates []*fileCandidate
	var coverage []string
	if !local || args.Path == "" || strings.HasPrefix(args.Path, "ur://") {
		var err error
		candidates, coverage, err = fileRepoCandidates(ctx, args, repos)
		if err != nil {
			return nil, err
		}
	}
	if local && !strings.HasPrefix(args.Path, "ur://") {
		rows, partial, err := self.folderCandidates(ctx, args)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, rows...)
		coverage = append(coverage, partial...)
	}
	var history *fileHistory
	var turns []*fileTurn
	if args.Query != "" {
		history = self.fileHistory(ctx)
		if history == nil {
			coverage = append(coverage, "Session history unavailable")
		} else {
			turns = history.turns
		}
	}
	settings := DefaultFileFindSettings()
	coverage = append(coverage, self.matchFileMail(ctx, args, settings, now, candidates)...)
	out, err := findFileNames(ctx, args, settings, now, candidates, turns, tainted)
	if err != nil {
		return nil, err
	}
	if history != nil && !history.valid() {
		return nil, ErrSearchCursorExpired
	}
	out.Coverage = coverage
	return out, nil
}
