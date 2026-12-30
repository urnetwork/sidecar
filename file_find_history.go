//go:build !ios_extension && !sidecar_http

// Resolve turns only from a complete, verified reader for the caller's
// own vault. A change of epoch, membership or reader during ranking drops
// the result. A cached name is never sufficient evidence of read access.
package sidecar

import (
	"context"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A device's held history, including the revision used for this fold.
type fileHistory struct {
	turns []*fileTurn
	valid func() bool
	// The text of some session is not here, so its words were not searched.
	partial bool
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
	// The text of some session is not here.
	partial bool
}

// What a find says where this device has no session history, and where it has only a part.
const (
	fileHistoryUnavailable = "Session history unavailable"
	fileHistoryPartial     = "Some session history not searched"
)

// The record as it is held this moment, nil while a sync of it is under way. It waits for nothing and fetches nothing.
func (self *Sidecar) fileRecordView(ctx context.Context) *fileRecordView {
	return self.fileRecordRead(ctx, nil)
}

// Respect retention per contributing copy, using the same signed time
// and searchable lifetime as an ordinary record search. With find's settings
// it waits for a sync under way and fetches the text of the newest sessions.
func (self *Sidecar) fileRecordRead(ctx context.Context, find *FileFindSettings) *fileRecordView {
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
	var log *recordReadLog
	take := func(current *recordReadLog) {
		log = nil
		if current != nil && current.complete {
			log, revision = current, current.searchRevision
		}
	}
	partial := false
	if find == nil {
		func() {
			reader.stateLock.Lock()
			defer reader.stateLock.Unlock()
			take(reader.logs[vault.logId])
		}()
	} else {
		// Each push of a working device has its record read again, and until that sync ends the log is one read halfway.
		limit, cancel := context.WithTimeout(ctx, find.HistoryTimeout)
		defer cancel()
		if err := reader.viewSynced(limit, vault.logId, nil, take); err != nil || log == nil {
			return nil
		}
		whole, err := reader.fetchSessionText(limit, vault.logId, find.HistoryByteCount)
		if err != nil {
			self.log.Infof("[file]some session text was not read for a find: %s", err)
		}
		partial = !whole
		// the text just fetched changed what the log holds
		if err := reader.viewSynced(limit, vault.logId, nil, take); err != nil {
			return nil
		}
	}
	if log == nil {
		return nil
	}
	now := self.clock.Now()
	return &fileRecordView{logId: vault.logId, revision: revision, reader: reader, body: projection.body, partial: partial, visible: func(kind RecordKind, copy *RecordEntryCopy) bool {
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
		// a sync that has read nothing new leaves what was read here as it stands
		return reader.logs[vault.logId] == log && log.searchRevision == revision
	}}
}

// Gives take each readable entry of kinds, with its body as a member may see it. False when the read was cut off.
func (self *fileRecordView) visit(ctx context.Context, take func(entry *RecordReadEntry, body []byte), kinds ...RecordKind) bool {
	entries, _ := self.reader.EntriesOfKinds(self.logId, 0, kinds...)
	for _, entry := range entries {
		if ctx.Err() != nil {
			return false
		}
		if entry == nil || entry.Header == nil || !entry.State.worded() || entry.BodyInvalid || entry.BodyGeneric {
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
func (self *Sidecar) fileHistory(ctx context.Context, settings *FileFindSettings) *fileHistory {
	view := self.fileRecordRead(ctx, settings)
	if view == nil {
		return nil
	}
	history := &fileHistory{partial: view.partial, valid: view.valid}
	type streamRun struct {
		writer Id
		run    Id
	}
	groups := map[streamRun][]*indexRecordEntry{}
	// The name the person knows each run's session by.
	sessions := map[Id]string{}
	if !view.visit(ctx, func(entry *RecordReadEntry, body []byte) {
		runId, err := IdFromBytes(entry.Header.Header.GetRunId())
		alone := err != nil || runId == (Id{})
		if alone && entry.Kind() != RecordKindToolCall {
			return
		}
		if entry.Kind() == RecordKindContext {
			var held protocol.ContextBody
			if proto.Unmarshal(body, &held) == nil && held.GetAgentLabel() != "" {
				sessions[runId] = held.GetAgentLabel()
			}
			return
		}
		for _, copy := range entry.Copies {
			if !view.visible(entry.Kind(), copy) {
				continue
			}
			if alone {
				if turn := fileOpenedTurn(entry.Header.Header, body); turn != nil {
					history.turns = append(history.turns, turn)
				}
				break
			}
			key := streamRun{writer: copy.StreamSidecarId, run: runId}
			groups[key] = append(groups[key], &indexRecordEntry{entryId: entry.EntryId, header: entry.Header.Header, path: copy.Path, version: copy.Version, body: body})
		}
	}, RecordKindSessionEntry, RecordKindToolCall, RecordKindTranscript, RecordKindContext) {
		return nil
	}
	for key, entries := range groups {
		turns := indexFileTurns(&indexRunCardArgs{logKind: protocol.RepoKind_REPO_KIND_VAULT, runId: key.run, entries: entries, settings: DefaultIndexRecordSettings(), erasedAtEpoch: func(*indexRecordEntry) bool { return false }})
		for _, turn := range turns {
			turn.private, turn.session = true, sessions[key.run]
		}
		history.turns = append(history.turns, turns...)
	}
	return history
}

// Ranks with what the person said, and again where the record read something new meanwhile, which belongs in the answer
// too. Answers what the find says of history it did not look in, empty for none, and ErrSearchCursorExpired where the
// record changed under every try.
func (self *Sidecar) rankWithHistory(ctx context.Context, rank func(turns []*fileTurn) error) (string, error) {
	settings := DefaultFileFindSettings()
	for range max(1, settings.HistoryTryCount) {
		history := self.fileHistory(ctx, settings)
		if history == nil {
			return fileHistoryUnavailable, rank(nil)
		}
		if err := rank(history.turns); err != nil {
			return "", err
		}
		if history.valid() {
			if history.partial {
				return fileHistoryPartial, nil
			}
			return "", nil
		}
	}
	return "", ErrSearchCursorExpired
}

// Fetches the text of logId's session entries that no one opened here, the newest first, so long as what this reader
// holds of all sessions stays within byteCount as stored: §24.5 files a session's text apart from its entry, and a find
// looks in what was said, opened or not (DESIGN-COMPUTE §39.10). Answers whether the reader has all of it now. What is
// past the count, or after an error, stays deferred.
func (self *RecordReader) fetchSessionText(ctx context.Context, logId Id, byteCount int64) (bool, error) {
	log := self.readLog(logId)
	entryIds := map[Id]bool{}
	whole := true
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, entry := range slices.Backward(log.ordered) {
			deferred := entry.State == RecordEntryDeferred
			if entry.Kind() != RecordKindSessionEntry || !deferred && entry.State != RecordEntryLive {
				continue
			}
			size := sessionEntryByteCount(entry)
			if byteCount < size {
				// nothing older is fetched either, so what is missing is always the oldest
				byteCount = 0
				whole = whole && !deferred
				continue
			}
			byteCount -= size
			if deferred {
				entryIds[entry.EntryId] = true
			}
		}
	}()
	if len(entryIds) == 0 {
		return whole, nil
	}
	_, err := self.fetchBodies(ctx, logId, recordBodySelection{newest: true, selects: func(entry *RecordReadEntry) bool { return entryIds[entry.EntryId] }})
	return whole && err == nil, err
}

// A file the person opened outside any session. It says when the file was last opened and holds no words.
func fileOpenedTurn(header *protocol.RecordHeader, body []byte) *fileTurn {
	var held protocol.ToolCallBody
	if proto.Unmarshal(body, &held) != nil {
		return nil
	}
	turn := &fileTurn{seconds: header.GetTimeMillis() / 1000, tainted: header.GetTainted(), private: true}
	for _, link := range held.Links {
		if link.GetWho() == 1 && link.GetKind() == 7 {
			turn.links = append(turn.links, link)
		}
	}
	if len(turn.links) == 0 {
		return nil
	}
	return turn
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
	var sets []*fileNameSet
	var coverage []string
	var away *FileReposAway
	if !local || args.Path == "" || args.onNetwork() {
		var err error
		sets, coverage, away, err = fileRepoSets(ctx, args, repos)
		if err != nil {
			return nil, err
		}
	}
	if local && !args.onNetwork() {
		folders, partial, err := self.folderSets(ctx, args)
		if err != nil {
			return nil, err
		}
		sets = append(sets, folders...)
		coverage = append(coverage, partial...)
	}
	settings := DefaultFileFindSettings()
	mail, unsearched := self.matchFileMail(ctx, args, settings, now, sets)
	coverage = append(coverage, unsearched...)
	var out *FileFindResult
	rank := func(turns []*fileTurn) error {
		var err error
		out, err = findFileNames(ctx, args, settings, now, sets, &fileFindAccess{turns: turns, untrusted: tainted, person: local, mail: mail})
		return err
	}
	if args.Query == "" {
		if err := rank(nil); err != nil {
			return nil, err
		}
	} else if missing, err := self.rankWithHistory(ctx, rank); err != nil {
		return nil, err
	} else if missing != "" {
		coverage = append(coverage, missing)
	}
	if args.Near && len(out.Files) == 0 && len(out.Deleted) == 0 {
		out.Near = nearFileNames(ctx, args, settings, now, sets)
	}
	if list := self.historyList(); list != nil {
		out.Near = scrubHistory{RedactionList: list}.historyName(out.Near)
		// a file keeps a name that holds a redacted value (§39.18), and no line about it says the value again
		projection := scrubHistory{RedactionList: list}
		for _, match := range slices.Concat(out.Files, out.Deleted) {
			match.Why = projection.historyName(match.Why)
			if match.Mail != nil {
				quoted := *match.Mail
				quoted.Words = projection.historyName(quoted.Words)
				match.Mail = &quoted
			}
		}
	}
	if local && args.Path == "" && !args.onNetwork() {
		coverage = fileHostsCoverage(coverage, self.fileHosts())
	}
	out.Coverage, out.Away = coverage, away
	return out, nil
}
