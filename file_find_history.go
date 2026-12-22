//go:build !ios_extension && !sidecar_http

// Resolve turns only from a complete, verified reader for the caller's
// own vault. A change of epoch, membership or reader during ranking drops
// the result. A cached name is never sufficient evidence of read access.
package sidecar

import (
	"context"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A device's held history, including the revision used for this fold.
type fileHistory struct {
	turns []*fileTurn
	valid func() bool
}

// Respect retention per contributing copy, using the same signed time
// and searchable lifetime as an ordinary record search.
func (self *Sidecar) fileHistory(ctx context.Context) *fileHistory {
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
	// Each push of a working device has its record read again, and until that sync ends the log is one read halfway.
	limit, cancel := context.WithTimeout(ctx, DefaultFileFindSettings().HistoryTimeout)
	defer cancel()
	if err := reader.viewSynced(limit, vault.logId, nil, func(current *recordReadLog) {
		if current != nil && current.complete {
			log, revision = current, current.searchRevision
		}
	}); err != nil || log == nil {
		return nil
	}
	history := &fileHistory{valid: func() bool {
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
	type streamRun struct {
		writer Id
		run    Id
	}
	groups := map[streamRun][]*indexRecordEntry{}
	// The name the person knows each run's session by.
	sessions := map[Id]string{}
	now := self.clock.Now()
	entries, _ := reader.EntriesOfKinds(vault.logId, 0, RecordKindSessionEntry, RecordKindToolCall, RecordKindTranscript, RecordKindContext)
	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil
		}
		if entry == nil || entry.Header == nil || entry.State != RecordEntryLive || entry.BodyInvalid || entry.BodyGeneric {
			continue
		}
		runId, err := IdFromBytes(entry.Header.Header.GetRunId())
		alone := err != nil || runId == (Id{})
		if alone && entry.Kind() != RecordKindToolCall {
			continue
		}
		body, err := projection.body(entry.Kind(), entry.Body)
		if err != nil {
			return nil
		}
		if entry.Kind() == RecordKindContext {
			var held protocol.ContextBody
			if proto.Unmarshal(body, &held) == nil && held.GetAgentLabel() != "" {
				sessions[runId] = held.GetAgentLabel()
			}
			continue
		}
		for _, copy := range entry.Copies {
			if !memberSearchCopyVisible(now, retention.settings.Day, policy[entry.Kind().Class()], copy) {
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
// too. Answers whether this device has the history, and ErrSearchCursorExpired where it changed under every try.
func (self *Sidecar) rankWithHistory(ctx context.Context, rank func(turns []*fileTurn) error) (bool, error) {
	for range max(1, DefaultFileFindSettings().HistoryTryCount) {
		history := self.fileHistory(ctx)
		if history == nil {
			return false, rank(nil)
		}
		if err := rank(history.turns); err != nil {
			return true, err
		}
		if history.valid() {
			return true, nil
		}
	}
	return true, ErrSearchCursorExpired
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
	if !local || args.Path == "" || strings.HasPrefix(args.Path, "ur://") {
		var err error
		sets, coverage, err = fileRepoSets(ctx, args, repos)
		if err != nil {
			return nil, err
		}
	}
	if local && !strings.HasPrefix(args.Path, "ur://") {
		folders, partial, err := self.folderSets(ctx, args)
		if err != nil {
			return nil, err
		}
		sets = append(sets, folders...)
		coverage = append(coverage, partial...)
	}
	var out *FileFindResult
	rank := func(turns []*fileTurn) error {
		var err error
		out, err = findFileNames(ctx, args, DefaultFileFindSettings(), now, sets, &fileFindAccess{turns: turns, untrusted: tainted, person: local})
		return err
	}
	if args.Query == "" {
		if err := rank(nil); err != nil {
			return nil, err
		}
	} else if held, err := self.rankWithHistory(ctx, rank); err != nil {
		return nil, err
	} else if !held {
		coverage = append(coverage, "Session history unavailable")
	}
	if list := self.historyList(); list != nil {
		// a file keeps a name that holds a redacted value (§39.18), and no line about it says the value again
		projection := scrubHistory{RedactionList: list}
		for _, match := range out.Files {
			match.Why = projection.historyName(match.Why)
		}
	}
	if local && args.Path == "" {
		coverage = fileHostsCoverage(coverage, self.fileHosts())
	}
	out.Coverage = coverage
	return out, nil
}
