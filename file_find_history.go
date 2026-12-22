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
		return reader.logs[vault.logId] == log && log.complete && log.searchRevision == revision
	}}
	type streamRun struct {
		writer Id
		run    Id
	}
	groups := map[streamRun][]*indexRecordEntry{}
	now := self.clock.Now()
	entries, _ := reader.EntriesOfKinds(vault.logId, 0, RecordKindSessionEntry, RecordKindToolCall, RecordKindTranscript)
	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil
		}
		if entry == nil || entry.Header == nil || entry.State != RecordEntryLive || entry.BodyInvalid || entry.BodyGeneric {
			continue
		}
		runId, err := IdFromBytes(entry.Header.Header.GetRunId())
		if err != nil || runId == (Id{}) {
			continue
		}
		body, err := projection.body(entry.Kind(), entry.Body)
		if err != nil {
			return nil
		}
		for _, copy := range entry.Copies {
			if !memberSearchCopyVisible(now, retention.settings.Day, policy[entry.Kind().Class()], copy) {
				continue
			}
			key := streamRun{writer: copy.StreamSidecarId, run: runId}
			groups[key] = append(groups[key], &indexRecordEntry{entryId: entry.EntryId, header: entry.Header.Header, path: copy.Path, version: copy.Version, body: body})
		}
	}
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
	out, err := findFileNames(ctx, args, DefaultFileFindSettings(), now, candidates, turns, tainted)
	if err != nil {
		return nil, err
	}
	if history != nil && !history.valid() {
		return nil, ErrSearchCursorExpired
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
