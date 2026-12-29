//go:build !ios_extension && !sidecar_http && (!js || (wasm && sidecar_page))

// AN-18's Harness.Runs query scans held session text in the member's vault. The verified reader's
// revision ties the run headers, bodies and result together across erasure or sync. Search reads
// no stream, fetches no body, and returns run metadata without text. A person's own search on a device of theirs first
// takes in the text of the runs that it could not read (session_search_native.go).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	errSessionSearchQuery    = errors.New("invalid session search query")
	errSessionSearchVault    = errors.New("session search needs the member's readable vault")
	errSessionSearchSettings = errors.New("session search limits are unavailable")
)

// Selects the runs to search. The query results always appear newest first.
type SessionSearchFilter struct {
	SessionSizesFilter
	Query string `json:"query"`
}

// Matching runs and, when requested for a matching run, its locally held tree.
type SessionSearchResult struct {
	Runs       []*SessionRunSize        `json:"runs"`
	Tree       []*SessionTreeNode       `json:"tree,omitempty"`
	Incomplete *SessionSearchIncomplete `json:"incomplete,omitempty"`
}

// What the device could not search because of incomplete history or a search budget.
type SessionSearchIncomplete struct {
	// Known candidates whose text could not be searched, including a run whose requested label could not be read.
	NotSearched []Id `json:"not_searched,omitempty"`
	// Known candidates with both searched text and a gap.
	PartiallySearched []Id `json:"partially_searched,omitempty"`
	// A settings budget ended the search.
	StoppedEarly bool `json:"stopped_early,omitempty"`
	// The device could not establish a complete, current local vault view.
	HistoryUnavailable bool `json:"history_unavailable,omitempty"`
}

// Only the native member search supplies an authorized name resolver.
// Each run owns its own bounded display list.
type sessionSearchFileMatcher interface {
	add(context.Context, *protocol.FileLink) string
	resolvedPaths() []string
}

// The one member vault and signed authorization view for a search.
type sessionSearchScope struct {
	files  func(agent *Id) sessionSearchFileMatcher
	vault  Id
	member Id
	device Id
	auth   RecordAuthView
}

// Resolves just the member's own vault using current consent and read rights.
func (self *SessionReader) searchScope() (sessionSearchScope, error) {
	device := self.record.writer.sidecarId
	auth := self.record.writer.auth()
	member, admitted := auth.Member(device)
	if !admitted {
		return sessionSearchScope{}, errSessionSearchVault
	}
	vault, owned := auth.Vault(member)
	if !owned || recordIsTeamLog(auth, vault) || !auth.Consented(vault, device) || !auth.Reads(vault, device) {
		return sessionSearchScope{}, errSessionSearchVault
	}
	return sessionSearchScope{vault: vault, member: member, device: device, auth: auth}, nil
}

// Admits the member's own devices, including its recognized enclaves.
func (self sessionSearchScope) writerAllowed(writer Id) bool {
	if member, admitted := self.auth.Member(writer); admitted {
		return member == self.member
	}
	return !recordWriterTaggedOther(self.auth, self.device, writer)
}

// A candidate run and positions in the verified reader.
type sessionSearchRun struct {
	size    *SessionRunSize
	entries []int
	// Its tool calls, whose links name the files they touched (DESIGN-COMPUTE §39.8).
	calls []int
}

// Retains the reader revision and candidate positions, with no copies of session text.
type sessionSearchSnapshot struct {
	sessionSearchWitness
	runs      []*sessionSearchRun
	retention []*RecordReadEntry
}

// Carries the held log revision and the scan's writer admission decisions through result delivery.
type sessionSearchWitness struct {
	log      *recordReadLog
	revision uint64
	writers  map[Id]bool
	// The bytes of held bodies that the search read, of SearchBodyByteCount.
	readByteCount int
}

// A member-bound app read supplies the vault and authorization used to admit it.
func (self *SessionStorage) search(ctx context.Context, filter *SessionSearchFilter, scope *sessionSearchScope) (*SessionSearchResult, sessionSearchWitness, error) {
	if err := ctx.Err(); err != nil {
		return nil, sessionSearchWitness{}, err
	}
	settings := self.settings
	if settings.SearchTimeout <= 0 || settings.SearchRunCount <= 0 || settings.SearchEntryCount <= 0 ||
		settings.SearchBodyByteCount <= 0 || settings.SearchRetentionEntryCount <= 0 ||
		settings.SearchQueryByteCount <= 0 || settings.SearchQueryRuneCount <= 0 {
		return nil, sessionSearchWitness{}, errSessionSearchSettings
	}
	searchCtx, cancel := context.WithTimeout(ctx, settings.SearchTimeout)
	defer cancel()
	if filter == nil || len(filter.Query) > settings.SearchQueryByteCount || !utf8.ValidString(filter.Query) ||
		utf8.RuneCountInString(filter.Query) > settings.SearchQueryRuneCount {
		return nil, sessionSearchWitness{}, errSessionSearchQuery
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		return nil, sessionSearchWitness{}, err
	}
	query, err := searchParseQuery(filter.Query, normalizer)
	if err != nil {
		return nil, sessionSearchWitness{}, err
	}
	if query.Empty() {
		return nil, sessionSearchWitness{}, errSessionSearchQuery
	}
	reader := self.record.SessionReader()
	if scope == nil {
		current, err := reader.searchScope()
		if err != nil {
			return nil, sessionSearchWitness{}, err
		}
		scope = &current
	}
	result := &SessionSearchResult{Runs: []*SessionRunSize{}}
	if query.matchesNothing() {
		return result, sessionSearchWitness{}, nil
	}
	incomplete := &SessionSearchIncomplete{}
	record := self.record.reader
	remaining := settings.SearchBodyByteCount
	snapshot := sessionSearchCandidates(searchCtx, record, *scope, filter, self.openRuns(), settings, &remaining, incomplete)
	slices.SortFunc(snapshot.runs, func(a, b *sessionSearchRun) int {
		return sessionRunSizeNewest(a.size, b.size)
	})
	var retention sessionSearchRetention
	if len(snapshot.runs) != 0 {
		retentionSettings := DefaultRecordRetentionSettings()
		retention.now, retention.day = self.record.writer.clock.Now(), retentionSettings.Day
		retention.policies, _ = RecordRetentionGoverning(scope.auth, scope.vault, snapshot.retention, self.record.writer.settings, retentionSettings)
	}
	var readFailure *sessionSearchBodyError
	for i, run := range snapshot.runs {
		if searchCtx.Err() != nil || i >= settings.SearchRunCount {
			incomplete.StoppedEarly = true
			break
		}
		entries, missing, err := snapshot.readRun(searchCtx, record, run, retention, &remaining)
		if err != nil {
			// A failed read belongs to this generation. Recheck access
			// and the snapshot before reporting it, just as for matches.
			if failure, ok := err.(*sessionSearchBodyError); ok {
				readFailure = failure
				break
			}
			switch {
			case errors.Is(err, errSessionSearchSnapshot):
				incomplete.HistoryUnavailable = true
			default:
				incomplete.StoppedEarly = true
			}
			break
		}
		contextMissing := false
		for _, entry := range entries {
			if entry.Kind() == RecordKindContext {
				if entry.Body == nil {
					contextMissing = true
				}
				sessionRunSizeContext(run.size, entry)
			}
		}
		if !sessionRunSizeMatches(run.size, &filter.SessionSizesFilter) {
			if filter.AgentLabel != "" && contextMissing {
				incomplete.NotSearched = append(incomplete.NotSearched, run.size.RunId)
			}
			continue
		}
		view, err := reader.viewEntries(searchCtx, scope.vault, run.size.RunId, entries, scope.auth,
			sessionViewOptions{unheld: missing, partBytesLeft: &remaining})
		if errors.Is(err, ErrSessionRunUnknown) {
			incomplete.NotSearched = append(incomplete.NotSearched, run.size.RunId)
			continue
		}
		if err != nil {
			incomplete.StoppedEarly = true
			break
		}
		var files sessionSearchFileMatcher
		if scope.files != nil {
			files = scope.files(run.size.AgentId)
		}
		var touched []*protocol.FileLink
		if files != nil {
			calls, _, err := snapshot.readRun(searchCtx, record, &sessionSearchRun{entries: run.calls}, retention, &remaining)
			if errors.Is(err, errSessionSearchSnapshot) {
				incomplete.HistoryUnavailable = true
				break
			}
			if err != nil {
				incomplete.StoppedEarly = true
				break
			}
			touched = sessionSearchTouched(calls)
		}
		matches, seenText, partial, err := sessionSearchMatchFiles(searchCtx, view, normalizer, query, files, touched)
		if files != nil {
			run.size.FilePaths = files.resolvedPaths()
		}
		if err != nil {
			if searchCtx.Err() == nil {
				return nil, sessionSearchWitness{}, err
			}
			incomplete.StoppedEarly = true
			break
		}
		if partial {
			if seenText {
				incomplete.PartiallySearched = append(incomplete.PartiallySearched, run.size.RunId)
			} else {
				incomplete.NotSearched = append(incomplete.NotSearched, run.size.RunId)
			}
		}
		if matches {
			result.Runs = append(result.Runs, run.size)
			if filter.Tree && filter.RunId != nil {
				result.Tree = sessionTreeOf(view)
				for _, node := range result.Tree {
					if node.Invalid != "" {
						node.Invalid = ErrSessionNodeInvalid.Error()
					}
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, sessionSearchWitness{}, err
	}
	if searchCtx.Err() != nil {
		// Preserve the search deadline if it expired during the read.
		readFailure = nil
		incomplete.StoppedEarly = true
	}
	current, err := reader.searchScope()
	if err != nil || current.member != scope.member || current.vault != scope.vault {
		return nil, sessionSearchWitness{}, errSessionSearchVault
	}
	if !snapshot.valid(record, current) {
		result.Runs = result.Runs[:0]
		result.Tree = nil
		incomplete.NotSearched = nil
		incomplete.PartiallySearched = nil
		incomplete.HistoryUnavailable = true
		snapshot.sessionSearchWitness = sessionSearchWitness{}
	} else if readFailure != nil {
		return nil, sessionSearchWitness{}, readFailure
	}
	if incomplete.HistoryUnavailable || incomplete.StoppedEarly ||
		len(incomplete.NotSearched) > 0 || len(incomplete.PartiallySearched) > 0 {
		result.Incomplete = incomplete
	}
	snapshot.readByteCount = settings.SearchBodyByteCount - remaining
	return result, snapshot.sessionSearchWitness, nil
}

// Collects candidate header positions and the held retention policies. A busy sync is reported immediately.
func sessionSearchCandidates(ctx context.Context, reader *RecordReader, scope sessionSearchScope, filter *SessionSearchFilter,
	open map[Id]bool, settings *SessionSettings, remaining *int, incomplete *SessionSearchIncomplete) sessionSearchSnapshot {
	snapshot := sessionSearchSnapshot{sessionSearchWitness: sessionSearchWitness{writers: map[Id]bool{}}}
	if !reader.stateLock.TryLock() {
		incomplete.HistoryUnavailable = true
		return snapshot
	}
	defer reader.stateLock.Unlock()
	log := reader.logs[scope.vault]
	if log == nil || !log.syncLock.TryLock() {
		incomplete.HistoryUnavailable = true
		return snapshot
	}
	defer log.syncLock.Unlock()
	snapshot.log, snapshot.revision = log, log.searchRevision
	if !log.complete {
		// An incomplete log cannot establish the vault's retention policy.
		incomplete.HistoryUnavailable = true
		return snapshot
	}
	entries := log.shownWithLock()
	if len(entries) > settings.SearchEntryCount {
		// Older entries may govern retention. A prefix or suffix alone cannot prove policy.
		incomplete.HistoryUnavailable = true
		incomplete.StoppedEarly = true
		return snapshot
	}
	runs := map[Id]*sessionSearchRun{}
	for index, entry := range entries {
		if ctx.Err() != nil {
			incomplete.StoppedEarly = true
			return snapshot
		}
		kind := entry.Kind()
		if kind == RecordKindRetention && entry.Body != nil && entry.Right == RecordEntryRightJudged {
			if len(snapshot.retention) >= settings.SearchRetentionEntryCount || *remaining < len(entry.Body) {
				incomplete.HistoryUnavailable = true
				incomplete.StoppedEarly = true
				return snapshot
			}
			*remaining -= len(entry.Body)
			policy := *entry
			policy.Body = bytes.Clone(entry.Body)
			snapshot.retention = append(snapshot.retention, &policy)
		}
		touches := kind == RecordKindToolCall && scope.files != nil
		if kind != RecordKindSessionEntry && kind != RecordKindSessionBlob && kind != RecordKindModelCall && kind != RecordKindContext && !touches {
			continue
		}
		header := entry.Header.Header
		runId, err := IdFromBytes(header.GetRunId())
		if err != nil || runId == (Id{}) || (filter.RunId != nil && runId != *filter.RunId) {
			continue
		}
		writer := recordIdOf(header.GetWriterSidecarId())
		allowed, known := snapshot.writers[writer]
		if !known {
			allowed = scope.writerAllowed(writer)
			snapshot.writers[writer] = allowed
		}
		if !allowed {
			continue
		}
		run := runs[runId]
		if run == nil {
			run = &sessionSearchRun{}
			runs[runId] = run
		}
		if touches {
			run.calls = append(run.calls, index)
			continue
		}
		run.entries = append(run.entries, index)
		if kind == RecordKindSessionEntry || kind == RecordKindSessionBlob {
			run.size = sessionRunSizeAdd(run.size, runId, open[runId], entry, sessionEntryByteCount(entry))
		}
	}
	for _, run := range runs {
		if run.size != nil && (filter.AgentId == nil || (run.size.AgentId != nil && *run.size.AgentId == *filter.AgentId)) {
			snapshot.runs = append(snapshot.runs, run)
		}
	}
	return snapshot
}

var (
	errSessionSearchSnapshot   = errors.New("local session history changed during search")
	errSessionSearchBodyBudget = errors.New("session search reached its held body budget")
)

// The searchable age applies to the signed push time, never the writer's message timestamp.
type sessionSearchRetention struct {
	now      time.Time
	day      time.Duration
	policies map[RecordClass]*RecordRetentionPolicy
}

// Applies the signed push time and ignores archived text.
func (self sessionSearchRetention) allows(entry *RecordReadEntry) bool {
	if entry.State == RecordEntryArchived {
		return false
	}
	policy := self.policies[entry.Kind().Class()]
	if policy == nil || policy.SearchableDays == 0 {
		return true
	}
	age := memberSearchAge(policy.SearchableDays, self.day)
	return entry.PushTimeMillis > 0 && self.now.Before(time.UnixMilli(entry.PushTimeMillis).Add(age))
}

// A borrow of the exact complete revision selected for this search. Keep
// both locks for the existing run read. In particular, noteErased can
// close an entry's blob under stateLock without acquiring syncLock.
type sessionSearchLease struct {
	reader *RecordReader
	log    *recordReadLog
}

// Takes the reader's state lock and the log's sync lock without waiting, while the log and its search revision are
// still the ones this witness saw; false otherwise.
func (self sessionSearchWitness) acquire(reader *RecordReader, vault Id) (sessionSearchLease, bool) {
	if !reader.stateLock.TryLock() {
		return sessionSearchLease{}, false
	}
	if reader.logs[vault] != self.log || self.log.searchRevision != self.revision || !self.log.syncLock.TryLock() {
		reader.stateLock.Unlock()
		return sessionSearchLease{}, false
	}
	lease := sessionSearchLease{reader: reader, log: self.log}
	if !self.log.complete {
		lease.release()
		return sessionSearchLease{}, false
	}
	return lease, true
}

// Unlocks what acquire took.
func (self sessionSearchLease) release() {
	self.log.syncLock.Unlock()
	self.reader.stateLock.Unlock()
}

// A present source that failed to read. Keep paths, bytes and backend
// messages out of the displayed error while preserving errors.Is locally.
type sessionSearchBodyError struct {
	cause error
}

// A fixed message, so no path or backend detail reaches a display.
func (self *sessionSearchBodyError) Error() string {
	return "session search could not read a held body"
}

// The read's cause, for errors.Is and errors.As.
func (self *sessionSearchBodyError) Unwrap() error {
	return self.cause
}

// Charge the same selected bytes before copying. A missing inline body
// remains absent. A streamed body must supply its exact advertised length.
func sessionSearchBody(entry *RecordReadEntry, remaining *int) ([]byte, error) {
	source := entry.BodyBlob
	if source == nil {
		if *remaining < len(entry.Body) {
			return nil, errSessionSearchBodyBudget
		}
		*remaining -= len(entry.Body)
		return bytes.Clone(entry.Body), nil
	}
	size := source.Size()
	if size < 0 {
		return nil, &sessionSearchBodyError{cause: errors.New("negative held body size")}
	}
	if int64(*remaining) < size {
		return nil, errSessionSearchBodyBudget
	}
	*remaining -= int(size)
	body := make([]byte, int(size))
	if size == 0 {
		return body, nil
	}
	n, err := source.ReadAt(body, 0)
	if n == len(body) && (err == nil || err == io.EOF) {
		return body, nil
	}
	clear(body)
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return nil, &sessionSearchBodyError{cause: err}
}

// Copy only this run's verified, searchable held bodies. No blob, wrapper,
// salt or copy list escapes the lease.
func (self sessionSearchSnapshot) readRun(ctx context.Context, reader *RecordReader, run *sessionSearchRun,
	retention sessionSearchRetention, remaining *int) ([]*RecordReadEntry, bool, error) {
	lease, ok := self.acquire(reader, self.log.logId)
	if !ok {
		return nil, false, errSessionSearchSnapshot
	}
	defer lease.release()
	entries := make([]*RecordReadEntry, 0, len(run.entries))
	missing := false
	for _, index := range run.entries {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		entry := lease.log.shownWithLock()[index]
		if entry.State == RecordEntryForked || entry.State == RecordEntryLost {
			missing = true
			continue
		}
		copied := &RecordReadEntry{
			EntryId: entry.EntryId, Header: entry.Header, State: entry.State,
			Flagged: entry.Flagged, BodyInvalid: entry.BodyInvalid, Right: entry.Right, VouchedBy: entry.VouchedBy,
		}
		if entry.State.worded() && !entry.BodyInvalid && !entry.BodyGeneric &&
			entry.Kind() != RecordKindModelCall && retention.allows(entry) {
			body, err := sessionSearchBody(entry, remaining)
			if err != nil {
				return nil, false, err
			}
			copied.Body = body
		}
		entries = append(entries, copied)
	}
	return entries, missing, nil
}

// Before publication, reject stale results and any change to the admission of a writer used by the scan.
func (self sessionSearchWitness) valid(reader *RecordReader, scope sessionSearchScope) bool {
	if self.log == nil {
		return true
	}
	for writer, allowed := range self.writers {
		if allowed && !scope.writerAllowed(writer) {
			return false
		}
	}
	lease, ok := self.acquire(reader, scope.vault)
	if !ok {
		return false
	}
	lease.release()
	return true
}

// A match sink that stops normalization when its search deadline expires.
type sessionSearchMatcher struct {
	ctx context.Context
	*searchNeedleSink
}

// Receives one normalized field chunk while the search is live.
func (self sessionSearchMatcher) Write(text []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.searchNeedleSink.Write(text)
}

// Uses the common normalizer and query grammar. Phrases stay within contiguous held text.
func sessionSearchMatch(ctx context.Context, view *SessionRunView, normalizer *indexNormalizer, query *SearchQuery) (matched, seenText, partial bool, err error) {
	return sessionSearchMatchFiles(ctx, view, normalizer, query, nil, nil)
}

// The links of the files that a run's calls touched. A call that does not read names none.
func sessionSearchTouched(calls []*RecordReadEntry) []*protocol.FileLink {
	links := []*protocol.FileLink{}
	for _, call := range calls {
		body := &protocol.ToolCallBody{}
		if call.State == RecordEntryLive && !call.Flagged && len(call.Body) != 0 && proto.Unmarshal(call.Body, body) == nil {
			links = append(links, body.GetLinks()...)
		}
	}
	return links
}

// The same verified, retained and held items supply both text and
// folder-relative links. Unavailable parts never contribute names.
func sessionSearchMatchFiles(ctx context.Context, view *SessionRunView, normalizer *indexNormalizer, query *SearchQuery, files sessionSearchFileMatcher,
	touched []*protocol.FileLink) (matched, seenText, partial bool, err error) {
	sink := sessionSearchMatcher{ctx: ctx, searchNeedleSink: searchNewNeedleSink(query)}
	// what was erased or expired is no gap: there is nothing left that a search could find
	partial = view.unread
	readItems := map[Id]bool{}
	for _, node := range view.Nodes {
		if err := ctx.Err(); err != nil {
			return false, false, false, err
		}
		if node.wordsGone() {
			continue
		}
		item, held := view.itemOf(node)
		if !held || node.Invalid != nil || item.Invalid != nil {
			partial = true
			continue
		}
		if readItems[item.EntryId] {
			continue
		}
		readItems[item.EntryId] = true
		body := item.Body
		text := body.GetItem()
		if len(body.GetParts()) > 0 {
			restored, err := SessionItemRestore(text, body.GetParts(), item.PartBytes)
			if err != nil {
				partial = true
				continue
			}
			text = restored
		}
		var unheldParts []string
		for _, part := range body.GetParts() {
			pointer := part.GetPointer()
			if _, held := item.PartBytes[pointer]; !held {
				unheldParts = append(unheldParts, pointer)
			}
		}
		segments, incomplete := sessionSearchText(item.Source, SessionNodeType(body.GetType()), text, unheldParts)
		partial = partial || incomplete
		if files != nil && !incomplete && len(unheldParts) == 0 && item.Source == RecordSourceObserved && len(segments) > 0 {
			for _, link := range body.GetLinks() {
				if path := files.add(ctx, link); path != "" {
					segments = append(segments, path)
				}
			}
		}
		for _, segment := range segments {
			if segment == "" {
				continue
			}
			seenText = true
			sink.tail = sink.tail[:0]
			if err := normalizer.writeField(sink, indexTextField{number: indexFieldBody, text: strings.NewReader(segment)}); err != nil {
				return false, false, false, err
			}
		}
	}
	for _, link := range touched {
		path := files.add(ctx, link)
		if path == "" {
			continue
		}
		sink.tail = sink.tail[:0]
		if err := normalizer.writeField(sink, indexTextField{number: indexFieldBody, text: strings.NewReader(path)}); err != nil {
			return false, false, false, err
		}
	}
	state, err := searchJudge(query, func(term *SearchTerm) (searchTermResult, error) {
		if term.Field != 0 || term.FieldName != "" {
			return searchTermAbsent, nil
		}
		if sink.counts[term.needle()] > 0 {
			return searchTermHolds, nil
		}
		if partial {
			return searchTermUnknown, nil
		}
		return searchTermAbsent, nil
	})
	// An unread part could contain an excluded term, even when every positive term matches.
	return state == searchMatchConfirmed && (!partial || len(query.Excluded) == 0), seenText, partial, err
}

// Reads the prompt, answer or summary as held text segments, with any gap marked incomplete.
func sessionSearchText(source RecordSource, kind SessionNodeType, item []byte, unheldParts []string) ([]string, bool) {
	if source == RecordSourceHook {
		return sessionSearchGatewayText(item)
	}
	if source != RecordSourceObserved {
		return nil, true
	}
	switch kind {
	case SessionNodeMessage, SessionNodeCompaction, SessionNodeBranchSummary:
	default:
		return nil, false
	}
	entry, err := sessionHarnessEntryOf(item)
	if err != nil || SessionNodeTypeOfPi(entry.Type()) != kind {
		return nil, true
	}
	switch entry.Type() {
	case HarnessPiEntryMessage:
		message := entry.Message()
		if message == nil {
			return nil, true
		}
		switch message.Role() {
		case HarnessPiRoleUser, HarnessPiRoleAssistant:
			return sessionSearchPiMessageText(message, unheldParts)
		case HarnessPiRoleCompactionSummary, HarnessPiRoleBranchSummary:
			text, err := sessionSearchJsonString(message.Field("summary"))
			return []string{text}, len(unheldParts) != 0 || err != nil
		case HarnessPiRoleSystem, HarnessPiRoleToolResult, HarnessPiRoleBashExecution, HarnessPiRoleCustom:
			return nil, false
		default:
			return nil, true
		}
	case HarnessPiEntryCompaction, HarnessPiEntryBranchSummary:
		text, err := sessionSearchJsonString(entry.Field("summary"))
		return []string{text}, len(unheldParts) != 0 || err != nil
	}
	return nil, true
}

// Reads Pi's string or blocks. Unavailable part pointers and malformed blocks separate the text held on either side.
func sessionSearchPiMessageText(message *HarnessPiMessage, unheldParts []string) ([]string, bool) {
	raw := bytes.TrimSpace(message.Field("content"))
	incomplete := len(unheldParts) != 0
	if len(raw) == 0 || raw[0] != '[' {
		text, err := sessionSearchJsonString(raw)
		return []string{text}, incomplete || err != nil
	}
	var blocks []json.RawMessage
	if json.Unmarshal(raw, &blocks) != nil {
		return nil, true
	}
	unheldBlocks := map[int]bool{}
	for _, pointer := range unheldParts {
		tokens, err := sessionPointerTokens(pointer)
		if err != nil || len(tokens) < 3 || tokens[0] != "message" || tokens[1] != "content" {
			continue
		}
		if index, ok := sessionPointerIndex(tokens[2]); ok {
			unheldBlocks[index] = true
		}
	}

	var segments []string
	var text strings.Builder
	endSegment := func() {
		if text.Len() != 0 {
			segments = append(segments, text.String())
			text.Reset()
		}
	}
	for index, rawBlock := range blocks {
		if unheldBlocks[index] {
			endSegment()
		}
		var block *HarnessPiBlock
		if json.Unmarshal(rawBlock, &block) != nil || block == nil {
			incomplete = true
			endSegment()
			continue
		}
		switch block.Type() {
		case HarnessPiBlockText:
			part, err := sessionSearchJsonString(block.object.get("text"))
			if err != nil {
				incomplete = true
				endSegment()
				continue
			}
			text.WriteString(part)
		case HarnessPiBlockThinking, HarnessPiBlockImage, HarnessPiBlockToolCall:
		default:
			incomplete = true
			endSegment()
		}
		if unheldBlocks[index] {
			endSegment()
		}
	}
	endSegment()
	return segments, incomplete
}

// Accepts a JSON string including the empty value. Null and part-reference objects are incomplete.
func sessionSearchJsonString(raw json.RawMessage) (string, error) {
	var text *string
	if err := json.Unmarshal(raw, &text); err != nil || text == nil {
		return "", ErrSessionNodeInvalid
	}
	return *text, nil
}

// Reads Messages blocks and Responses or Chat content. A Chat assistant's refusal is its own text segment.
func sessionSearchGatewayText(item []byte) ([]string, bool) {
	object, err := sessionGatewayObjectOf(item)
	if err != nil {
		return nil, true
	}
	rawKind, hasKind := object[sessionItemType]
	kind, validKind := rawKind.(string)
	if hasKind && !validKind {
		return nil, true
	}
	if kind != "" && kind != sessionResponsesTypeMessage {
		return nil, false
	}
	block, wrapped := object[sessionMessagesBlock]
	role, _ := object[sessionItemRole].(string)
	switch role {
	case sessionRoleUser, sessionRoleAssistant:
	case sessionChatRoleSystem, sessionChatRoleDeveloper, "tool", "function":
		return nil, false
	default:
		if kind == sessionResponsesTypeMessage || wrapped {
			return nil, true
		}
		// Chat messages have no type. The system envelopes for all three fronts have none of these members.
		for _, member := range []string{sessionItemRole, sessionItemContent, sessionChatToolCalls, "function_call", "reasoning_content", "refusal"} {
			if _, present := object[member]; present {
				return nil, true
			}
		}
		return nil, false
	}
	if wrapped {
		return sessionSearchGatewayBlocks([]any{block})
	}
	chatAssistant := kind == "" && role == sessionRoleAssistant
	var refusal any
	if chatAssistant {
		refusal = object["refusal"]
	}
	refusalText, hasRefusalText := refusal.(string)
	var segments []string
	incomplete := false
	switch content := object[sessionItemContent].(type) {
	case string:
		segments = []string{content}
	case []any:
		segments, incomplete = sessionSearchGatewayBlocks(content)
	case nil:
		incomplete = true
		if chatAssistant {
			calls, _ := sessionGatewayObjects(object[sessionChatToolCalls], sessionChatToolCalls)
			legacyCall, _ := object["function_call"].(map[string]any)
			reasoning, _ := object["reasoning_content"].(string)
			incomplete = len(calls) == 0 && len(legacyCall) == 0 && reasoning == "" && !hasRefusalText
		}
	default:
		incomplete = true
	}
	if hasRefusalText {
		return append(segments, refusalText), incomplete
	}
	return segments, incomplete || refusal != nil
}

// Keeps valid gateway text even when another block is malformed. Responses uses the refusal field for refusal text.
func sessionSearchGatewayBlocks(blocks []any) ([]string, bool) {
	var segments []string
	incomplete := false
	for _, value := range blocks {
		block, _ := value.(map[string]any)
		kind, _ := block[sessionItemType].(string)
		if kind == "" {
			incomplete = true
			continue
		}
		field := sessionMessagesText
		switch kind {
		case sessionMessagesText, "input_text", "output_text":
		case "refusal":
			field = "refusal"
		default:
			continue
		}
		text, ok := block[field].(string)
		if ok {
			segments = append(segments, text)
		} else {
			incomplete = true
		}
	}
	return segments, incomplete
}

// Checks that the current network and identity still own this record.
func (self *Sidecar) sessionSearchDeviceMatches(network *Id, device Id) bool {
	current := self.knownNetworkId()
	identity := self.Identity()
	return network != nil && current != nil && *current == *network && identity != nil && identity.SidecarId == device
}
