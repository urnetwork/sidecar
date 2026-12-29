//go:build !ios_extension

// A repo-scoped fallback pages only effective files and signed entries already verified on this device.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Saturates large signed lifetimes without wrapping an age to zero.
func memberSearchAge(days uint32, day time.Duration) time.Duration {
	if day <= 0 || days == 0 {
		return 0
	}
	if int64(days) > int64(math.MaxInt64)/int64(day) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(days) * day
}

// The kinds whose documents may come from the local signed record reader.
func memberSearchRecordKind(kind protocol.RepoKind) bool {
	return EvsRepoKindRecordClass(kind)
}

// The repo's row and held K_ref where this device may read its documents from what it holds itself; a nil key where it
// may not, and errSearchSyncReceipt where only a receipt of the search itself would let it.
func (self *memberSearchSource) scanAccess(state *ConfigState, repo Id) (*protocol.AclRepo, *EvsRefKey, error) {
	acl, err := state.Acl()
	if err != nil {
		return nil, nil, err
	}
	row := acl.Repo(repo)
	rights := acl.EvsAccess(AclSidecarSubject(self.record.writer.sidecarId), repo, AclTokenAudienceEvs, self.host.running.clock.Now()).Rights
	if row == nil || !rights.Has(AclEvsRead) || indexRepoExcluded(row.Kind) {
		return nil, nil, nil
	}
	if aclRepoKindOwnerBound(row.Kind) && !rights.Has(AclEvsWrite) {
		return nil, nil, errSearchSyncReceipt
	}
	key, err := self.refKey(repo)
	return row, key, err
}

// Opens the verified scope again after resolution. Receipt-gated data needs evidence covering this search itself.
func (self *memberSearchSource) scan(ctx context.Context, repo, ref Id) (*SearchScanView, error) {
	state := self.state()
	if state == nil {
		return nil, ErrSidecarSearchUnavailable
	}
	row, key, err := self.scanAccess(state, repo)
	if err != nil || key == nil {
		return nil, err
	}
	// a mailbox is of a record class too (EvsRepoKindRecordClass), and keeps its messages in no writer's stream
	if row.Kind == protocol.RepoKind_REPO_KIND_MAILBOX || AclRepoIsInbox(row) {
		return self.mailScan(ctx, repo, ref, key)
	}
	if memberSearchRecordKind(row.Kind) {
		return self.recordScan(ctx, repo, ref, row.Kind, key)
	}
	if row.Kind != protocol.RepoKind_REPO_KIND_GENERAL {
		return nil, nil
	}
	pins := self.evs.pins
	pin, found, err := pins.Pin(repo, ref)
	if err != nil || !found {
		return nil, err
	}
	var rows []*SearchScanDocument
	ruleSet := len(row.GetPrefixRules()) > 0
	func() {
		pins.stateLock.Lock()
		defer pins.stateLock.Unlock()
		held := pins.repoIdRepos[repo]
		if held == nil {
			return
		}
		for _, row := range held.reads {
			if indexExcluded(indexPlace{repoKind: protocol.RepoKind_REPO_KIND_GENERAL, path: row.Path}) {
				continue
			}
			observed := row.search
			if row.RefId != ref || observed == nil || observed.Head != pin.Version || observed.Chain != pin.Chain || (ruleSet && !bytes.Equal(observed.AuthChain, state.Pin().GetChain())) {
				continue
			}
			if observed.Signer == (Id{}) || observed.Version == 0 || observed.TimeMs <= 0 {
				continue
			}
			rows = append(rows, &SearchScanDocument{RefId: ref, Kind: IndexDocFile, Name: []byte(row.Path), Version: observed.Version, TimeMs: observed.TimeMs, Signer: observed.Signer,
				Tainted: observed.Tainted, Outside: observed.Outside, Display: &SearchScanDisplay{}})
		}
	}()
	if len(rows) == 0 {
		return nil, nil
	}
	slices.SortFunc(rows, func(a, b *SearchScanDocument) int { return bytes.Compare(a.Name, b.Name) })
	valid := func() bool {
		current, found, err := pins.Pin(repo, ref)
		return err == nil && found && current.Version == pin.Version && current.Chain == pin.Chain
	}
	return &SearchScanView{Source: &memberFileSearchScan{repoId: repo, documents: rows, text: self.text(repo, ref)}, RefKey: key, valid: valid}, nil
}

// The log as its last sync left it, its view revision and how many entries it shows, nil where this device has not read
// it whole. A search's context carries its wait, so a sync that is reading the log is waited out for what is left of it.
// Past that, or where ctx carries no wait, a log that a sync reads is nil too, and the search reports it as a gap: what
// that sync finds is missing from it (search_sync_wait.go; QD-1721). A body fetch leaves the log whole, so it is taken as
// it stands.
func (self *memberSearchSource) wholeLog(ctx context.Context, repo Id) (whole *recordReadLog, revision uint64, length int) {
	reader := self.record.Reader()
	take := func(log *recordReadLog) {
		if log != nil && log.complete {
			whole, revision, length = log, log.viewRevision, len(log.shownWithLock())
		}
	}
	if wait := searchSyncWaitOf(ctx); wait != nil && reader.viewSynced(ctx, repo, wait.bound, take) == nil {
		return whole, revision, length
	}
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	if log := reader.logs[repo]; log != nil && !log.syncing {
		take(log)
	}
	return whole, revision, length
}

// A verified reader supplies the per-class searchable lifetime and the current liveness of each stream's
// documents. A card requires every contributing copy to stand under its own class's policy.
func (self *memberSearchSource) recordIndexRows(ctx context.Context, repo *SearchScopeRepo) (func(*indexRow) bool, func() bool) {
	history := self.host.running.historyView(self.record, repo.RepoId, repo.Kind)
	if history.localOnly() {
		return nil, nil
	}
	reader := self.record.Reader()
	log, revision, length := self.wholeLog(ctx, repo.RepoId)
	if log == nil {
		return nil, nil
	}
	// a sync that changes nothing these rows read, as one that reads new entries, leaves the revision, and ends nothing
	// (record_reader.go's search row)
	var unreadable atomic.Bool
	valid := func() bool {
		if !history.valid() {
			return false
		}
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		return !unreadable.Load() && log.viewRevision == revision
	}
	type name struct {
		ref  Id
		path string
	}
	// A listing, status request or query without a candidate never walks the log or opens a body.
	membership := sync.OnceValue(func() map[name]RecordKind {
		now := self.host.running.clock.Now()
		retention := self.record.Retention()
		// The page can first need a row after the open request ends.
		// This local predicate receives no page context.
		policy, err := retention.observer().readGoverning(context.Background(), repo.RepoId)
		if err != nil {
			// A failed lazy read invalidates this view, even when the
			// underlying log revision has not changed.
			unreadable.Store(true)
			return nil
		}
		cardSources := indexRunCardSources(repo.Kind)
		members := map[name]RecordKind{}
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		if log.viewRevision != revision {
			return members
		}
		for _, entry := range log.shownWithLock()[:length] {
			if entry == nil || entry.Header == nil {
				continue
			}
			kind := entry.Kind()
			run, err := IdFromBytes(entry.Header.Header.GetRunId())
			card := err == nil && run != (Id{}) && slices.Contains(cardSources, kind)
			counts := indexRecordIndexesEntry(repo.Kind, kind)
			if !card && !counts {
				continue
			}
			for _, copy := range entry.Copies {
				ref := log.streamRefIds[copy.StreamSidecarId]
				// a row carries no mark: what is unchecked is found by the scan, which says so
				live := entry.State == RecordEntryLive && !entry.BodyInvalid && !entry.BodyGeneric && entry.Right != RecordEntryRightUnchecked &&
					memberSearchCopyVisible(now, retention.settings.Day, policy[kind.Class()], copy)
				if counts && live {
					members[name{ref: ref, path: copy.Path}] = kind
				}
				if card {
					key := name{ref: ref, path: string(indexRunCardName(run))}
					previous, seen := members[key]
					if !live || seen && previous == 0 {
						members[key] = 0
					} else {
						members[key] = RecordKindRun
					}
				}
			}
		}
		return members
	})
	return func(row *indexRow) bool {
		if !history.valid() {
			return false
		}
		ref, err := IdFromBytes(row.refId)
		if err != nil {
			return false
		}
		if repo.Kind == protocol.RepoKind_REPO_KIND_VAULT && row.fields[indexFieldFirstRegistered] == "turn" {
			run := row.fields[indexFieldFirstRegistered+4]
			prefix := "turn/" + run + "/"
			return len(run) == 2*len(Id{}) && strings.HasPrefix(row.locator, prefix) && len(row.locator) == len(prefix)+2*len(Id{}) &&
				membership()[name{ref: ref, path: "run/" + run}] == RecordKindRun
		}
		kind, ok := membership()[name{ref: ref, path: row.locator}]
		return ok && kind != 0 && kind.String() == row.fields[indexFieldFirstRegistered]
	}, valid
}

// A verified copy's push time is the signed time to which its class's policy applies.
func memberSearchCopyVisible(now time.Time, day time.Duration, policy *RecordRetentionPolicy, copy *RecordEntryCopy) bool {
	return copy != nil && copy.TimeMillis > 0 &&
		(policy == nil || uint64(copy.TimeMillis/1000) >= searchSearchableSinceSeconds(now.UnixMilli(), memberSearchAge(policy.SearchableDays, day)))
}

// A bounded snapshot of names, each with the text of its version where this device still holds it; pin changes
// invalidate every page that retained it.
type memberFileSearchScan struct {
	repoId    Id
	documents []*SearchScanDocument
	// What this device's own reads showed; nil where it keeps no text of the repo.
	text SearchTextSource
}

// The document as the scan matches it: its text where the device holds that very version, else its name alone (§11.14's
// off row).
func (self *memberFileSearchScan) document(ctx context.Context, named *SearchScanDocument) (*SearchScanDocument, error) {
	if self.text == nil {
		return named, nil
	}
	documents, held, err := self.text.SearchDocuments(ctx, &SearchTextRequest{RepoId: self.repoId, RefId: named.RefId, Kind: named.Kind, Name: named.Name, Version: named.Version})
	if err != nil || !held || len(documents) == 0 {
		return named, err
	}
	read := *named
	read.Documents, read.Display = documents, nil
	return &read, nil
}

// Visits held files in their stable order until the requested page fills. A text is taken out only as its file is
// visited.
func (self *memberFileSearchScan) SearchScan(ctx context.Context, after uint64, visit func(uint64, *SearchScanDocument) (bool, error)) error {
	for i := after; i < uint64(len(self.documents)); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		document, err := self.document(ctx, self.documents[i])
		if err != nil {
			return err
		}
		more, err := visit(i+1, document)
		if err != nil || !more {
			return err
		}
	}
	return nil
}

// The record scan retains the local reader's positions and revisions. Plaintext is cloned one entry at a time.
type memberRecordSearchScan struct {
	history     *memberHistoryView
	record      *SidecarRecord
	log         *recordReadLog
	writer, ref Id
	kind        protocol.RepoKind
	revision    uint64
	length      int
	now         time.Time
	policy      map[RecordClass]*RecordRetentionPolicy
	// Only positions are held for the scan. A single run's signed source bodies are folded on demand.
	cards []memberScanCard
	epoch uint64
	day   time.Duration
}

// One run's entries in this stream, in record-reader insertion order.
type memberScanCard struct {
	run       Id
	positions []int
}

// Captures the reader revision and its stream positions before opening any result page, on the log as its last sync
// left it: a sync or a body fetch reading the log is waited out, so a log read halfway is never taken for one unread
// (record_reader.go's search row; QD-1718), and ctx's end ends the wait with its error.
func (self *memberSearchSource) recordScan(ctx context.Context, repo, ref Id, kind protocol.RepoKind, key *EvsRefKey) (*SearchScanView, error) {
	reader := self.record.Reader()
	scan, err := self.recordScanOf(ctx, repo, ref, kind, key, func(take func(log *recordReadLog, length int)) error {
		return reader.viewSynced(ctx, repo, nil, func(log *recordReadLog) {
			if log != nil {
				take(log, len(log.shownWithLock()))
			}
		})
	})
	if err != nil || scan == nil {
		return nil, err
	}
	return &SearchScanView{Source: scan, RefKey: key, valid: scan.valid}, nil
}

// The scan of a stream of the log as view shows it, over its first length entries, nil where this device has not read the
// log whole.
func (self *memberSearchSource) recordScanOf(ctx context.Context, repo, ref Id, kind protocol.RepoKind, key *EvsRefKey, view func(take func(log *recordReadLog, length int)) error) (*memberRecordSearchScan, error) {
	record := self.record
	retention := record.Retention()
	history := self.host.running.historyView(record, repo, kind)
	if !history.valid() {
		return nil, nil
	}
	scan := &memberRecordSearchScan{record: record, ref: ref, kind: kind, day: retention.settings.Day, history: history}
	err := view(func(log *recordReadLog, length int) {
		if !log.complete {
			return
		}
		for writer, held := range log.streamRefIds {
			if ref == held {
				verified, err := EvsRefId(key, RecordStreamRefName(writer))
				if err == nil && verified == ref {
					scan.log, scan.writer, scan.revision, scan.length = log, writer, log.viewRevision, length
					if indexRunCardLog(kind) {
						scan.collectCardsWithLock()
					}
				}
				break
			}
		}
	})
	if err != nil {
		return nil, err
	}
	if scan.log == nil {
		return nil, nil
	}
	scan.now = self.host.running.clock.Now()
	if len(scan.cards) != 0 {
		index, err := EvsRefId(key, EvsIndexRefName)
		if err != nil {
			return nil, nil
		}
		snap, err := self.syncer.Snapshot(repo, index)
		switch {
		case err == nil:
			scan.epoch = snap.manifest.IndexEpoch
			snap.Release()
		case errors.Is(err, ErrSidecarStoreAbsent), errors.Is(err, ErrSearchSyncUnfollowed):
			// With no index of the log there is no epoch, so a card's version is its stream version alone, after an
			// erasure as before it. That shows nothing an erasure took: a run with an erased source makes no card, and a
			// card an erasure names stays masked, since a version too low only hides it (searchEngineScan.page).
		default:
			scan.cards = nil
		}
	}
	scan.policy, err = retention.observer().readGoverning(ctx, repo)
	if err != nil {
		return nil, err
	}
	return scan, nil
}

// A changed read or erasure invalidates every page of this scan; a sync that changes nothing the scan reads, held
// incomplete as it runs, does not, and neither do new entries, which the scan goes without (record_reader.go's search row).
func (self *memberRecordSearchScan) valid() bool {
	if !self.history.valid() {
		return false
	}
	reader := self.record.Reader()
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	return self.log.viewRevision == self.revision
}

// Collects the positions of each run's sources on this stream, without retaining another copy of their bodies.
func (self *memberRecordSearchScan) collectCardsWithLock() {
	sources := indexRunCardSources(self.kind)
	runs := map[Id]int{}
	for i, entry := range self.log.shownWithLock()[:self.length] {
		if entry == nil || entry.Header == nil || !slices.Contains(sources, entry.Kind()) {
			continue
		}
		run, err := IdFromBytes(entry.Header.Header.GetRunId())
		if err != nil || run == (Id{}) || !slices.ContainsFunc(entry.Copies, func(c *RecordEntryCopy) bool { return c.StreamSidecarId == self.writer }) {
			continue
		}
		pos, ok := runs[run]
		if !ok {
			pos = len(self.cards)
			runs[run] = pos
			self.cards = append(self.cards, memberScanCard{run: run})
		}
		self.cards[pos].positions = append(self.cards[pos].positions, i)
	}
}

// Folds the same stream and log kind as its companion writer, from the verified held reader only.
func (self *memberRecordSearchScan) card(card *memberScanCard) (*SearchScanDocument, error) {
	reader := self.record.Reader()
	reader.stateLock.Lock()
	if self.log.viewRevision != self.revision {
		reader.stateLock.Unlock()
		return nil, ErrSearchCursorExpired
	}
	var entries []*indexRecordEntry
	var latest int64
	var tainted bool
	for _, pos := range card.positions {
		entry := self.log.shownWithLock()[pos]
		if !entry.State.worded() || entry.BodyInvalid || entry.BodyGeneric {
			reader.stateLock.Unlock()
			return nil, nil
		}
		for _, c := range entry.Copies {
			if c.StreamSidecarId != self.writer {
				continue
			}
			if self.expired(entry, c) {
				reader.stateLock.Unlock()
				return nil, nil
			}
			entries = append(entries, &indexRecordEntry{entryId: entry.EntryId, header: entry.Header.Header, path: c.Path, version: c.Version, body: bytes.Clone(entry.Body)})
			latest = max(latest, c.TimeMillis)
			tainted = tainted || entry.Flagged || entry.Right == RecordEntryRightUnchecked
		}
	}
	reader.stateLock.Unlock()
	for _, entry := range entries {
		body, err := self.history.body(entry.kind(), entry.body)
		if err != nil {
			return nil, err
		}
		entry.body = body
	}
	args := &indexRunCardArgs{logKind: self.kind, entries: entries, runId: card.run, epoch: self.epoch,
		erasedAtEpoch: func(*indexRecordEntry) bool { return false }, settings: DefaultIndexRecordSettings(), format: DefaultIndexFormatSettings()}
	doc, _, err := searchRunCardOf(args)
	if errors.Is(err, errIndexCardVersionSpace) || doc == nil && err == nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	turns, err := indexTurnDocuments(args, doc)
	if err != nil {
		return nil, err
	}
	scanned := func(doc *IndexDocument) *SearchScanDocument {
		return &SearchScanDocument{RefId: self.ref, Kind: doc.Kind, Name: doc.Name, Version: doc.Version, TimeMs: latest, Signer: self.writer, Tainted: tainted || doc.Tainted, Documents: []*IndexDocument{doc}}
	}
	run := scanned(doc)
	for _, turn := range turns {
		// a turn is a document of its own name, which its hits and an erasure's masks go by
		run.Folded = append(run.Folded, scanned(turn))
	}
	return run, nil
}

// Reads only the next page of verified entries and run cards from the held reader.
func (self *memberRecordSearchScan) SearchScan(ctx context.Context, after uint64, visit func(uint64, *SearchScanDocument) (bool, error)) error {
	for i := after; i < uint64(self.length+len(self.cards)); i++ {
		if !self.history.valid() {
			return ErrSearchCursorExpired
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if i >= uint64(self.length) {
			doc, err := self.card(&self.cards[i-uint64(self.length)])
			if err != nil {
				return err
			}
			if !self.valid() {
				return ErrSearchCursorExpired
			}
			more, err := visit(i+1, doc)
			if err != nil || !more {
				return err
			}
			continue
		}
		doc, err := self.entryAt(int(i))
		if err != nil {
			return err
		}
		if !self.valid() {
			return ErrSearchCursorExpired
		}
		more, err := visit(i+1, doc)
		if err != nil || !more {
			return err
		}
	}
	return nil
}

// The document of the entry at position, nil for one the log's index would not hold.
func (self *memberRecordSearchScan) entryAt(position int) (*SearchScanDocument, error) {
	reader := self.record.Reader()
	reader.stateLock.Lock()
	if self.log.viewRevision != self.revision {
		reader.stateLock.Unlock()
		return nil, ErrSearchCursorExpired
	}
	entry := self.log.shownWithLock()[position]
	var copied *RecordReadEntry
	if entry != nil && entry.State.worded() && entry.Header != nil && !entry.BodyInvalid && !entry.BodyGeneric && indexRecordIndexesEntry(self.kind, entry.Kind()) {
		copied = entry.clone()
	}
	reader.stateLock.Unlock()
	return self.document(copied)
}

// Uses the index's registry and the signed stream copy's version, signer and commit time.
func (self *memberRecordSearchScan) document(entry *RecordReadEntry) (*SearchScanDocument, error) {
	if entry == nil {
		return nil, nil
	}
	var newest *RecordEntryCopy
	for _, copy := range entry.Copies {
		if copy.StreamSidecarId == self.writer && (newest == nil || newest.Version < copy.Version) {
			newest = copy
		}
	}
	if newest == nil || newest.Path == "" || newest.Version == 0 || newest.TimeMillis <= 0 {
		return nil, nil
	}
	if self.expired(entry, newest) {
		return nil, nil
	}
	signer, err := IdFromBytes(entry.Header.Header.GetWriterSidecarId())
	if err != nil || signer == (Id{}) {
		return nil, nil
	}
	body, err := self.history.body(entry.Kind(), entry.Body)
	if err != nil {
		return nil, err
	}
	raw := &indexRecordEntry{entryId: entry.EntryId, header: entry.Header.Header, path: newest.Path, version: newest.Version, body: body}
	d, err := indexRecordEntryDocument(raw, nil, DefaultIndexRecordSettings())
	if err != nil {
		return nil, err
	}
	return &SearchScanDocument{RefId: self.ref, Kind: d.Kind, Name: d.Name, Version: d.Version, TimeMs: newest.TimeMillis, Signer: signer, Tainted: entry.Flagged || entry.Right == RecordEntryRightUnchecked, Documents: []*IndexDocument{d}}, nil
}

// A card and a standalone entry use the same signed retention clock for each underlying copy.
func (self *memberRecordSearchScan) expired(entry *RecordReadEntry, copy *RecordEntryCopy) bool {
	return !memberSearchCopyVisible(self.now, self.day, self.policy[entry.Kind().Class()], copy)
}

// Installs the repo's own versionless index writer beside the ordinary content commit on supported hosts, whose record
// pushes its streams' index files from then on (record_index.go), and the rewriter of what a DROP takes out of those
// files (evs_index_drop.go).
func (self *Sidecar) BindSearchWrites(evs *EvsClient) error {
	if evs == nil || evs.args == nil || evs.args.Identity == nil {
		return ErrSidecarSearchUnavailable
	}
	format := DefaultIndexFormatSettings()
	store := func(repo *EvsRepo, name []byte) indexRefStore { return newIndexEvsStore(repo, name, false) }
	isAdmin := func(repo Id) func(*indexFileVersion) bool { judge, _ := evs.Repo(repo).indexAdmins(); return judge }
	writer, err := newIndexWriter(&indexWriterArgs{client: evs, settings: format, clock: self.clock, log: self.log,
		store:     store,
		isAdmin:   isAdmin,
		mayMerge:  self.mayMergeIndexes,
		committed: self.searchOf().local.commit,
	})
	if err != nil {
		return err
	}
	rewriter, err := newIndexDropRewriter(&indexDropRewriterArgs{client: evs, format: format, log: self.log, store: store, isAdmin: isAdmin,
		holdsIndex: func(ctx context.Context, repoId Id, _ []byte) bool { return self.holdsSearchIndex(ctx, evs, repoId) },
	})
	if err != nil {
		return err
	}
	writer.Install()
	rewriter.Install()
	evs.searchNames.Store(true)
	self.searchOf().writes.Store(true)
	return nil
}
