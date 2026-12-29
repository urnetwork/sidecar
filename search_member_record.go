//go:build !ios_extension

// What a member's search reads of a record log beside the log's index (§11.14's coverage and confirm rows; §16.10's
// phase 1 and coverage rows; SEARCH-M10-25; FI-18), from this device's own verified copy of the log (record_reader.go):
//
//	tail  the entries, cards and turns a stream gained past the version its index covers, as the search's local layer.
//	      The stream's writer pushes its index files at most every CardInterval (record_index.go), and until then a
//	      search finds the new ones here. A run that went on past the index gives its card and turns again, which
//	      supersede the index's
//	text  a hit's own documents, which confirm it, as §11.14 asks of a host that holds the text
//
// Neither fetches (I-19), and both hold to the scan's rules (search_member_scan.go): nothing of an erased, expired or
// unreadable entry, and an owner-bound log whose read needs a receipt gives neither. The search's own validity ends
// with the log's revision, and what they read with it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The stream as a search may read it from this device's copy, nil where it may not or where the copy is not whole. It
// waits no longer for a sync than the search's own wait (search_sync_wait.go).
func (self *memberSearchSource) heldStream(ctx context.Context, repo, ref Id) (*memberRecordSearchScan, error) {
	state := self.state()
	if state == nil {
		return nil, ErrSidecarSearchUnavailable
	}
	row, key, err := self.scanAccess(state, repo)
	if errors.Is(err, errSearchSyncReceipt) {
		return nil, nil
	}
	if err != nil || key == nil || !memberSearchRecordKind(row.Kind) {
		return nil, err
	}
	return self.heldScan(ctx, repo, ref, row.Kind, key)
}

// The scan of a stream over what the log's last sync left. A sync that reads on in the log before the scan opens may have
// read a part of a push by then, and none of its erasures, so what it adds is left out as it is once the scan is open.
func (self *memberSearchSource) heldScan(ctx context.Context, repo, ref Id, kind protocol.RepoKind, key *EvsRefKey) (*memberRecordSearchScan, error) {
	log, revision, length := self.wholeLog(ctx, repo)
	if log == nil {
		return nil, nil
	}
	reader := self.record.Reader()
	return self.recordScanOf(ctx, repo, ref, kind, key, func(take func(log *recordReadLog, length int)) error {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		if log.complete && log.viewRevision == revision {
			take(log, length)
		}
		return nil
	})
}

// See SearchEngineArgs.Tail.
func (self *memberSearchSource) tail(ctx context.Context, repo Id, ref Id, indexedThrough uint64) (*SearchLocalLayer, error) {
	stream, err := self.heldStream(ctx, repo, ref)
	if err != nil || stream == nil {
		return nil, err
	}
	repoKey := self.host.running.GkmHeldKey(repo, 1)
	if repoKey == nil {
		return nil, nil
	}
	refKey, err := indexRefKey(repoKey)
	if err != nil {
		return nil, err
	}
	layer, err := NewSearchLocalLayer(&SearchLocalLayerArgs{RepoId: repo, RefId: self.indexId(repo, ref), Companion: true, RefKey: refKey})
	if err != nil {
		return nil, err
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		return nil, err
	}
	return layer, stream.past(ctx, indexedThrough, func(found *SearchScanDocument) error {
		return layer.Index(normalizer, &SearchLocalVersion{RefId: ref, Path: found.Name, Version: found.Version, TimeMs: found.TimeMs, Documents: found.Documents})
	})
}

// Visits the stream's documents past version: each entry's it gained, and the card and turns of each run it moved.
func (self *memberRecordSearchScan) past(ctx context.Context, version uint64, visit func(found *SearchScanDocument) error) error {
	reader := self.record.Reader()
	gained := map[int]bool{}
	expired := func() bool {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		if self.log.viewRevision != self.revision {
			return true
		}
		for position, entry := range self.log.shownWithLock()[:self.length] {
			if entry.copiedIn(self.writer, version, ^uint64(0)) {
				gained[position] = true
			}
		}
		return false
	}()
	if expired {
		return ErrSearchCursorExpired
	}
	give := func(found *SearchScanDocument, err error) error {
		if err != nil || found == nil {
			return err
		}
		for _, document := range append([]*SearchScanDocument{found}, found.Folded...) {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := visit(document); err != nil {
				return err
			}
		}
		return nil
	}
	for position := range self.length {
		if gained[position] {
			if err := give(self.entryAt(position)); err != nil {
				return err
			}
		}
	}
	for index := range self.cards {
		if slices.ContainsFunc(self.cards[index].positions, func(position int) bool { return gained[position] }) {
			if err := give(self.card(&self.cards[index])); err != nil {
				return err
			}
		}
	}
	return nil
}

// See SearchEngineArgs.Text: a record repo's held entries, and the files of a general repo that this device's own reads
// showed (evs_search_text.go); nil for any other.
func (self *memberSearchSource) text(repo Id, ref Id) SearchTextSource {
	state := self.state()
	if state == nil || state.Repo(repo) == nil {
		return nil
	}
	row := state.Repo(repo)
	switch {
	case memberSearchCompanion(row.GetKind()):
		return &memberRecordText{source: self, repo: repo, ref: ref}
	case row.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL && !AclRepoIsInbox(row) && len(row.GetPrefixRules()) == 0:
		return &SearchContentTextSource{
			Content: func(ctx context.Context, repoId Id, refId Id, name []byte, version uint64) ([]byte, bool, error) {
				content, held := self.evs.searchTexts.get(evsSearchTextKey{repoId: repoId, refId: refId, path: string(name), version: version})
				return content, held, nil
			},
			Place: func(Id) (protocol.RepoKind, bool) { return row.GetKind(), false },
		}
	}
	return nil
}

// One search's reads of the documents behind a stream's hits. Safe for concurrent use.
type memberRecordText struct {
	source    *memberSearchSource
	repo, ref Id

	stateLock sync.Mutex
	opened    bool
	// Nil where this device holds no copy a search may read.
	stream *memberRecordSearchScan
	// Each entry's place by its path in the stream, and each run's among the stream's cards.
	pathPositions map[string]int
	runCards      map[Id]int
	// The last card folded, whose turns are often the next hits.
	run  Id
	card *SearchScanDocument
}

// Opens the stream at the first hit.
func (self *memberRecordText) openWithLock(ctx context.Context) error {
	if self.opened {
		return nil
	}
	stream, err := self.source.heldStream(ctx, self.repo, self.ref)
	if err != nil {
		return err
	}
	return self.holdWithLock(stream)
}

// Finds each document's place in stream, nil for none, for as long as the search lasts.
func (self *memberRecordText) holdWithLock(stream *memberRecordSearchScan) error {
	self.opened, self.stream = true, stream
	self.pathPositions, self.runCards = map[string]int{}, map[Id]int{}
	if stream == nil {
		return nil
	}
	for index, card := range stream.cards {
		self.runCards[card.run] = index
	}
	reader := stream.record.Reader()
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	if stream.log.viewRevision != stream.revision {
		return ErrSearchCursorExpired
	}
	for position, entry := range stream.log.shownWithLock()[:stream.length] {
		if entry == nil {
			continue
		}
		for _, copy := range entry.Copies {
			if copy.StreamSidecarId == stream.writer {
				self.pathPositions[copy.Path] = position
			}
		}
	}
	return nil
}

// See SearchTextSource. A card's version names the index epoch it was written at above the stream version it was
// folded from; the stream version alone says whether this device's fold is of the same entries.
func (self *memberRecordText) SearchDocuments(ctx context.Context, request *SearchTextRequest) ([]*IndexDocument, bool, error) {
	if request.RepoId != self.repo || request.RefId != self.ref {
		return nil, false, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.openWithLock(ctx); err != nil || self.stream == nil {
		return nil, false, err
	}
	version := func(version uint64) uint64 { return version }
	var found *SearchScanDocument
	switch request.Kind {
	case IndexDocRecord:
		position, ok := self.pathPositions[string(request.Name)]
		if !ok {
			return nil, false, nil
		}
		entry, err := self.stream.entryAt(position)
		if err != nil {
			return nil, false, err
		}
		found = entry
	case IndexDocDerived:
		run, ok := memberSearchCardRun(string(request.Name))
		index, held := self.runCards[run]
		if !ok || !held {
			return nil, false, nil
		}
		if self.card == nil || self.run != run {
			card, err := self.stream.card(&self.stream.cards[index])
			if err != nil {
				return nil, false, err
			}
			self.run, self.card = run, card
		}
		found = self.card
		epochShift := DefaultIndexFormatSettings().CardVersionBitCount
		version = func(version uint64) uint64 { return version & (1<<epochShift - 1) }
	}
	if found == nil {
		return nil, false, nil
	}
	for _, document := range append([]*SearchScanDocument{found}, found.Folded...) {
		if bytes.Equal(document.Name, request.Name) && version(document.Version) == version(request.Version) {
			return document.Documents, true, nil
		}
	}
	return nil, false, nil
}

// The run a card or a turn is of, by its document's name (indexRunCardName, indexTurnName).
func memberSearchCardRun(name string) (Id, bool) {
	kind, rest, _ := strings.Cut(name, "/")
	runText, _, _ := strings.Cut(rest, "/")
	if kind+"/" != indexRunCardPrefix && kind != "turn" {
		return Id{}, false
	}
	run, err := aclParseHexId(runText)
	return run, err == nil
}
