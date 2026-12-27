//go:build !sidecar_http && !ios_extension

// Remote search, opened hits (§3's F12 step 8; DESIGN-DETAILS 7.2.6's "Opening a hit"). A person opens a hit by its
// path, an ordinary read, whether from an app, the command line or an agent's tool, and each of these is one
// EvsRepo.ReadHead or, by the hit's version, ReadVersion. So the read itself brings what it showed here, and it is held
// against what an indexer said of that document: searchRemoteSearch.checkOpened decides, and an indexer whose verified
// match the text disproves is named by search_alarm{mismatch}. The reader waits for none of it, and nothing is asked of
// evs or of the indexer.
//
// Only a verified claim can be disproved: it says the indexer found the words in the text. A possible or confirmed one
// says no more than the index does, and opening it decides nothing.
//
// A search ends with its last page, and most hits are opened after it. So the last RemoteOpenedSearchCount searches
// that ended keep their indexers' verified claims, and nothing else of their pages, in memory alone, until newer ones
// take their place, the cache of a repo they cover is dropped, or the device locks.
//
// A claim is held against one read. A read that decides nothing leaves it: one below the claim's version whose head is
// below the version the indexer pinned; one that asked for another version by its number; and one that may not be evs's
// newest version, because a rule of the repo holds a newer one back, the store's holder was away or the change still
// waits in this device's queue.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// A file as a read of it names it.
type searchOpenedFile struct {
	repoId Id
	refId  Id
	path   string
}

// One document an indexer said matches, until a read of it is held against that.
type searchOpenedClaim struct {
	docKey  [16]byte
	version uint64
	// the content ref's version the indexer's answer pinned
	pinVersion uint64
}

// Keeps what a page's verified hits say, by the file a read would name.
func (self *searchRemoteSearch) noteVerified(source *searchRemoteSource, hits []SearchHit) {
	if self.client.args.DocKey == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, hit := range hits {
		span := source.spans[hit.Repo]
		if hit.State != SearchVerified || span == nil {
			continue
		}
		if hit.Cut && self.client.wire.LocatorMaxByteCount-utf8.UTFMax < len(hit.Path) {
			// a path cut at its cap, which may spell another file's
			continue
		}
		file := searchOpenedFile{repoId: hit.Repo, refId: hit.Ref, path: hit.Path}
		claim := searchOpenedClaim{docKey: hit.DocKey, version: hit.Version, pinVersion: span.pinVersion}
		if at := slices.IndexFunc(self.verified[file], func(held searchOpenedClaim) bool { return held.docKey == hit.DocKey }); 0 <= at {
			self.verified[file][at] = claim
			continue
		}
		if self.client.settings.RemoteClaimCount <= self.verifiedCount {
			return
		}
		if self.verified == nil {
			self.verified = map[searchOpenedFile][]searchOpenedClaim{}
		}
		self.verified[file] = append(self.verified[file], claim)
		self.verifiedCount += 1
	}
}

// Whether some indexer's verified match of file waits for a read of it.
func (self *searchRemoteSearch) wantsOpened(file searchOpenedFile) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.verified[file]) != 0
}

// Takes the claims of file that a read of version, at the ref's version headVersion, decides; of a read that asked for
// the version by its number, those of that version alone.
func (self *searchRemoteSearch) takeVerified(file searchOpenedFile, version uint64, headVersion uint64, numbered bool) []searchOpenedClaim {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	taken, left := []searchOpenedClaim{}, []searchOpenedClaim{}
	for _, claim := range self.verified[file] {
		if version < claim.version && headVersion < claim.pinVersion || numbered && version != claim.version {
			left = append(left, claim)
		} else {
			taken = append(taken, claim)
		}
	}
	self.verifiedCount -= len(taken)
	if len(left) == 0 {
		delete(self.verified, file)
	} else {
		self.verified[file] = left
	}
	return taken
}

// Leaves an ended search what an open check reads and frees the rest: the device's own search, the downloads, the rows
// and what they show.
func (self *searchRemoteSearch) keep() {
	self.pageLock.Lock()
	defer self.pageLock.Unlock()
	self.own, self.fallbacks, self.rowsCurrent = nil, nil, nil
	// each claim was accepted as it came, and what judged it ended with the search
	self.merge.acceptRemote = nil
	self.merge.keepVerified()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.kept = true
}

// Whether the search ended and is kept for its open checks.
func (self *searchRemoteSearch) isKept() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.kept
}

// Drops every claim but the indexers' verified ones, and what those would show.
func (self *searchRemoteMerge) keepVerified() {
	for key, sources := range self.claims {
		for source, claim := range sources {
			if source == self.device || source.void || claim.hit.State != SearchVerified {
				delete(sources, source)
				self.count -= 1
				continue
			}
			claim.hit.Snippet, claim.hit.Fields = "", nil
		}
		if len(sources) == 0 {
			delete(self.claims, key)
		}
	}
}

// Keeps a search that ended for its open checks, the oldest kept going past RemoteOpenedSearchCount. A locked device
// keeps none.
func (self *SearchRemoteClient) keepEnded(search *searchRemoteSearch) {
	verified := func() bool {
		search.stateLock.Lock()
		defer search.stateLock.Unlock()
		return 0 < search.verifiedCount
	}()
	if !verified || self.args.Keep == nil || self.settings.RemoteOpenedSearchCount <= 0 {
		return
	}
	search.keep()
	past, kept := func() ([]*searchRemoteSearch, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, false
		}
		self.ended = append(self.ended, search)
		return slices.Clone(self.ended[:max(0, len(self.ended)-self.settings.RemoteOpenedSearchCount)]), true
	}()
	if !kept {
		return
	}
	for _, old := range past {
		self.forget(old)
	}
	// listed before it is registered, so a lock between the two finds it here or is found by Keep
	remove := self.args.Keep(func() { self.forget(search) })
	if remove == nil {
		self.forget(search)
		return
	}
	listed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !slices.Contains(self.ended, search) {
			return false
		}
		self.endedRemove[search] = remove
		return true
	}()
	if !listed {
		remove()
	}
}

// Drops an ended search from memory. Safe to call again.
func (self *SearchRemoteClient) forget(search *searchRemoteSearch) {
	remove := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.ended = slices.DeleteFunc(self.ended, func(one *searchRemoteSearch) bool { return one == search })
		remove := self.endedRemove[search]
		delete(self.endedRemove, search)
		return remove
	}()
	if remove != nil {
		remove()
	}
}

// Drops the ended searches that cover repoId, or every one for nil.
func (self *SearchRemoteClient) forgetEnded(repoId *Id) {
	for _, search := range self.endedSearches() {
		if repoId == nil || slices.Contains(search.scope, *repoId) {
			self.forget(search)
		}
	}
}

// The ended searches kept now.
func (self *SearchRemoteClient) endedSearches() []*searchRemoteSearch {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.ended)
}

// What the read path asks (evsOpenedCheck).
func (self *SearchRemoteClient) openedCheck() *evsOpenedCheck {
	return &evsOpenedCheck{
		wants: func(repoId Id, refId Id, path string) (int, bool) {
			file := searchOpenedFile{repoId: repoId, refId: refId, path: path}
			wants := func(search *searchRemoteSearch) bool { return search.wantsOpened(file) }
			return self.settings.RemoteOpenedByteCount,
				slices.ContainsFunc(self.openSearches(), wants) || slices.ContainsFunc(self.endedSearches(), wants)
		},
		opened: func(info *EvsFileInfo, repoId Id, numbered bool, content []byte) {
			// a page still being filled holds its search, for as long as an indexer takes to answer
			go func() {
				if err := self.checkRead(context.Background(), info, repoId, numbered, content); err != nil && !errors.Is(err, ErrSearchCursorExpired) {
					self.log.Warningf("[search]an opened hit was not checked: %s", err)
				}
			}()
		},
	}
}

// Holds a file a read showed against each claim of it that the read decides.
func (self *SearchRemoteClient) checkRead(ctx context.Context, info *EvsFileInfo, repoId Id, numbered bool, content []byte) error {
	if info.Held || info.IgnoredAbove != 0 || info.RuleState != "" || info.Offline != nil || info.Queued != nil {
		return nil
	}
	file := searchOpenedFile{repoId: repoId, refId: info.RefId, path: info.Path}
	var opened *SearchOpened
	errs := []error{}
	for _, search := range append(self.openSearches(), self.endedSearches()...) {
		claims := search.takeVerified(file, info.Version, info.HeadVersion, numbered)
		if len(claims) == 0 {
			continue
		}
		if opened == nil {
			var err error
			if opened, err = self.openedOf(ctx, info, repoId, content); err != nil {
				return err
			}
		}
		for _, claim := range claims {
			hit := SearchHit{Repo: repoId, Ref: info.RefId, DocKey: claim.docKey, Path: info.Path, Version: claim.version, State: SearchVerified}
			if err := search.checkEach(hit, opened); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// The open check of every indexer that says the document matches, the strongest claim first: a claim the read
// disproves goes, and the next stands in its place.
func (self *searchRemoteSearch) checkEach(hit SearchHit, opened *SearchOpened) error {
	for count := self.sourceCount(); 0 < count; count -= 1 {
		row, err := self.checkOpened(hit, opened)
		if err != nil {
			return err
		}
		if row == nil || row.By == "" || row.State != SearchVerified {
			return nil
		}
	}
	return nil
}

// How many indexers have claimed anything in this search.
func (self *searchRemoteSearch) sourceCount() int {
	self.pageLock.Lock()
	defer self.pageLock.Unlock()
	return len(self.merge.sources)
}

// The version a read showed as the open check reads it: its documents as extractor 1 gives them, each with its doc_key.
// Its Documents are nil for a file the index leaves out and for one that is no text.
func (self *SearchRemoteClient) openedOf(ctx context.Context, info *EvsFileInfo, repoId Id, content []byte) (*SearchOpened, error) {
	opened := &SearchOpened{Version: info.Version, PinVersion: info.HeadVersion}
	state, err := self.args.Config()
	if err != nil || state == nil || state.Repo(repoId) == nil {
		return opened, err
	}
	row := state.Repo(repoId)
	place := indexPlace{repoKind: row.GetKind(), groupInbox: AclRepoIsInbox(row), path: info.Path}
	source := &SearchContentTextSource{
		Content: func(context.Context, Id, Id, []byte, uint64) ([]byte, bool, error) { return content, true, nil },
		Place:   func(Id) (protocol.RepoKind, bool) { return place.repoKind, place.groupInbox },
	}
	documents, ok, err := source.SearchDocuments(ctx, &SearchTextRequest{
		RepoId: repoId, RefId: info.RefId, Kind: indexExtractorKind(place), Name: []byte(info.Path), Version: info.Version,
	})
	if err != nil || !ok {
		return opened, err
	}
	opened.Documents = []SearchOpenedDocument{}
	for _, document := range documents {
		docKey, err := self.args.DocKey(repoId, info.RefId, document.Name, document.Chunk)
		if err != nil {
			return nil, err
		}
		opened.Documents = append(opened.Documents, SearchOpenedDocument{DocKey: docKey, Document: document})
	}
	return opened, nil
}
