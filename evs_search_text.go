// The text of the files a client's own reads showed, kept for its device's searches (§11.14's confirm row; owner
// decision 155): the index says which documents may match a query, and only a document's text says that it does. A
// device that holds no mirror of a repo holds the text of what it has read, so a hit it reported as possible is
// confirmed from then on. Nothing is ever fetched for a search, since a fetch a query chose would show evs what was
// searched (I-19, D-MCP-20).
//
//	kept     a version's whole content, checked as its read released it, by the ref, the path and the version the read
//	         verified, so it speaks for that version alone; of a general repo that is no inbox and under no prefix
//	         rules, and on a client that a search host runs on (searchNames), never in the iOS extension
//	rg       a search of a ref's files takes a text that one read before at the same head from here, and does not ask
//	         the store for it again (rg_evs.go's heldText)
//	erasure  a deletion of what this device's search holds of a repo takes its texts too (memberSearchHost), and one a
//	         read brings in while that runs is not kept
//	idle     EvsSettings.SearchTextKeepTimeout after its last use a text goes
//	bound    in memory alone: past EvsSettings.SearchTextCacheByteCount the least recently used go first, and one
//	         larger than SearchTextMaxByteCount is never kept

package sidecar

import (
	"container/list"
	"io"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One version of one file.
type evsSearchTextKey struct {
	repoId  Id
	refId   Id
	path    string
	version uint64
}

// A text that is kept, and when a search last used it.
type evsSearchText struct {
	key     evsSearchTextKey
	content []byte
	usedAt  time.Time
}

// Safe for concurrent use, its lock never held across a read.
type evsSearchTexts struct {
	clock Clock

	stateLock sync.Mutex
	// each text's place in order, whose front was used last
	places    map[evsSearchTextKey]*list.Element
	order     *list.List
	byteCount int64
	// how often a repo's texts were forgotten, which a read under way meanwhile is held to
	forgetCount uint64
	sweeping    bool
}

// Keeps nothing yet. The clock times the sweeps.
func newEvsSearchTexts(clock Clock) *evsSearchTexts {
	return &evsSearchTexts{clock: clock, places: map[evsSearchTextKey]*list.Element{}, order: list.New()}
}

// What a read that begins now passes to put.
func (self *evsSearchTexts) begin() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.forgetCount
}

// Keeps content, which the caller no longer changes, unless a repo was forgotten since begun.
func (self *evsSearchTexts) put(key evsSearchTextKey, content []byte, begun uint64, maxByteCount int64, keep time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if begun != self.forgetCount || maxByteCount < int64(len(content)) {
		return
	}
	if place := self.places[key]; place != nil {
		self.dropWithLock(place)
	}
	self.places[key] = self.order.PushFront(&evsSearchText{key: key, content: content, usedAt: self.clock.Now()})
	self.byteCount += int64(len(content))
	for maxByteCount < self.byteCount {
		self.dropWithLock(self.order.Back())
	}
	self.sweepAfterWithLock(keep, keep)
}

// The content kept at key, which the caller does not change; false where none is.
func (self *evsSearchTexts) get(key evsSearchTextKey) ([]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	place := self.places[key]
	if place == nil {
		return nil, false
	}
	text := place.Value.(*evsSearchText)
	text.usedAt = self.clock.Now()
	self.order.MoveToFront(place)
	return text.content, true
}

// Forgets every text of a repo, and what a read under way brings in.
func (self *evsSearchTexts) forget(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.forgetCount += 1
	for key, place := range self.places {
		if key.repoId == repoId {
			self.dropWithLock(place)
		}
	}
}

// Forgets the texts of repoId, or of every repo with nil, with the search cache a person dropped.
func (self *evsSearchTexts) drop(repoId *Id) {
	if repoId != nil {
		self.forget(*repoId)
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.forgetCount += 1
	for _, place := range self.places {
		self.dropWithLock(place)
	}
}

// Forgets the text at place, for a caller that holds stateLock.
func (self *evsSearchTexts) dropWithLock(place *list.Element) {
	text := self.order.Remove(place).(*evsSearchText)
	delete(self.places, text.key)
	self.byteCount -= int64(len(text.content))
}

// One sweep runs at a time, at the time the text used longest ago may go.
func (self *evsSearchTexts) sweepAfterWithLock(after time.Duration, keep time.Duration) {
	if self.sweeping || self.order.Len() == 0 {
		return
	}
	self.sweeping = true
	self.clock.AfterFunc(after, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.sweeping = false
		for place := self.order.Back(); place != nil; place = self.order.Back() {
			if left := keep - self.clock.Now().Sub(place.Value.(*evsSearchText).usedAt); 0 < left {
				self.sweepAfterWithLock(left, keep)
				return
			}
			self.dropWithLock(place)
		}
	})
}

// Whether this device's searches hold the texts its reads show of the repo's files (the file header's kept row).
func (self *EvsRepo) keepsSearchText() bool {
	if !self.client.searchNames.Load() {
		return false
	}
	row, err := self.repoRow()
	return err == nil && row.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL && !AclRepoIsInbox(row) && len(row.GetPrefixRules()) == 0
}

// The text of path's version as a read of this device showed it, which the caller does not change; false where none is
// held.
func (self *EvsRepo) searchTextHeld(refId Id, path string, version uint64) ([]byte, bool) {
	if !self.keepsSearchText() {
		return nil, false
	}
	return self.client.searchTexts.get(evsSearchTextKey{repoId: self.repoId, refId: refId, path: path, version: version})
}

// What keeps the version a read of the repo's path shows, for evsReadResult.searchText; nil where no search of this
// device confirms against it.
func (self *EvsRepo) searchTextKeeper(refId Id, path string) func(version uint64, content *Blob) {
	if !self.keepsSearchText() {
		return nil
	}
	client := self.client
	begun := client.searchTexts.begin()
	return func(version uint64, content *Blob) {
		if version == 0 || client.settings.SearchTextMaxByteCount < int64(content.Size()) {
			return
		}
		text, err := io.ReadAll(content.Reader())
		if err != nil {
			// the read itself was released: a search shows its hit as possible, as before
			client.log.Warningf("[evs]a version a read showed is not kept for search")
			return
		}
		client.searchTexts.put(evsSearchTextKey{repoId: self.repoId, refId: refId, path: path, version: version}, text, begun,
			client.settings.SearchTextCacheByteCount, client.settings.SearchTextKeepTimeout)
	}
}
