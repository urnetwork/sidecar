//go:build !ios_extension

// This device's own pushes to file-mode refs, and its git pushes, searchable here from the moment they commit (§11.14's
// coverage and companion rows; §16.10's phase 1 and coverage rows; §5.9's holds row; FI-18). A file-mode push's index
// entries ride it and a git push's follow in its companion push, but a search reads only the cache, which a sync round
// brings to either at most once a Search.HintCoalesce (owner decision 450). The writer held the text, so its entries
// join the search's local layer at once: a version pushed here supersedes the index's older one, a removal or a rename
// masks the old name, and coverage counts none of these pushes as not yet searchable.
//
// Held in memory alone, by push, until the index a search reads holds the push itself, so nothing derived from the
// text outlives the process or a round. A push whose entries the index writer left out, or that the memory bound no
// longer holds, is no push of this layer: coverage counts it, never hiding it. Every deletion that reaches the search
// cache of a repo (an ERASE, a CUT, a lost read) and every drop of its cache forgets the repo's pushes whole. Safe for
// concurrent use.

package sidecar

import (
	"slices"
	"sync"
)

// One push of this device that a file-mode or git-mode ref took, with the entries the index holds for it, or for a git
// push will hold once its companion push lands.
type searchLocalWrite struct {
	repoId Id
	refId  Id
	// The ref version the push committed at.
	version uint64
	// The push's signed time, which its entries carry.
	signedTimeMs int64
	// Every document version the push changed; none for a push that changes no document.
	pending []*indexPendingDocument
}

// One push as the layer keeps it.
type searchLocalPush struct {
	version   uint64
	entries   []*indexEntry
	byteCount int64
}

// The pushes kept of one ref, ascending by version.
type searchLocalRef struct {
	pushes []*searchLocalPush
}

// This device's own pushes no search index it holds covers yet, by repo and ref.
type searchLocalWrites struct {
	settings *SearchResultSettings
	format   *IndexFormatSettings

	stateLock sync.Mutex
	refs      map[[2]Id]*searchLocalRef
	byteCount int64
}

// An empty layer, bounded over every ref by SearchResultSettings.LocalLayerByteCount.
func newSearchLocalWrites() *searchLocalWrites {
	return &searchLocalWrites{settings: DefaultSearchResultSettings(), format: DefaultIndexFormatSettings(), refs: map[[2]Id]*searchLocalRef{}}
}

// Keeps one committed push. Past the memory bound the oldest pushes go first, of whichever ref, and read as not yet
// searchable from then on.
func (self *searchLocalWrites) commit(write *searchLocalWrite) {
	push := &searchLocalPush{version: write.version}
	timeSeconds := indexEntrySeconds(write.signedTimeMs)
	for _, document := range write.pending {
		entry := &indexEntry{
			kind: document.kind, key: document.key, version: document.version, timeSeconds: timeSeconds, row: document.row, keys: document.keys,
		}
		push.entries = append(push.entries, entry)
		push.byteCount += searchLocalEntryByteCount(entry, false, self.format)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := [2]Id{write.repoId, write.refId}
	ref := self.refs[key]
	if ref == nil {
		ref = &searchLocalRef{}
		self.refs[key] = ref
	}
	place, held := slices.BinarySearchFunc(ref.pushes, push.version, func(kept *searchLocalPush, version uint64) int {
		switch {
		case kept.version < version:
			return -1
		case version < kept.version:
			return 1
		}
		return 0
	})
	if held {
		return
	}
	ref.pushes = slices.Insert(ref.pushes, place, push)
	self.byteCount += push.byteCount
	for self.settings.LocalLayerByteCount < self.byteCount {
		self.dropOldestWithLock()
	}
}

// Drops the push signed earliest, of whichever ref, among those that hold entries.
func (self *searchLocalWrites) dropOldestWithLock() {
	var oldest *searchLocalPush
	oldestKey, oldestIndex := [2]Id{}, 0
	for key, ref := range self.refs {
		for index, push := range ref.pushes {
			if 0 < len(push.entries) && (oldest == nil || push.entries[0].timeSeconds < oldest.entries[0].timeSeconds) {
				oldest, oldestKey, oldestIndex = push, key, index
			}
		}
	}
	if oldest == nil {
		self.byteCount = 0
		return
	}
	ref := self.refs[oldestKey]
	ref.pushes = slices.Delete(ref.pushes, oldestIndex, oldestIndex+1)
	self.byteCount -= oldest.byteCount
}

// The pushes of a ref past heldVersion, the version its searched index is whole at, as the local layer one search
// reads beside that index; nil where there is none. Each search gets a layer of its own, so a page it gives later masks
// as its first did, whatever a round covers meanwhile.
func (self *searchLocalWrites) layer(repoId Id, refId Id, heldVersion uint64) *SearchLocalLayer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ref := self.refs[[2]Id{repoId, refId}]
	if ref == nil {
		return nil
	}
	layer := &SearchLocalLayer{
		args: &SearchLocalLayerArgs{
			RepoId: repoId, RefId: refId, Settings: self.settings, FormatSettings: self.format,
		},
		entries: map[[indexIdByteCount]byte]*indexEntry{},
	}
	for _, push := range ref.pushes {
		if push.version <= heldVersion {
			continue
		}
		for _, entry := range push.entries {
			if held := layer.entries[entry.key]; held == nil || held.version < entry.version {
				layer.entries[entry.key] = entry
			}
		}
	}
	if len(layer.entries) == 0 {
		return nil
	}
	return layer
}

// How many of a ref's versions past heldVersion, through throughVersion, are pushes this layer holds whole.
func (self *searchLocalWrites) coveredCount(repoId Id, refId Id, heldVersion uint64, throughVersion uint64) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	if ref := self.refs[[2]Id{repoId, refId}]; ref != nil {
		for _, push := range ref.pushes {
			if heldVersion < push.version && push.version <= throughVersion {
				count += 1
			}
		}
	}
	return count
}

// Drops the pushes the cached index of a ref now holds itself: those at or below the version it is whole at.
func (self *searchLocalWrites) cover(repoId Id, refId Id, heldVersion uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := [2]Id{repoId, refId}
	ref := self.refs[key]
	if ref == nil {
		return
	}
	ref.pushes = slices.DeleteFunc(ref.pushes, func(push *searchLocalPush) bool {
		if heldVersion < push.version {
			return false
		}
		self.byteCount -= push.byteCount
		return true
	})
	if len(ref.pushes) == 0 {
		delete(self.refs, key)
	}
}

// Forgets every push of a repo: a deletion or a drop of what this device's search holds of it.
func (self *searchLocalWrites) forget(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key, ref := range self.refs {
		if key[0] != repoId {
			continue
		}
		for _, push := range ref.pushes {
			self.byteCount -= push.byteCount
		}
		delete(self.refs, key)
	}
}

// Forgets the pushes of repoId, or of every repo with nil, with the cache a person dropped.
func (self *searchLocalWrites) drop(repoId *Id) {
	if repoId == nil {
		self.reset()
		return
	}
	self.forget(*repoId)
}

// Forgets every push of every repo: another network's search, or a drop of the whole cache.
func (self *searchLocalWrites) reset() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refs = map[[2]Id]*searchLocalRef{}
	self.byteCount = 0
}
