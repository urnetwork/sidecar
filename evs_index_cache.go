//go:build !ios_extension

// The merged index of a ref's head, kept between a run's searches (rg_evs_index.go). Merging reads every shard of the
// index, tens of megabytes over a large repo, and nothing in it depends on the words asked: without this each search of
// an agent's run would download the whole index again.
//
// It is kept in memory alone, and never past what it speaks for:
//
//	head     an answer holds for one head of the ref and of its index, under one signed policy: any other loads anew, and
//	         a newer head's displaces it
//	erasure  a deletion of what this device's search holds of a repo takes its indexes here too (memberSearchHost)
//	idle     EvsSettings.SearchIndexKeepTimeout after its last search it goes
//	away     until then it also answers for its head with the store out of reach, under whatever policy it was judged: a
//	         statement that came since says nothing of the files of that head, no index can be read to judge anew, and
//	         such an answer says as of when it speaks
//	bound    past EvsSettings.SearchIndexCacheByteCount the least recently searched go first, and one larger than that is
//	         never kept

package sidecar

import (
	"context"
	"sync"
	"time"
)

// What a merged index speaks for.
type evsIndexCacheKey struct {
	content evsFileVersionHead
	// The ref the index is stored in, at its own head: content itself where the index lives beside the files.
	index evsFileVersionHead
	// The signed configuration its shards were judged under, by its chain.
	policy string
}

// Safe for concurrent use, its lock never held across a load.
type evsIndexCache struct {
	clock Clock

	stateLock sync.Mutex
	entries   map[[2]Id]*evsIndexCacheEntry
	byteCount int64
	loads     map[evsIndexCacheKey]*evsIndexCacheLoad
}

// One loaded index: the newest a ref has here, its size, and when a search last used it.
type evsIndexCacheEntry struct {
	key       evsIndexCacheKey
	value     any
	byteCount int64
	usedAt    time.Time
}

// A load that searches of one head share: done closes when value is set, nil where it found no usable index.
type evsIndexCacheLoad struct {
	done  chan struct{}
	value any
	// The repo was erased from meanwhile, so what was read is kept for no later search.
	forgotten bool
}

// An empty cache, whose entries age on clock.
func newEvsIndexCache(clock Clock) *evsIndexCache {
	return &evsIndexCache{clock: clock, entries: map[[2]Id]*evsIndexCacheEntry{}, loads: map[evsIndexCacheKey]*evsIndexCacheLoad{}}
}

// The index kept for key, else what load reads, kept for the next search where it fits. load answers a value and its
// size in memory, nil where the index cannot be used; searches that ask for the same head meanwhile wait for the one load.
func (self *evsIndexCache) get(ctx context.Context, key evsIndexCacheKey, maxByteCount int64, keep time.Duration, load func() (any, int64)) any {
	for {
		held, shared := self.enter(key)
		if held != nil {
			return held
		}
		if shared == nil {
			break
		}
		select {
		case <-shared.done:
		case <-ctx.Done():
			return nil
		}
		if shared.value != nil {
			return shared.value
		}
		// that search may have been stopped before it read the index, so this one reads for itself
	}
	value, byteCount := any(nil), int64(0)
	defer func() { self.leave(key, value, byteCount, maxByteCount, keep) }()
	value, byteCount = load()
	return value
}

// The index kept for a content head, nil when none is, for a search with the store out of reach (the file header's away
// row). It is the last one a search read, whatever the head of a ref the index has to itself and the signed configuration
// it was judged under: nobody can ask for another then.
func (self *evsIndexCache) held(content evsFileVersionHead) any {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.entries[evsIndexCacheKey{content: content}.ref()]
	if entry == nil || entry.key.content != content {
		return nil
	}
	entry.usedAt = self.clock.Now()
	return entry.value
}

// The value held for key, or the load under way for it; both nil where the caller is to load, which leave ends.
func (self *evsIndexCache) enter(key evsIndexCacheKey) (any, *evsIndexCacheLoad) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry := self.entries[key.ref()]; entry != nil && entry.key == key {
		entry.usedAt = self.clock.Now()
		return entry.value, nil
	}
	if load := self.loads[key]; load != nil {
		return nil, load
	}
	self.loads[key] = &evsIndexCacheLoad{done: make(chan struct{})}
	return nil, nil
}

// Ends the caller's load of key, and keeps what it read where a later search may use it.
func (self *evsIndexCache) leave(key evsIndexCacheKey, value any, byteCount int64, maxByteCount int64, keep time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	load := self.loads[key]
	delete(self.loads, key)
	load.value = value
	close(load.done)
	ref := key.ref()
	if held := self.entries[ref]; value == nil || load.forgotten || maxByteCount < byteCount || held != nil && key.content.version < held.key.content.version {
		return
	}
	self.dropWithLock(ref)
	for maxByteCount < self.byteCount+byteCount {
		oldest, found := [2]Id{}, false
		for other, entry := range self.entries {
			if !found || entry.usedAt.Before(self.entries[oldest].usedAt) {
				oldest, found = other, true
			}
		}
		self.dropWithLock(oldest)
	}
	entry := &evsIndexCacheEntry{key: key, value: value, byteCount: byteCount, usedAt: self.clock.Now()}
	self.entries[ref] = entry
	self.byteCount += byteCount
	self.clock.AfterFunc(keep, func() { self.expire(ref, entry, keep) })
}

// Drops entry once no search has used it for keep, and else looks again when that may be.
func (self *evsIndexCache) expire(ref [2]Id, entry *evsIndexCacheEntry, keep time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.entries[ref] != entry {
		return
	}
	if left := keep - self.clock.Now().Sub(entry.usedAt); 0 < left {
		self.clock.AfterFunc(left, func() { self.expire(ref, entry, keep) })
		return
	}
	self.dropWithLock(ref)
}

// Forgets every index of a repo, one that is being read among them.
func (self *evsIndexCache) forget(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for ref := range self.entries {
		if ref[0] == repoId {
			self.dropWithLock(ref)
		}
	}
	for key, load := range self.loads {
		if key.content.repoId == repoId {
			load.forgotten = true
		}
	}
}

// Forgets what is held for ref. The caller holds the lock.
func (self *evsIndexCache) dropWithLock(ref [2]Id) {
	if entry := self.entries[ref]; entry != nil {
		self.byteCount -= entry.byteCount
		delete(self.entries, ref)
	}
}

// The repo and ref the content is of, by which one entry is kept.
func (self evsIndexCacheKey) ref() [2]Id {
	return [2]Id{self.content.repoId, self.content.refId}
}
