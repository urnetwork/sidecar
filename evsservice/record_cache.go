// Batch records by place (§11.8's read and cache rows): evs reads a record by range at the place its window entry
// or log page names, and each process keeps the records it wrote or read, since they never change. A record is
// committed only at the place its version's entry names, so a cache keyed by place never serves another copy.
//
// A batch that 404s has been evacuated: its records are in a pack or parcel that pidx/ names (§11.13), which
// EVSB-M2-10's RecordLocator finds. Until it lands ReadRecord answers ErrEvsRecordEvacuated, and its caller answers
// 503 rather than guess.
//
// Safe for concurrent use.

package evsservice

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The batch a place names was evacuated: the record is in pidx/'s container (EVSB-M2-10).
var ErrEvsRecordEvacuated = errors.New("evs record evacuated")

// A place's batch key.
func PlaceBatchKey(place *protocol.EvsPlace) string {
	return BatchKey(place.GetMinute(), place.GetInstance(), place.GetSeq())
}

// One cached record's key: its cluster and place.
type recordCacheKey struct {
	clusterId string
	minute    uint32
	instance  uint32
	seq       uint32
	offset    uint32
	length    uint32
}

// The key of place on clusterId.
func recordCacheKeyOf(clusterId string, place *protocol.EvsPlace) recordCacheKey {
	return recordCacheKey{
		clusterId: clusterId,
		minute:    place.GetMinute(),
		instance:  place.GetInstance(),
		seq:       place.GetSeq(),
		offset:    place.GetOffset(),
		length:    place.GetLength(),
	}
}

// One record in the cache's recency list.
type recordCacheItem struct {
	key         recordCacheKey
	recordBytes []byte
	// a one-part push's record once checked, or a part's, which no one changes afterwards; nil until a push source keeps it
	push *recordPush
	// the hash tree of that push's changes, all of it hashed, nil until a read's proofs are made of it
	changeTree *sidecar.EvsChangeTree
	// what the item counts for in the cache: its record's bytes, and with its push that push's own (byteCount), and its
	// tree's
	byteCount int64
}

// Records by place, least recently used out past RecordCacheByteCount.
type RecordCache struct {
	settings *EvsSettings

	stateLock sync.Mutex
	keyItems  map[recordCacheKey]*list.Element
	recency   *list.List
	byteCount int64
	// what the recent pushes change (changed_paths.go)
	paths      *changedPathsCache
	hitCount   int
	readCount  int
	evictCount int
}

// An empty cache.
func NewRecordCache(settings *EvsSettings) *RecordCache {
	return &RecordCache{settings: settings, keyItems: map[recordCacheKey]*list.Element{}, recency: list.New(), paths: newChangedPathsCache()}
}

// The record's bytes at place, if this process holds them.
func (self *RecordCache) Get(clusterId string, place *protocol.EvsPlace) ([]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	element, ok := self.keyItems[recordCacheKeyOf(clusterId, place)]
	if !ok {
		return nil, false
	}
	self.recency.MoveToFront(element)
	self.hitCount += 1
	return element.Value.(*recordCacheItem).recordBytes, true
}

// Keeps a record's bytes at place. Callers hand over bytes no one changes afterwards.
func (self *RecordCache) Put(clusterId string, place *protocol.EvsPlace, recordBytes []byte) {
	if self.settings.RecordCacheByteCount < int64(len(recordBytes)) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := recordCacheKeyOf(clusterId, place)
	if element, ok := self.keyItems[key]; ok {
		self.recency.MoveToFront(element)
		return
	}
	item := &recordCacheItem{key: key, recordBytes: recordBytes, byteCount: int64(len(recordBytes))}
	self.keyItems[key] = self.recency.PushFront(item)
	self.byteCount += item.byteCount
	self.evictWithLock()
}

// Drops the least recently used items until the rest fit.
func (self *RecordCache) evictWithLock() {
	for self.settings.RecordCacheByteCount < self.byteCount {
		oldest := self.recency.Back()
		item := oldest.Value.(*recordCacheItem)
		self.recency.Remove(oldest)
		delete(self.keyItems, item.key)
		self.byteCount -= item.byteCount
		self.evictCount += 1
	}
}

// The checked push of the record at place, or the checked part of one, nil where this process keeps none.
func (self *RecordCache) checkedPush(clusterId string, place *protocol.EvsPlace) *recordPush {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	element, ok := self.keyItems[recordCacheKeyOf(clusterId, place)]
	if !ok || element.Value.(*recordCacheItem).push == nil {
		return nil
	}
	self.recency.MoveToFront(element)
	self.hitCount += 1
	return element.Value.(*recordCacheItem).push
}

// The part of statement's push that sealPart names, as checked, nil where this process keeps none: a kept part was held
// to its statement's bytes and to its root as it was checked.
func (self *RecordCache) checkedPart(clusterId string, sealPart *sidecar.EvsSealPart, statement *sidecar.EvsStatement) *recordPush {
	kept := self.checkedPush(clusterId, sealPart.Place)
	if kept == nil || kept.part == nil || kept.statement.Sha256 != statement.Sha256 || kept.part.Root != sealPart.ChangesRoot {
		return nil
	}
	return kept
}

// Keeps a one-part push, or one part of a push, as checked beside its record, where the cache still holds that: a path's newest is looked for
// in each push of the window its digest does not rule out, and checking them all again at every read made a read of one
// file cost as much as the window's pushes hold.
func (self *RecordCache) keepCheckedPush(clusterId string, place *protocol.EvsPlace, push *recordPush) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	element, ok := self.keyItems[recordCacheKeyOf(clusterId, place)]
	if !ok {
		return
	}
	item := element.Value.(*recordCacheItem)
	if item.push != nil {
		return
	}
	added := push.byteCount()
	if self.settings.RecordCacheByteCount < item.byteCount+added {
		return
	}
	item.push = push
	item.byteCount += added
	self.byteCount += added
	self.evictWithLock()
}

// Whether changes are the checked push's or part's own, as a read took them from the cache.
func (self *recordPush) holds(changes []*sidecar.EvsCheckedChange) bool {
	own := []*sidecar.EvsCheckedChange{}
	switch {
	case self.part != nil:
		own = self.part.Changes
	case self.payload != nil:
		own = self.payload.Changes
	}
	return 0 < len(own) && len(own) == len(changes) && own[0] == changes[0]
}

// The hash tree of changes, those of the checked push or part at place, as an earlier read left it; nil for none.
func (self *RecordCache) checkedChangeTree(clusterId string, place *protocol.EvsPlace, changes []*sidecar.EvsCheckedChange) *sidecar.EvsChangeTree {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	element, ok := self.keyItems[recordCacheKeyOf(clusterId, place)]
	if !ok {
		return nil
	}
	item := element.Value.(*recordCacheItem)
	if item.changeTree == nil || !item.push.holds(changes) {
		return nil
	}
	self.recency.MoveToFront(element)
	return item.changeTree
}

// Keeps the hash tree of changes beside the checked push or part at place, where the cache still holds that one: each
// read of one file proves it under its push's root, and making the tree of a large push's part again for every file made
// reading its files one by one cost as much as the square of their number.
func (self *RecordCache) keepChangeTree(clusterId string, place *protocol.EvsPlace, changes []*sidecar.EvsCheckedChange, tree *sidecar.EvsChangeTree) {
	// about what a change takes: its leaf's and its path's headers, its leaf hash, and its share of the map of nodes
	const changeByteCount = 256
	added := int64(len(changes)) * changeByteCount
	for _, change := range changes {
		added += int64(len(change.TokenPath)) * sidecar.EvsTokenByteCount
	}
	tree.HashAll()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	element, ok := self.keyItems[recordCacheKeyOf(clusterId, place)]
	if !ok {
		return
	}
	item := element.Value.(*recordCacheItem)
	if item.changeTree != nil || item.push == nil || !item.push.holds(changes) || self.settings.RecordCacheByteCount < item.byteCount+added {
		return
	}
	item.changeTree = tree
	item.byteCount += added
	self.byteCount += added
	self.evictWithLock()
}

// Hits, store reads and evictions, for tests and §19.8's gauges.
func (self *RecordCache) Counts() (hitCount int, readCount int, evictCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.hitCount, self.readCount, self.evictCount
}

// Counts one store read.
func (self *RecordCache) countRead() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readCount += 1
}

// A record's bytes as this cache's instance reads them (EvsSettings.InstanceFormat): at format 2 of either format, a
// format-2 record's tail, its staged bytes and purge list, split off its body, of which a fold, a copy's tail and the
// newest rule read nothing; at format 1 format 1's form alone, a format-2 record answering
// sidecar.ErrEvsFormatUnsupported (format1_guard.go).
func (self *RecordCache) parseRecord(recordBytes []byte) (*sidecar.EvsBatchRecord, error) {
	if self.settings != nil && sidecar.EvsRepoFormat2 <= self.settings.InstanceFormat {
		record, _, err := sidecar.ParseEvsBatchRecordFormat2(recordBytes)
		return record, err
	}
	return sidecar.ParseEvsBatchRecord(recordBytes)
}

// The record at place on cluster (§11.8's read row): this process's cache, else one range GET of its batch, parsed
// whole, of either format at a format-2 instance. ErrEvsRecordEvacuated when the batch is gone;
// sidecar.ErrEvsPushInvalid for bytes there that are no record, which only a wrong place can produce and which breaks
// the chain a reader checks.
func ReadRecord(ctx context.Context, cache *RecordCache, cluster sidecar.BlobCluster, place *protocol.EvsPlace) (*sidecar.EvsBatchRecord, error) {
	clusterId := cluster.ClusterId()
	if recordBytes, ok := cache.Get(clusterId, place); ok {
		return cache.parseRecord(recordBytes)
	}
	if place.GetLength() < sidecar.EvsBatchRecordHeaderByteCount || sidecar.EvsBatchMaxRecordByteCount < place.GetLength() {
		return nil, fmt.Errorf("%w: a place of %d bytes", sidecar.ErrEvsPushInvalid, place.GetLength())
	}
	cache.countRead()
	object, err := cluster.GetRange(ctx, PlaceBatchKey(place), int64(place.GetOffset()), int64(place.GetLength()))
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound):
		return nil, ErrEvsRecordEvacuated
	case errors.Is(err, sidecar.ErrBlobRange):
		return nil, fmt.Errorf("%w: a place past its batch's end", sidecar.ErrEvsPushInvalid)
	case err != nil:
		return nil, err
	}
	defer object.Body.Close()
	recordBytes, err := io.ReadAll(io.LimitReader(object.Body, int64(place.GetLength())+1))
	if err != nil {
		return nil, err
	}
	record, err := cache.parseRecord(recordBytes)
	if err != nil {
		return nil, err
	}
	cache.Put(clusterId, place, recordBytes)
	return record, nil
}
