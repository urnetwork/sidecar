// Which token paths a window's push changes, kept by its record's place beside the records themselves (record_cache.go).
//
// The newest version of a path is looked for in every push of the window whose digest does not rule the path out. The
// digest is 64 bits, so a push of a few dozen files rules out nothing, and after a few such pushes each read of one file
// read every one of them. A set of the paths' hashes rules a push out for eight bytes a path, without its record, and
// so does it once the window's records outgrow the process's cache of them. It is only a filter, as the digest is: what
// it lets through the record's changes decide.

package evsservice

import (
	"container/list"
	"hash/maphash"
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What a set of changed paths counts for beside its hashes.
const changedPathsBaseByteCount = 256

// The paths a one-part push's changes name, as ascending hashes under their cache's seed, and the push they are of. No
// one changes it once made.
type changedPaths struct {
	key             recordCacheKey
	repoId          sidecar.Id
	refId           sidecar.Id
	pushId          sidecar.Id
	statementSha256 [32]byte
	hashes          []uint64
}

func (self *changedPaths) byteCount() int64 {
	return changedPathsBaseByteCount + 8*int64(len(self.hashes))
}

// Whether the push may change tokenPath or a prefix holding it.
func (self *changedPaths) mayTouch(seed maphash.Seed, tokenPath sidecar.EvsTokenPath) bool {
	hash := maphash.Hash{}
	hash.SetSeed(seed)
	for length := 0; ; length += 1 {
		// the hash so far is the prefix's, the root's of no token first
		if _, ok := slices.BinarySearch(self.hashes, hash.Sum64()); ok {
			return true
		}
		if length == len(tokenPath) {
			return false
		}
		hash.Write(tokenPath[length][:])
	}
}

// The changed paths of recent pushes by place, least recently used out past ChangedPathsCacheByteCount. A RecordCache's
// own, under its lock.
type changedPathsCache struct {
	seed      maphash.Seed
	keyItems  map[recordCacheKey]*list.Element
	recency   *list.List
	byteCount int64
}

func newChangedPathsCache() *changedPathsCache {
	return &changedPathsCache{seed: maphash.MakeSeed(), keyItems: map[recordCacheKey]*list.Element{}, recency: list.New()}
}

// Whether the push entry names in repo's ref is known to change neither tokenPath nor a prefix holding it.
func (self *RecordCache) rulesOut(clusterId string, entry *sidecar.EvsWindowEntry, repoId sidecar.Id, refId sidecar.Id, tokenPath sidecar.EvsTokenPath) bool {
	paths := func() *changedPaths {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		element, ok := self.paths.keyItems[recordCacheKeyOf(clusterId, entry.Place)]
		if !ok {
			return nil
		}
		self.paths.recency.MoveToFront(element)
		return element.Value.(*changedPaths)
	}()
	if paths == nil || paths.repoId != repoId || paths.refId != refId || !entry.Names(paths.pushId, paths.statementSha256) {
		return false
	}
	return !paths.mayTouch(self.paths.seed, tokenPath)
}

// Keeps the paths a checked one-part push changes, unless the cache holds them.
func (self *RecordCache) keepChangedPaths(clusterId string, place *protocol.EvsPlace, push *recordPush) {
	key := recordCacheKeyOf(clusterId, place)
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		_, ok := self.paths.keyItems[key]
		return ok
	}()
	if held || self.settings.ChangedPathsCacheByteCount < changedPathsBaseByteCount+8*int64(len(push.changes)) {
		return
	}
	paths := &changedPaths{
		key: key, repoId: push.repoId, refId: push.refId, pushId: sidecar.Id(push.statement.Push.GetPushId()), statementSha256: push.statement.Sha256,
		hashes: make([]uint64, len(push.changes)),
	}
	hash := maphash.Hash{}
	hash.SetSeed(self.paths.seed)
	for index, change := range push.changes {
		hash.Reset()
		for _, token := range change.TokenPath {
			hash.Write(token[:])
		}
		paths.hashes[index] = hash.Sum64()
	}
	slices.Sort(paths.hashes)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.paths.keyItems[key]; ok {
		return
	}
	self.paths.keyItems[key] = self.paths.recency.PushFront(paths)
	self.paths.byteCount += paths.byteCount()
	for self.settings.ChangedPathsCacheByteCount < self.paths.byteCount {
		oldest := self.paths.recency.Back()
		dropped := oldest.Value.(*changedPaths)
		self.paths.recency.Remove(oldest)
		delete(self.paths.keyItems, dropped.key)
		self.paths.byteCount -= dropped.byteCount()
	}
}
