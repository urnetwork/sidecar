// Which token paths a window's push changes, kept by its record's place beside the records themselves (record_cache.go).
//
// The newest version of a path is looked for in every push of the window whose digest does not rule the path out. The
// digest is 64 bits, so a push of a few dozen files rules out nothing, and after a few such pushes each read of one file
// read every one of them. A set of the paths' hashes rules a push out for eight bytes a path, without its record, and
// so does it once the window's records outgrow the process's cache of them. A push that adds a file also writes the
// names of the directories above it, which changes no other file below them, so of the paths above the one looked for
// only a removed one counts: every message of a mailbox's month is written with its month's directory. It is only a
// filter, as the digest is: what it lets through the record's changes decide.
//
// A push of many files comes in parts, each a record of its own, and its paths are kept part by part under the part's
// place: thousands of files saved in one push after another asked about each new path in every earlier push's parts,
// which were checked whole for it each time.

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

// The paths the changes of a one-part push, or of one part of a push, name, and those of them it removes, each as ascending hashes under their cache's
// seed, and the push they are of. No one changes it once made.
type changedPaths struct {
	key             recordCacheKey
	repoId          sidecar.Id
	refId           sidecar.Id
	pushId          sidecar.Id
	statementSha256 [32]byte
	hashes          []uint64
	removedHashes   []uint64
}

func (self *changedPaths) byteCount() int64 {
	return changedPathsBaseByteCount + 8*int64(len(self.hashes)+len(self.removedHashes))
}

// Whether the push may change tokenPath or remove a prefix holding it.
func (self *changedPaths) mayTouch(seed maphash.Seed, tokenPath sidecar.EvsTokenPath) bool {
	hash := maphash.Hash{}
	hash.SetSeed(seed)
	for length := 0; ; length += 1 {
		if length == len(tokenPath) {
			_, ok := slices.BinarySearch(self.hashes, hash.Sum64())
			return ok
		}
		// the hash so far is the prefix's, the root's of no token first
		if _, ok := slices.BinarySearch(self.removedHashes, hash.Sum64()); ok {
			return true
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

// The paths kept of the record at place, whichever push's it is; nil for none.
func (self *RecordCache) changedPathsAt(clusterId string, place *protocol.EvsPlace) *changedPaths {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	element, ok := self.paths.keyItems[recordCacheKeyOf(clusterId, place)]
	if !ok {
		return nil
	}
	self.paths.recency.MoveToFront(element)
	return element.Value.(*changedPaths)
}

// The paths the push entry names in repo's ref is known to change; nil when the cache doesn't know them.
func (self *RecordCache) changedPathsOf(clusterId string, entry *sidecar.EvsWindowEntry, repoId sidecar.Id, refId sidecar.Id) *changedPaths {
	paths := self.changedPathsAt(clusterId, entry.Place)
	if paths == nil || paths.repoId != repoId || paths.refId != refId || !entry.Names(paths.pushId, paths.statementSha256) {
		return nil
	}
	return paths
}

// Whether the push entry names in repo's ref is known neither to change tokenPath nor to remove a prefix holding it.
func (self *RecordCache) rulesOut(clusterId string, entry *sidecar.EvsWindowEntry, repoId sidecar.Id, refId sidecar.Id, tokenPath sidecar.EvsTokenPath) bool {
	paths := self.changedPathsOf(clusterId, entry, repoId, refId)
	return paths != nil && !paths.mayTouch(self.paths.seed, tokenPath)
}

// Whether the part at place of push, whose statement was checked, is known neither to change tokenPath nor to remove a
// prefix holding it.
func (self *RecordCache) partRulesOut(clusterId string, push *recordPush, place *protocol.EvsPlace, tokenPath sidecar.EvsTokenPath) bool {
	paths := self.changedPathsAt(clusterId, place)
	return paths != nil && paths.repoId == push.repoId && paths.refId == push.refId && paths.statementSha256 == push.statement.Sha256 &&
		!paths.mayTouch(self.paths.seed, tokenPath)
}

// A path that is held against each entry of a head's window, with its digest bits made once for them all.
type windowPath struct {
	tokenPath sidecar.EvsTokenPath
	bits      sidecar.EvsPathBits
}

func newWindowPath(tokenPath sidecar.EvsTokenPath) *windowPath {
	return &windowPath{tokenPath: tokenPath, bits: sidecar.NewEvsPathBits(tokenPath)}
}

// Whether the newest rule reads the push entry names for one of windowPaths: neither the entry's digest nor the paths
// the push is known to change rule it out for that one. What fetches records ahead of the rule asks this, as the rule
// itself asks rulesOut: a record fetched for nothing puts one that is wanted out of the cache.
func (self *RecordCache) mayTouchAny(clusterId string, entry *sidecar.EvsWindowEntry, repoId sidecar.Id, refId sidecar.Id, windowPaths []*windowPath) bool {
	paths := self.changedPathsOf(clusterId, entry, repoId, refId)
	return slices.ContainsFunc(windowPaths, func(path *windowPath) bool {
		return entry.PathsDigest.MayChangeBits(path.bits) && (paths == nil || paths.mayTouch(self.paths.seed, path.tokenPath))
	})
}

// Keeps the paths that the record at place changes, a checked one-part push's or a checked part's, unless the cache
// holds them.
func (self *RecordCache) keepChangedPaths(clusterId string, place *protocol.EvsPlace, push *recordPush) {
	key := recordCacheKeyOf(clusterId, place)
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		_, ok := self.paths.keyItems[key]
		return ok
	}()
	if held || self.settings.ChangedPathsCacheByteCount < changedPathsBaseByteCount+2*8*int64(len(push.changes)) {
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
		if change.Removes() {
			paths.removedHashes = append(paths.removedHashes, paths.hashes[index])
		}
	}
	slices.Sort(paths.hashes)
	slices.Sort(paths.removedHashes)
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
