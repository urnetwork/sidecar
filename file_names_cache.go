//go:build !ios_extension && !sidecar_http

// Local sealed copies of authenticated names. A cached ref is only
// usable under the same content pin, companion pin and authorization. A device
// that is offline uses it under a later authorization too, where that one still
// lets it read the whole repo: finding answers from what the device holds.
// The remote is always tried first, even immediately after a local hit.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Content and index may live on different refs in git mode.
type fileNamesCache struct {
	Names        *FileNames
	Auth         []byte
	Chain        [sha256.Size]byte
	IndexId      Id
	IndexVersion uint64
	IndexChain   [sha256.Size]byte
}

// Use an opaque locator even in the outer directory of the sealed store.
func fileNamesCacheKey(repoId, refId Id) string {
	key := sha256.Sum256(append(repoId.Bytes(), refId[:]...))
	return hex.EncodeToString(key[:])
}

// A nil or mismatching binding cannot authorize even a path count.
func (self *fileNamesCache) matches(pin, index *EvsPin, auth []byte) bool {
	return self != nil && self.Names != nil && pin != nil && index != nil && len(auth) > 0 && bytes.Equal(auth, self.Auth) &&
		self.Names.RepoId == pin.RepoId && self.Names.RefId == pin.RefId && self.Names.HeadVersion == pin.Version && self.Chain == pin.Chain &&
		index.RepoId == pin.RepoId && self.IndexId == index.RefId && self.IndexVersion == index.Version && self.IndexChain == index.Chain
}

// What a find read of the ref before, where neither it, its index nor the policy moved since: the heads are the store's
// own, read by this find. The rows are shared, and no reader writes to them.
func (self *EvsRepo) heldNamesAt(refId Id, head *indexRefHead, indexId Id, index *indexRefHead, auth []byte) *FileNames {
	value, _ := self.client.namesHeld.Load(evsRefKey{repoId: self.repoId, refId: refId})
	held, _ := value.(*fileNamesCache)
	if held == nil || len(auth) == 0 || !bytes.Equal(held.Auth, auth) || held.Names.HeadVersion != head.version || held.Chain != head.chain ||
		held.IndexId != indexId || held.IndexVersion != index.version || held.IndexChain != index.chain {
		return nil
	}
	names := *held.Names
	return &names
}

// Keeps what a find read in memory, within NamesHeldCount: the ref read last stays, and others go until it fits.
func (self *EvsClient) holdNames(cache *fileNamesCache) {
	self.namesCacheLock.Lock()
	defer self.namesCacheLock.Unlock()
	key := evsRefKey{repoId: cache.Names.RepoId, refId: cache.Names.RefId}
	self.namesHeld.Delete(key)
	left := self.settings.NamesHeldCount - len(cache.Names.Files)
	if left < 0 {
		return
	}
	self.namesHeld.Range(func(other, value any) bool {
		if count := len(value.(*fileNamesCache).Names.Files); count <= left {
			left -= count
		} else {
			self.namesHeld.Delete(other)
		}
		return true
	})
	self.namesHeld.Store(key, cache)
}

// What the disk holds of the ref's names under the policy whose chain is auth.
func (self *EvsRepo) cachedFileNames(pin *EvsPin, auth []byte) *FileNames {
	return self.cachedFileNamesOf(pin, auth, false)
}

// Read all authenticated chunks through EOF before consulting the rows. moved
// takes names read under an earlier policy than auth's too, for a caller that
// has asked the policy in force whether this device reads the repo.
func (self *EvsRepo) cachedFileNamesOf(pin *EvsPin, auth []byte, moved bool) *FileNames {
	if self.client.args.Store == nil {
		return nil
	}
	store, err := self.client.args.Store.Directory("file-names", "search")
	if err != nil {
		return nil
	}
	key := fileNamesCacheKey(self.repoId, pin.RefId)
	reader, err := store.Open(key)
	if err != nil {
		return nil
	}
	defer reader.Close()
	decoder := json.NewDecoder(reader)
	cached := &fileNamesCache{}
	if decoder.Decode(cached) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil
	}
	if moved {
		auth = cached.Auth
	}
	index, found, err := self.client.pins.Pin(self.repoId, cached.IndexId)
	if err != nil || !found || !cached.matches(pin, index, auth) {
		return nil
	}
	for _, row := range cached.Names.Files {
		if row == nil || row.FileId == (Id{}) || !indexNameAllowed(row.Path) {
			return nil
		}
	}
	return cached.Names
}

// Whether the policy in force lets this device read every file of the repo, and
// so every name it holds of it. Any member's new device moves the policy, and
// takes nothing from a reader.
func (self *EvsRepo) readsEveryName(state GkmAuthView) bool {
	row := state.Repo(self.repoId)
	sidecarId, err := self.indexSidecarId()
	return err == nil && row.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL && !AclRepoIsInbox(row) && len(row.GetPrefixRules()) == 0 &&
		slices.Contains(state.RepoReadersAt(self.repoId, self.client.clock.Now()), sidecarId)
}

// Snapshot replacement is optional. A locked or full cache must not
// change the verified online answer or publish a partial offline result.
func (self *EvsRepo) cacheFileNames(names *FileNames, head *indexRefHead, indexId Id, index *indexRefHead, auth []byte) {
	held := *names
	cache := &fileNamesCache{Names: &held, Auth: auth, Chain: head.chain, IndexId: indexId, IndexVersion: index.version, IndexChain: index.chain}
	self.client.holdNames(cache)
	if self.client.args.Store == nil {
		return
	}
	store, err := self.client.args.Store.Directory("file-names", "search")
	if err != nil {
		return
	}
	key := fileNamesCacheKey(self.repoId, names.RefId)
	self.client.namesCacheLock.Lock()
	defer self.client.namesCacheLock.Unlock()
	writer, err := store.Create(key)
	if err != nil {
		return
	}
	defer writer.Close()
	if json.NewEncoder(writer).Encode(cache) != nil || writer.Commit() != nil {
		return
	}
	if limit := self.client.settings.NamesCacheByteCount; 0 < limit {
		opened, err := self.client.pins.openedNames()
		if err != nil {
			return
		}
		self.client.dropNamesWithLock(trimFileNamesCache(store, opened, limit, self.client.clock.Now().UnixMilli()))
	}
}

// Forgets in memory too what a full cache put away: a find of it reads the
// names again, which is what gives them their place back. keys is sorted.
func (self *EvsClient) dropNamesWithLock(keys []string) {
	self.namesHeld.Range(func(ref, value any) bool {
		names := value.(*fileNamesCache).Names
		if _, away := slices.BinarySearch(keys, fileNamesCacheKey(names.RepoId, names.RefId)); away {
			self.namesHeld.Delete(ref)
		}
		return true
	})
}

// What a device that keeps a part of the names knows of each partition, by its
// key.
type fileNamesShelf struct {
	// When a find last named the repo, or fetched it with Search more.
	SearchedMs map[string]int64 `json:"searched_ms"`
	// When the partition was put away because more recent ones filled the cache.
	AwayMs map[string]int64 `json:"away_ms"`
}

// The shelf's file, beside the partitions it speaks of.
const fileNamesShelfName = "shelf"

// An unreadable shelf reads as empty, which fetches a partition again.
func readFileNamesShelf(store SidecarStore) *fileNamesShelf {
	shelf, err := evsCacheReadJson[fileNamesShelf](store, fileNamesShelfName)
	if err != nil || shelf == nil {
		shelf = &fileNamesShelf{}
	}
	if shelf.SearchedMs == nil {
		shelf.SearchedMs = map[string]int64{}
	}
	if shelf.AwayMs == nil {
		shelf.AwayMs = map[string]int64{}
	}
	return shelf
}

// When a repo was last opened or searched here, the order a full cache keeps
// partitions in. opened holds each one's newest read of a file.
func (self *fileNamesShelf) usedMs(key string, opened map[string]int64) int64 {
	return max(self.SearchedMs[key], opened[key])
}

// When a file of each ref was last read on this device, by its partition's key.
// The reads of the index itself, its listing too, are nobody's opening of the
// repo, nor is a read of the ref's head, which asks for its root.
func (self *EvsPinStore) openedNames() (map[string]int64, error) {
	if err := self.load(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	opened := map[string]int64{}
	for repoId, repo := range self.repoIdRepos {
		refIdMs := map[Id]int64{}
		for _, read := range repo.reads {
			if read.Path != "" && !strings.HasPrefix(read.Path+"/", indexFileModePrefix) {
				refIdMs[read.RefId] = max(refIdMs[read.RefId], read.UsedAt.UnixMilli())
			}
		}
		for refId, ms := range refIdMs {
			opened[fileNamesCacheKey(repoId, refId)] = ms
		}
	}
	return opened, nil
}

// Where this device says it did not search the ref's names, "on this phone",
// because it put them away and nobody opened or named the repo since. Empty
// where a find may read them.
func (self *EvsRepo) NamesAway(ctx context.Context, refName []byte) string {
	settings := self.client.settings
	if settings.NamesCacheByteCount <= 0 {
		return ""
	}
	store, key, err := self.namesShelf(ctx, refName)
	if err != nil {
		return ""
	}
	opened, err := self.client.pins.openedNames()
	if err != nil {
		return ""
	}
	self.client.namesCacheLock.Lock()
	defer self.client.namesCacheLock.Unlock()
	shelf := readFileNamesShelf(store)
	away, held := shelf.AwayMs[key]
	if !held || away < shelf.usedMs(key, opened) {
		return ""
	}
	return settings.NamesCacheWhere
}

// Notes that a find named the ref, before its names are read, so that a full
// cache keeps them over the repos nobody asked for as recently.
func (self *EvsRepo) NamesSearched(ctx context.Context, refName []byte) {
	if self.client.settings.NamesCacheByteCount <= 0 {
		return
	}
	store, key, err := self.namesShelf(ctx, refName)
	if err != nil {
		return
	}
	self.client.namesCacheLock.Lock()
	defer self.client.namesCacheLock.Unlock()
	shelf := readFileNamesShelf(store)
	shelf.SearchedMs[key] = self.client.clock.Now().UnixMilli()
	// a find that names a repo again does not wait for this note
	_ = evsCacheWriteJson(store, fileNamesShelfName, shelf)
}

// The names' store and the ref's partition in it.
func (self *EvsRepo) namesShelf(ctx context.Context, refName []byte) (SidecarStore, string, error) {
	if self.client.args.Store == nil {
		return nil, "", ErrSidecarStoreAbsent
	}
	refId, err := newIndexEvsStore(self, refName, false).refId(ctx)
	if err != nil {
		return nil, "", err
	}
	store, err := self.client.args.Store.Directory("file-names", "search")
	return store, fileNamesCacheKey(self.repoId, refId), err
}

// Keeps whole partitions up to limit bytes, the repos opened or searched most
// recently first, and puts the others away. opened holds when each was last
// opened. A partition past the limit on its own is never kept. Answers what it
// put away, sorted.
func trimFileNamesCache(store SidecarStore, opened map[string]int64, limit, nowMs int64) []string {
	entries, err := store.List("")
	if err != nil {
		return nil
	}
	away := []string{}
	shelf := readFileNamesShelf(store)
	held := []SidecarStoreEntry{}
	for _, entry := range entries {
		if len(entry.Name) == sha256.Size*2 {
			held = append(held, entry)
		}
	}
	slices.SortFunc(held, func(a, b SidecarStoreEntry) int {
		return cmp.Or(cmp.Compare(shelf.usedMs(b.Name, opened), shelf.usedMs(a.Name, opened)), cmp.Compare(a.Name, b.Name))
	})
	for _, entry := range held {
		if 0 < entry.ByteCount && entry.ByteCount <= limit {
			limit -= entry.ByteCount
			delete(shelf.AwayMs, entry.Name)
			continue
		}
		if store.Remove(entry.Name) == nil {
			shelf.AwayMs[entry.Name] = max(nowMs, shelf.usedMs(entry.Name, opened))
			away = append(away, entry.Name)
		}
	}
	_ = evsCacheWriteJson(store, fileNamesShelfName, shelf)
	slices.Sort(away)
	return away
}
