//go:build !ios_extension

// The cache (§11.11's cache, evict and offline rows; D-EVS-76, D-CORE-24, FI-32's eviction clause; owner decision
// 816): on Community a device whose current store another device holds keeps what it reads and writes in that store
// in its sealed mirror, so a read finds it while the holder is away (evs_read_offline.go). There is no second mirror:
// the cache is a subtree of each repo's mirror directory (evs_mirror_layout.go), sealed by the same store under the
// same class, and the repo's Forget takes it with the mirror.
//
//	<evs component>/mirror/
//	  <repo>/cache/seg/<segment>                    a whole segment this device wrote, its SHA-256 its id
//	  <repo>/cache/rng/<segment>/<offset>-<length>  a range of a segment a read fetched: a key block or a record
//	  <repo>/cache/slot/<slot>                      a slot copy as the last read fetched it, replaced at each fetch
//	  <repo>/cache/inl/<sha256>                     an inline record's sealed body, cut from its version's entry
//	  <repo>/cache/ver/<name>                       a version a read verified: its statement and entry as evs served
//	                                                them, each inline record's body cut out to inl/, the head and
//	                                                erasure pin it was read at, and what its chain used; the name is
//	                                                keyed (cache/key), so none shows a path
//	  <repo>/cache/erased                           how far the repo's ERASEs are applied here: what one names leaves the
//	                                                cache (evs_mirror_cache_erased.go)
//	  <repo>/cache/dir/<name>                       a directory's listing a List verified: its rows' names and kinds,
//	                                                the head, erasure pin and read record it was listed at, replaced at
//	                                                each listing; keyed as ver/'s names are
//	  <repo>/cache/erasures                         the repo's ERASEs as the last read of its erasure ref verified them,
//	                                                without their keys, and the head read (evs_erase_offline.go)
//	  <repo>/cache/destroyed                        what this device learned was erased or dropped, and what of it is still
//	                                                to leave the cache (evs_mirror_cache_destroyed.go)
//	  cache/index/<page>                            the index: each file's size, coarse last access and pins
//	  cache/key                                     the key a version's name is keyed under, and the page count
//	  cache/offline                                 the repos the person keeps offline
//
// What it keeps:
//
//	read     ReadHead's and ReadVersion's reads that verified and reconstructed a version (evs_read.go): the version,
//	         and every segment range and slot its reply and its later rounds carried. A version under a prefix rule,
//	         a pending drop's, a collected one, and a provenance read whose push's record was not read are not kept
//	list     List's verified listing of a directory at the newest head (evs_list.go): its rows as evs folds them, which a
//	         List away from the holder answers from (evs_list_offline.go; QD-1886). A listing under a prefix rule, of
//	         the listeners kind, or asked by version is not kept
//	erased   ReadErasures' verified ERASEs, which keep an erased message out of the mail listed from the cache
//	write    each segment this device uploaded, once the holder's receipt held to it (evs_upload.go): written
//	         segments stay cached, clean, since the holder holds them
//	queued   a queued write's content, put with the queued pin by the write queue (storage-queue) and released once
//	         its push committed: never evicted, so a queue may pass the cap
//
// Only a client whose store is another device's caches (EvsClient.cacheHolder): the holder reads its own store, an
// island is the device's own, and Pro's and Team's hosted store keeps the mirror's rules as written, so every rule here
// is Community's.
//
// The index is sealed and paged: EvsSettings.CachePageCount pages, fixed when the cache is first made (cache/key), each
// a file of the entries whose key hashes to it, a version's by its path, so a path's versions share a page. An entry
// is its file's kind, repo and name, its size, its last access to EvsSettings.CacheAccessGranularity, and its pins.
// An entry is written before its file and taken away after it, so a kill leaves at worst an entry whose file is gone,
// which the next lookup or eviction drops; a page is rewritten whole, one at a time.
//
// Eviction (FI-32): past the cap the least recently used content that is clean and that nothing pins goes first,
// segments, ranges, inline records and slot copies alike, by last access, the oldest bucket first. Pinned are the
// statement and entry of the version each path's read record names (11.9's read records; heads and pins are the pin
// store's, never the cache's), its inline records being content that goes as any, the config and the other control
// repos (config, mailcfg,
// secret), each repo the person keeps offline, the search index's newest bucket of each path read, and a queued
// write. What a mount, a full sync or a durability mirror holds is the mirror's own families' (seg/, slot/, ...),
// which the cache neither evicts nor counts; a cached segment a sync needs moves into its family and leaves the cache
// (EvsMirror's segments). Cache-only objects count for no coverage: coverage reads the families and the mirror's
// state alone (evs_mirror_coverage.go).
//
// The cap: EvsSettings.CacheByteCount at first, D-CORE-24's 2 GiB on phones and browsers and none on desktops, then
// the person's choice, which storage.state keeps: a client starts at it (EvsClientArgs.CacheCap), the cache reads it as
// it opens, and the client's component takes it again at each generation and when the person changes it
// (followCacheCap). 0 is none. A lower cap evicts at once.
//
// Memory: a page at a time, every file streamed to or from a blob (§11.15's working set; owner decision 814). Safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol"
)

// Why a cached file stays past the cap (§11.11's evict row), a bit each: any bit keeps it.
type EvsCachePin uint32

const (
	// A queued write's content, not yet committed at the holder: never evicted, so a queue may pass the cap.
	EvsCachePinQueued EvsCachePin = 1 << iota
	// The version a path's read record names, the newest of the path this device read (11.9's read records).
	EvsCachePinRecord
	// A control repo's: the config, mailcfg and secret (§11.13.1).
	EvsCachePinControl
	// A repo the person keeps offline (DESIGN-UI.md's Keep offline; EvsClient.SetCacheKeepOffline).
	EvsCachePinOffline
	// The search index's newest bucket of a path this device read: an index file's newest version and what its
	// chain used.
	EvsCachePinSearch
)

// The cache's usage (§5.4's cache bytes; `ur storage status`, Storage().Status).
type EvsCacheUsage struct {
	// The client caches: its store is another device's.
	Active bool
	// The cap, 0 for none.
	CapByteCount int64
	// What the cache holds, all told; of it, what a pin keeps past the cap; and of that, a queued write's.
	ByteCount       int64
	PinnedByteCount int64
	QueuedByteCount int64
	FileCount       int
	// Of ByteCount and pinned, the bundled git's stores (git_store_directory.go), as last measured.
	GitStoreByteCount int64
}

// A cached file's kind.
type evsCacheKind byte

const (
	evsCacheSegment evsCacheKind = iota + 1
	evsCacheRange
	evsCacheSlot
	evsCacheVersion
	evsCacheInline
	evsCacheListing
	evsCacheErasures
)

// The cache's names: a repo's files under mirror/<repo>/cache/, the index and its own files under mirror/cache/.
const (
	evsCacheSegmentDirectory = "seg/"
	evsCacheRangeDirectory   = "rng/"
	evsCacheSlotDirectory    = "slot/"
	evsCacheVersionDirectory = "ver/"
	evsCacheInlineDirectory  = "inl/"
	evsCacheListingDirectory = "dir/"
	evsCacheErasuresName     = "erasures"
	evsCacheIndexDirectory   = "index/"
	evsCacheKeyName          = "key"
	evsCacheOfflineName      = "offline"
	// a page's first bytes
	evsCachePageMagic = "urc1"
	// the most pages a key's two bytes reach
	evsCacheMaxPageCount = 1 << 16
)

// A whole segment's name in its repo's cache.
func evsCacheSegmentName(segmentId []byte) string {
	return evsCacheSegmentDirectory + hex.EncodeToString(segmentId)
}

// A segment range's name: its segment, offset and length, so a lookup finds a range holding what it needs by name.
func evsCacheRangeName(segmentId []byte, offset uint32, length int64) string {
	return fmt.Sprintf("%s%s/%010d-%010d", evsCacheRangeDirectory, hex.EncodeToString(segmentId), offset, length)
}

// A range name's offset and length, false for a name evsCacheRangeName does not give.
func parseEvsCacheRangeName(name string) (uint32, int64, bool) {
	at := strings.LastIndexByte(name, '/')
	if at < 0 {
		return 0, 0, false
	}
	offsetText, lengthText, ok := strings.Cut(name[at+1:], "-")
	if !ok || len(offsetText) != 10 || len(lengthText) != 10 {
		return 0, 0, false
	}
	offset, err := strconv.ParseUint(offsetText, 10, 32)
	if err != nil {
		return 0, 0, false
	}
	length, err := strconv.ParseUint(lengthText, 10, 32)
	if err != nil || length == 0 {
		return 0, 0, false
	}
	return uint32(offset), int64(length), true
}

// A slot copy's name.
func evsCacheSlotName(slotId []byte) string {
	return evsCacheSlotDirectory + hex.EncodeToString(slotId)
}

// An inline record's name: its sealed body's SHA-256, so its bytes are its name's.
func evsCacheInlineName(body []byte) string {
	sum := sha256.Sum256(body)
	return evsCacheInlineDirectory + hex.EncodeToString(sum[:])
}

// One file the cache holds, as its index keeps it.
type evsCacheEntry struct {
	kind      evsCacheKind
	repoId    Id
	name      string
	byteCount int64
	// unix seconds, at the start of its access bucket
	accessed int64
	pins     EvsCachePin
	// a version's: its path's key and its version
	pathKey [16]byte
	version uint64
}

// A page's bytes: the magic, the count, then each entry.
func encodeEvsCachePage(entries []*evsCacheEntry) []byte {
	out := []byte(evsCachePageMagic)
	out = binary.AppendUvarint(out, uint64(len(entries)))
	for _, entry := range entries {
		out = append(out, byte(entry.kind))
		out = append(out, entry.repoId[:]...)
		out = binary.AppendUvarint(out, uint64(len(entry.name)))
		out = append(out, entry.name...)
		out = binary.AppendUvarint(out, uint64(entry.byteCount))
		out = binary.AppendVarint(out, entry.accessed)
		out = binary.AppendUvarint(out, uint64(entry.pins))
		if entry.kind == evsCacheVersion {
			out = append(out, entry.pathKey[:]...)
			out = binary.AppendUvarint(out, entry.version)
		}
	}
	return out
}

// The entries a page's bytes hold, refusing any bytes encodeEvsCachePage does not give.
func decodeEvsCachePage(data []byte) ([]*evsCacheEntry, error) {
	refused := fmt.Errorf("%w: a cache index page that does not parse", ErrSidecarStoreFailed)
	if !bytes.HasPrefix(data, []byte(evsCachePageMagic)) {
		return nil, refused
	}
	data = data[len(evsCachePageMagic):]
	uvarint := func() (uint64, bool) {
		value, n := binary.Uvarint(data)
		if n <= 0 {
			return 0, false
		}
		data = data[n:]
		return value, true
	}
	count, ok := uvarint()
	// an entry takes 21 bytes at the least, so a count past what is left is refused before anything is made
	if !ok || uint64(len(data))/21 < count {
		return nil, refused
	}
	entries := make([]*evsCacheEntry, 0, count)
	for i := uint64(0); i < count; i += 1 {
		if len(data) < 17 {
			return nil, refused
		}
		entry := &evsCacheEntry{kind: evsCacheKind(data[0])}
		copy(entry.repoId[:], data[1:17])
		data = data[17:]
		nameLength, ok := uvarint()
		if !ok || uint64(len(data)) < nameLength {
			return nil, refused
		}
		entry.name = string(data[:nameLength])
		data = data[nameLength:]
		byteCount, ok := uvarint()
		if !ok || math.MaxInt64 < byteCount {
			return nil, refused
		}
		entry.byteCount = int64(byteCount)
		accessed, n := binary.Varint(data)
		if n <= 0 {
			return nil, refused
		}
		data = data[n:]
		entry.accessed = accessed
		pins, ok := uvarint()
		if !ok || math.MaxUint32 < pins {
			return nil, refused
		}
		entry.pins = EvsCachePin(pins)
		switch entry.kind {
		case evsCacheVersion:
			if len(data) < 16 {
				return nil, refused
			}
			copy(entry.pathKey[:], data[:16])
			data = data[16:]
			if entry.version, ok = uvarint(); !ok {
				return nil, refused
			}
		case evsCacheSegment, evsCacheRange, evsCacheSlot, evsCacheInline, evsCacheListing, evsCacheErasures:
		default:
			return nil, refused
		}
		entries = append(entries, entry)
	}
	if len(data) != 0 {
		return nil, refused
	}
	return entries, nil
}

// What one page holds, kept in memory for every page: its counts, and the oldest access of an entry nothing pins,
// which eviction takes first.
type evsCachePageSummary struct {
	byteCount       int64
	pinnedByteCount int64
	queuedByteCount int64
	fileCount       int
	// math.MaxInt64 where nothing on the page may go
	oldest int64
}

// The summary of a page's entries.
func evsCachePageSummaryOf(entries []*evsCacheEntry) evsCachePageSummary {
	summary := evsCachePageSummary{oldest: math.MaxInt64}
	for _, entry := range entries {
		summary.byteCount += entry.byteCount
		summary.fileCount += 1
		if entry.pins != 0 {
			summary.pinnedByteCount += entry.byteCount
			if entry.pins&EvsCachePinQueued != 0 {
				summary.queuedByteCount += entry.byteCount
			}
			continue
		}
		summary.oldest = min(summary.oldest, entry.accessed)
	}
	return summary
}

// The cache's own file: the key a version's name is keyed under, and the page count the index was made with.
type evsCacheKeyRecord struct {
	Key               []byte `json:"key"`
	PageCount         int    `json:"page_count"`
	IndexedDropLayout bool   `json:"indexed_drop_layout,omitempty"`
}

// One client's cache: see the file header.
type evsMirrorCache struct {
	// the evs component's sealed directory
	component SidecarStore
	settings  *EvsSettings
	// the cap storage.state keeps (EvsClientArgs.CacheCap), nil for none kept
	chosenCap func() (int64, error)

	// held while the cap in force is read and set, so of two changes at once the later stays
	capLock sync.Mutex

	lock         sync.Mutex
	loaded       bool
	legacyDrops  bool
	capByteCount int64
	// what the device's git stores hold, counted against the cap beside total
	gitStoreByteCount int64
	key               []byte
	offline           map[Id]bool
	pages             []evsCachePageSummary
	total             evsCachePageSummary
	// what was destroyed of each repo, as its file holds it, the repos a read applies it to now, and when one where that
	// failed is tried again (evs_mirror_cache_destroyed.go)
	destroyed  map[Id]*evsCacheDestroyedRecord
	applying   map[Id]bool
	applyAfter map[Id]time.Time
	// the head of each repo's erasure ref through which its ERASEs are applied but for those that don't count in full
	// (evs_mirror_cache_erased.go)
	erasedHeldBack map[Id]evsCacheErased
	// the looks at what this device may read (cacheDropUnread), counted for the reads that begin; and the last one's: the
	// Genesis of the log it was judged by, and the repos it named readable
	unreadCount    atomic.Uint64
	unreadGenesis  []byte
	unreadReadable map[Id]bool
	// the reads waiting for an away holder now, and the last holder one waited for: under a lock of their own, so the
	// apps' status never waits out a copy into the cache
	waitLock    sync.Mutex
	waitCount   int
	waitHolder  *EvsHolderOfflineError
	waitChanged func()
	// holds one after a slot copy was put, for a pass over the network's ERASEs that found none (evs_mirror_cache_erased.go)
	slotAdded chan struct{}
}

// The client's cache, made at first use with the client's settings and store.
func (self *EvsClient) mirrorCache() *evsMirrorCache {
	self.partsLock.Lock()
	defer self.partsLock.Unlock()
	cache, ok := self.cache.(*evsMirrorCache)
	if !ok {
		cache = &evsMirrorCache{
			component: self.args.Store, settings: self.settings, chosenCap: self.args.CacheCap, capByteCount: self.cacheCapByteCount,
			slotAdded: make(chan struct{}, 1),
		}
		self.cache = cache
	}
	return cache
}

// Serializes initial key creation for clients opening the same cache concurrently.
var evsCacheKeyProvisionLock sync.Mutex

// The holder of the store this client reaches where it is another device (§11.11): the cache's and the offline
// reads' rule. False on Pro's and Team's hosted store, whose endpoint is not peer-authenticated, on an island and on
// the holder's own store, whose hints are this device's own.
func (self *EvsClient) cacheHolder() (Id, bool) {
	return self.cacheHolderOf(self.http.currentEndpoint())
}

// Identifies the holder of the endpoint used by the operation, even as the client changes stores.
func (self *EvsClient) cacheHolderOf(endpoint *evsHttpEndpoint) (Id, bool) {
	if !endpoint.peerAuthenticated {
		return Id{}, false
	}
	source, ok := endpoint.transport.(StorageHintSource)
	if !ok {
		return Id{}, false
	}
	holderId := source.HintHolderId()
	identity := self.args.Identity()
	if identity == nil || holderId == (Id{}) || holderId == identity.SidecarId {
		return Id{}, false
	}
	return holderId, true
}

// The pins a repo's every cached file takes from what the repo is: a control repo's. A repo the state does not hold
// takes none.
func (self *EvsClient) cacheRepoPins(repoId Id) EvsCachePin {
	state, err := self.verifier.config()
	if err != nil {
		return 0
	}
	repo := state.Repo(repoId)
	if repo == nil {
		return 0
	}
	switch repo.GetKind() {
	case protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_MAILCFG, protocol.RepoKind_REPO_KIND_SECRET:
		return EvsCachePinControl
	}
	return 0
}

// What the cache holds and its cap.
func (self *EvsClient) CacheUsage() (*EvsCacheUsage, error) {
	_, active := self.cacheHolder()
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if made, err := cache.loadIfMadeWithLock(); err != nil {
		return nil, err
	} else if !made {
		return &EvsCacheUsage{
			Active: active, CapByteCount: cache.capByteCount, ByteCount: cache.gitStoreByteCount, PinnedByteCount: cache.gitStoreByteCount,
			GitStoreByteCount: cache.gitStoreByteCount,
		}, nil
	}
	return &EvsCacheUsage{
		Active:            active,
		CapByteCount:      cache.capByteCount,
		ByteCount:         cache.total.byteCount + cache.gitStoreByteCount,
		PinnedByteCount:   cache.total.pinnedByteCount + cache.gitStoreByteCount,
		QueuedByteCount:   cache.total.queuedByteCount,
		FileCount:         cache.total.fileCount,
		GitStoreByteCount: cache.gitStoreByteCount,
	}, nil
}

// Counts the device's git stores against the cache's cap, each once whatever number of worktrees borrow it
// (DESIGN-COMPUTE §52.2's cap row): what is not pinned makes room for them at once.
func (self *EvsClient) countGitStores(byteCount int64) error {
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	grown := cache.gitStoreByteCount < byteCount
	cache.gitStoreByteCount = byteCount
	if !grown || cache.capByteCount == 0 {
		return nil
	}
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return err
	}
	_, err := cache.evictWithLock()
	return err
}

// Sets the cache's cap, the person's choice (storage.state's cache; `ur storage cache <size>|none`): 0 is none. A
// lower cap evicts at once, as far as what is not pinned goes.
func (self *EvsClient) SetCacheCap(byteCount int64) error {
	if byteCount < 0 {
		return fmt.Errorf("%w: a cache cap of %d bytes", errInvalidSettings, byteCount)
	}
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	cache.capByteCount = byteCount
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return err
	}
	_, err := cache.evictWithLock()
	return err
}

// Takes the cache cap in force as it stands now (EvsClientArgs.CacheCap). One that can't be read leaves the cap as it is.
func (self *EvsClient) followCacheCap() error {
	if self.args.CacheCap == nil {
		return nil
	}
	cache := self.mirrorCache()
	cache.capLock.Lock()
	defer cache.capLock.Unlock()
	byteCount, err := self.args.CacheCap()
	if err != nil {
		return err
	}
	return self.SetCacheCap(byteCount)
}

// Keeps a repo offline on this device, or stops (DESIGN-UI.md's Keep offline; §11.11's evict row): every file of it
// the cache holds and takes from now on is pinned while it is kept. Stopping evicts at once past the cap.
func (self *EvsClient) SetCacheKeepOffline(repoId Id, keep bool) error {
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if err := cache.loadWithLock(); err != nil {
		return err
	}
	if cache.offline[repoId] != keep {
		offline := map[Id]bool{}
		for id := range cache.offline {
			offline[id] = true
		}
		if keep {
			offline[repoId] = true
		} else {
			delete(offline, repoId)
		}
		// Rebuild the summaries from the durable choice before using them for eviction.
		cache.loaded = false
		if err := cache.writeOfflineWithLock(offline); err != nil {
			return err
		}
		if err := cache.loadWithLock(); err != nil {
			return err
		}
	}
	_, err := cache.evictWithLock()
	return err
}

// Whether a repo is kept offline.
func (self *EvsClient) CacheKeptOffline(repoId Id) (bool, error) {
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return false, err
	}
	return cache.offline[repoId], nil
}

// The repos kept offline, in id order; none where nothing was ever cached.
func (self *EvsClient) CacheKeptOfflineRepos() ([]Id, error) {
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	repoIds := []Id{}
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return repoIds, err
	}
	for repoId := range cache.offline {
		repoIds = append(repoIds, repoId)
	}
	slices.SortFunc(repoIds, func(a Id, b Id) int { return a.Cmp(b) })
	return repoIds, nil
}

// The storage status's cache fields from this client's cache (§5.4's SidecarStorageState.CacheBytes): a
// StorageStatusSource the composition registers beside the client ("cache"), whose cap storage.state gives.
func (self *EvsClient) FillCacheStatus(state *SidecarStorageState) {
	usage, err := self.CacheUsage()
	if err != nil {
		self.log.Warningf("[evs]the cache's usage: %v", err)
		return
	}
	state.CacheBytes = usage.ByteCount
}

// The reads waiting for the store's holder now, and the holder the last of them waited for: what the apps show as
// "on <Holder>, offline" (§11.11's offline row). nil and 0 while none waits.
func (self *EvsClient) OfflineWaits() (*EvsHolderOfflineError, int) {
	cache := self.mirrorCache()
	cache.waitLock.Lock()
	defer cache.waitLock.Unlock()
	if cache.waitCount == 0 {
		return nil, 0
	}
	holder := *cache.waitHolder
	return &holder, cache.waitCount
}

// Called at each start and end of a read's wait for the holder, on a goroutine of the read's, never under a lock: the
// composition raises the storage event from it. nil for none.
func (self *EvsClient) SetOfflineWaitsChanged(changed func()) {
	cache := self.mirrorCache()
	cache.waitLock.Lock()
	defer cache.waitLock.Unlock()
	cache.waitChanged = changed
}

// Counts a read waiting for offline's holder, until the answer's end is called.
func (self *EvsClient) noteOfflineWait(offline *EvsHolderOfflineError) func() {
	cache := self.mirrorCache()
	changed := func() func() {
		cache.waitLock.Lock()
		defer cache.waitLock.Unlock()
		cache.waitCount += 1
		cache.waitHolder = offline
		return cache.waitChanged
	}()
	if changed != nil {
		changed()
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			changed := func() func() {
				cache.waitLock.Lock()
				defer cache.waitLock.Unlock()
				cache.waitCount -= 1
				return cache.waitChanged
			}()
			if changed != nil {
				changed()
			}
		})
	}
}

// The cache's own directory, mirror/cache.
func (self *evsMirrorCache) root() (SidecarStore, error) {
	return self.component.Directory(evsMirrorDirectory+"/"+evsMirrorCacheDirectory, "")
}

// A repo's cache, mirror/<repo>/cache.
func (self *evsMirrorCache) repoStore(repoId Id) (SidecarStore, error) {
	return self.component.Directory(evsMirrorDirectory+"/"+evsUrlId(repoId)+"/"+evsMirrorCacheDirectory, "")
}

// loadWithLock for a cache that may never have been made: false, with nothing written, where its key is not there, as
// on Pro's and Team's hosted store and on a device that never cached, the cache then holding nothing. What only reads
// the cache or moves out of it loads so, and what puts a file in it makes it (loadWithLock).
func (self *evsMirrorCache) loadIfMadeWithLock() (bool, error) {
	if self.loaded {
		return true, nil
	}
	root, err := self.root()
	if err != nil {
		return false, err
	}
	record, err := evsCacheReadJson[evsCacheKeyRecord](root, evsCacheKeyName)
	if err != nil || record == nil {
		return false, err
	}
	return true, self.loadWithLock()
}

// Reads the key, the repos kept offline and every page's summary, once, making the key where the cache is new.
func (self *evsMirrorCache) loadWithLock() error {
	if self.loaded {
		return nil
	}
	root, err := self.root()
	if err != nil {
		return err
	}
	record, err := self.cacheKeyRecord(root)
	if err != nil {
		return err
	}
	if len(record.Key) != 32 || record.PageCount < 1 || evsCacheMaxPageCount < record.PageCount {
		return fmt.Errorf("%w: the cache's key", ErrSidecarStoreFailed)
	}
	offlineIds, err := evsCacheReadJson[[]string](root, evsCacheOfflineName)
	if err != nil {
		return err
	}
	offline := map[Id]bool{}
	if offlineIds != nil {
		for _, text := range *offlineIds {
			repoId, err := ParseId(text)
			if err != nil {
				return fmt.Errorf("%w: a repo the cache keeps offline", ErrSidecarStoreFailed)
			}
			offline[repoId] = true
		}
	}
	// DROP scans and mirror publications use the key and layout without holding the page lock.
	// A reload of the offline choices must leave both immutable for the life of this cache.
	legacyDrops := !record.IndexedDropLayout
	if self.key == nil {
		self.key = record.Key
		self.legacyDrops = legacyDrops
	} else if !bytes.Equal(self.key, record.Key) || self.legacyDrops != legacyDrops {
		return fmt.Errorf("%w: the cache key or DROP layout changed during reload", ErrSidecarStoreFailed)
	}
	self.offline = offline
	self.pages = make([]evsCachePageSummary, record.PageCount)
	self.total = evsCachePageSummary{}
	for page := range self.pages {
		entries, err := self.readPage(page)
		if err != nil {
			return err
		}
		self.setSummaryWithLock(page, evsCachePageSummaryOf(entries))
	}
	if self.chosenCap != nil {
		// a choice that cannot be read leaves the cap as it was
		if byteCount, err := self.chosenCap(); err == nil {
			self.capByteCount = byteCount
		}
	}
	self.loaded = true
	return nil
}

// Reads or provisions the one HMAC key shared by clients of this cache's sealed store.
func (self *evsMirrorCache) cacheKeyRecord(root SidecarStore) (*evsCacheKeyRecord, error) {
	evsCacheKeyProvisionLock.Lock()
	defer evsCacheKeyProvisionLock.Unlock()
	record, err := evsCacheReadJson[evsCacheKeyRecord](root, evsCacheKeyName)
	if err != nil || record != nil {
		return record, err
	}
	pageCount := min(max(self.settings.CachePageCount, 1), evsCacheMaxPageCount)
	record = &evsCacheKeyRecord{Key: make([]byte, 32), PageCount: pageCount, IndexedDropLayout: true}
	if _, err := cryptorand.Read(record.Key); err != nil {
		return nil, err
	}
	return record, evsCacheWriteJson(root, evsCacheKeyName, record)
}

// A small sealed JSON file of root's, nil where there is none.
func evsCacheReadJson[T any](root SidecarStore, name string) (*T, error) {
	return evsCacheReadJsonOrEmpty[T](root, name, false)
}

// Legacy cancellation markers alone could be authenticated, zero-length files.
func evsCacheReadJsonOrEmpty[T any](root SidecarStore, name string, allowEmpty bool) (*T, error) {
	reader, err := root.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	const maxByteCount = 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(reader, maxByteCount+1))
	if err != nil {
		return nil, err
	}
	value := new(T)
	if allowEmpty && len(data) == 0 {
		return value, nil
	}
	if len(data) > maxByteCount || json.Unmarshal(data, value) != nil {
		return nil, fmt.Errorf("%w: the cache's %s", ErrSidecarStoreFailed, name)
	}
	return value, nil
}

// Replaces a small sealed JSON file of root's, durably.
func evsCacheWriteJson(root SidecarStore, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return evsCacheWriteBytes(root, name, data)
}

// Replaces a file of store's with data, durably.
func evsCacheWriteBytes(store SidecarStore, name string, data []byte) error {
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Keeps the repos kept offline.
func (self *evsMirrorCache) writeOfflineWithLock(offline map[Id]bool) error {
	root, err := self.root()
	if err != nil {
		return err
	}
	ids := []string{}
	for repoId := range offline {
		ids = append(ids, repoId.String())
	}
	slices.Sort(ids)
	return evsCacheWriteJson(root, evsCacheOfflineName, ids)
}

// The name of a page's file.
func evsCachePageName(page int) string {
	return fmt.Sprintf("%s%04x", evsCacheIndexDirectory, page)
}

// A page's entries, none where it has no file.
func (self *evsMirrorCache) readPage(page int) ([]*evsCacheEntry, error) {
	root, err := self.root()
	if err != nil {
		return nil, err
	}
	reader, err := root.Open(evsCachePageName(page))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	entries, err := decodeEvsCachePage(data)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		// The repo's choice lives in one file. Pages written before it changed may carry an older pin.
		entry.pins &^= EvsCachePinOffline
		if self.offline[entry.repoId] {
			entry.pins |= EvsCachePinOffline
		}
	}
	return entries, nil
}

// Replaces a page, its file gone where it holds nothing, and its summary with it.
func (self *evsMirrorCache) writePageWithLock(page int, entries []*evsCacheEntry) error {
	root, err := self.root()
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		err = root.Remove(evsCachePageName(page))
	} else {
		err = evsCacheWriteBytes(root, evsCachePageName(page), encodeEvsCachePage(entries))
	}
	if err != nil {
		return err
	}
	self.setSummaryWithLock(page, evsCachePageSummaryOf(entries))
	return nil
}

// Takes a page's summary in place of the one held, moving the totals by the difference.
func (self *evsMirrorCache) setSummaryWithLock(page int, summary evsCachePageSummary) {
	held := self.pages[page]
	self.total.byteCount += summary.byteCount - held.byteCount
	self.total.pinnedByteCount += summary.pinnedByteCount - held.pinnedByteCount
	self.total.queuedByteCount += summary.queuedByteCount - held.queuedByteCount
	self.total.fileCount += summary.fileCount - held.fileCount
	self.pages[page] = summary
}

// The page an object's entry is on.
func (self *evsMirrorCache) objectPage(repoId Id, name string) int {
	digest := sha256.New()
	digest.Write(repoId[:])
	digest.Write([]byte(name))
	return int(binary.BigEndian.Uint16(digest.Sum(nil)[:2])) % len(self.pages)
}

// The page a path's versions are on.
func (self *evsMirrorCache) pathPage(pathKey [16]byte) int {
	return int(binary.BigEndian.Uint16(pathKey[:2])) % len(self.pages)
}

// A path's key: keyed, so no name or index entry shows the path (I-13).
func (self *evsMirrorCache) pathKeyOf(repoId Id, refId Id, path string) [16]byte {
	mac := hmac.New(sha256.New, self.key)
	mac.Write([]byte("evs cache path"))
	mac.Write(repoId[:])
	mac.Write(refId[:])
	mac.Write([]byte(path))
	return [16]byte(mac.Sum(nil)[:16])
}

// A version's name in its repo's cache.
func (self *evsMirrorCache) versionName(pathKey [16]byte, version uint64) string {
	mac := hmac.New(sha256.New, self.key)
	mac.Write([]byte("evs cache version"))
	mac.Write(pathKey[:])
	mac.Write(binary.BigEndian.AppendUint64(nil, version))
	return evsCacheVersionDirectory + hex.EncodeToString(mac.Sum(nil)[:16])
}

// The start of now's access bucket.
func (self *evsMirrorCache) accessedAt(now time.Time) int64 {
	granularity := max(int64(self.settings.CacheAccessGranularity/time.Second), 1)
	seconds := now.Unix()
	return seconds - seconds%granularity
}

// The entry of a file, its index in its page's entries and the page's entries, -1 for none.
func evsCacheFind(entries []*evsCacheEntry, repoId Id, name string) int {
	return slices.IndexFunc(entries, func(entry *evsCacheEntry) bool {
		return entry.repoId == repoId && entry.name == name
	})
}

// Keeps a file in repo's cache: its entry first, then the file, which write writes, byteCount bytes long. A segment,
// range or inline record is only touched when its file is present, since its bytes are its name's. Pins add to
// what the entry holds. A failed write of a new file takes its entry away.
func (self *evsMirrorCache) putWithLock(repoId Id, entry *evsCacheEntry, now time.Time, write func(writer io.Writer) error) error {
	page := self.objectPage(repoId, entry.name)
	if entry.kind == evsCacheVersion {
		page = self.pathPage(entry.pathKey)
	}
	entries, err := self.readPage(page)
	if err != nil {
		return err
	}
	accessed := self.accessedAt(now)
	index := evsCacheFind(entries, repoId, entry.name)
	var previous *evsCacheEntry
	if 0 <= index {
		held := entries[index]
		exists, err := self.fileExists(repoId, entry.name)
		if err != nil {
			return err
		}
		immutable := entry.kind == evsCacheSegment || entry.kind == evsCacheRange || entry.kind == evsCacheInline
		switch {
		case exists && immutable:
			if accessed <= held.accessed && held.pins|entry.pins == held.pins {
				return nil
			}
			held.accessed = max(held.accessed, accessed)
			held.pins |= entry.pins
			return self.writePageWithLock(page, entries)
		case exists:
			saved := *held
			previous = &saved
		}
		held.byteCount, held.accessed, held.pins = entry.byteCount, max(held.accessed, accessed), held.pins|entry.pins
		held.pathKey, held.version = entry.pathKey, entry.version
	} else {
		added := *entry
		added.repoId, added.accessed = repoId, accessed
		entries = append(entries, &added)
	}
	if err := self.writePageWithLock(page, entries); err != nil {
		return err
	}
	if err := self.writeFile(repoId, entry.name, write); err != nil {
		if previous != nil {
			// A failed replacement can leave the prior sealed file readable.
			entries[index] = previous
			return errors.Join(err, self.writePageWithLock(page, entries))
		}
		if dropErr := self.removeWithLock(repoId, entry.name, page); dropErr != nil {
			return errors.Join(err, dropErr)
		}
		return err
	}
	return nil
}

// Checks that an indexed file still opens after an interrupted cache write.
func (self *evsMirrorCache) fileExists(repoId Id, name string) (bool, error) {
	store, err := self.repoStore(repoId)
	if err != nil {
		return false, err
	}
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, reader.Close()
}

// Writes a file of repo's cache through write, durably.
func (self *evsMirrorCache) writeFile(repoId Id, name string, write func(writer io.Writer) error) error {
	store, err := self.repoStore(repoId)
	if err != nil {
		return err
	}
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if err := write(writer); err != nil {
		return err
	}
	return writer.Commit()
}

// Takes a file and then its entry away. Nothing there is not an error.
func (self *evsMirrorCache) removeWithLock(repoId Id, name string, page int) error {
	store, err := self.repoStore(repoId)
	if err != nil {
		return err
	}
	if err := store.Remove(name); err != nil {
		return err
	}
	entries, err := self.readPage(page)
	if err != nil {
		return err
	}
	index := evsCacheFind(entries, repoId, name)
	if index < 0 {
		return nil
	}
	return self.writePageWithLock(page, slices.Delete(entries, index, index+1))
}

// Moves the access of files that were read to now's bucket, where it moved, a page written at most once a bucket.
func (self *evsMirrorCache) touchWithLock(repoId Id, names []string, now time.Time) error {
	accessed := self.accessedAt(now)
	pages := map[int][]string{}
	for _, name := range names {
		page := self.objectPage(repoId, name)
		pages[page] = append(pages[page], name)
	}
	for page, pageNames := range pages {
		entries, err := self.readPage(page)
		if err != nil {
			return err
		}
		changed := false
		for _, name := range pageNames {
			if index := evsCacheFind(entries, repoId, name); 0 <= index && entries[index].accessed < accessed {
				entries[index].accessed, changed = accessed, true
			}
		}
		if changed {
			if err := self.writePageWithLock(page, entries); err != nil {
				return err
			}
		}
	}
	return nil
}

// Moves a version's access to now's bucket, where it moved.
func (self *evsMirrorCache) touchVersionWithLock(repoId Id, refId Id, path string, version uint64, now time.Time) error {
	pathKey := self.pathKeyOf(repoId, refId, path)
	name := self.versionName(pathKey, version)
	page := self.pathPage(pathKey)
	entries, err := self.readPage(page)
	if err != nil {
		return err
	}
	accessed := self.accessedAt(now)
	if index := evsCacheFind(entries, repoId, name); 0 <= index && entries[index].accessed < accessed {
		entries[index].accessed = accessed
		return self.writePageWithLock(page, entries)
	}
	return nil
}

// Takes pins off files of repo's, each where it is held.
func (self *evsMirrorCache) unpinWithLock(repoId Id, names []string, pins EvsCachePin) error {
	pages := map[int][]string{}
	for _, name := range names {
		page := self.objectPage(repoId, name)
		pages[page] = append(pages[page], name)
	}
	for page, pageNames := range pages {
		entries, err := self.readPage(page)
		if err != nil {
			return err
		}
		changed := false
		for _, name := range pageNames {
			if index := evsCacheFind(entries, repoId, name); 0 <= index && entries[index].pins&pins != 0 {
				entries[index].pins &^= pins
				changed = true
			}
		}
		if changed {
			if err := self.writePageWithLock(page, entries); err != nil {
				return err
			}
		}
	}
	return nil
}

// Whether an object is held. Discard an entry left without its file by an interrupted write or eviction.
func (self *evsMirrorCache) heldWithLock(repoId Id, name string) (bool, error) {
	page := self.objectPage(repoId, name)
	entries, err := self.readPage(page)
	if err != nil {
		return false, err
	}
	index := evsCacheFind(entries, repoId, name)
	if index < 0 {
		return false, nil
	}
	exists, err := self.fileExists(repoId, name)
	if err != nil || exists {
		return exists, err
	}
	return false, self.writePageWithLock(page, slices.Delete(entries, index, index+1))
}

// Past the cap, takes the least recently used files nothing pins away, the page holding the oldest such access first
// and from it that access bucket's files, until the cache is within its cap or nothing is left that may go: pinned
// files, a queue's among them, may hold it past its cap (§11.11's evict row). Answers how many files went.
func (self *evsMirrorCache) evictWithLock() (int, error) {
	evicted := 0
	for 0 < self.capByteCount && self.capByteCount < self.total.byteCount+self.gitStoreByteCount {
		page, oldest := -1, int64(math.MaxInt64)
		for index, summary := range self.pages {
			if summary.oldest < oldest {
				page, oldest = index, summary.oldest
			}
		}
		if page < 0 {
			return evicted, nil
		}
		entries, err := self.readPage(page)
		if err != nil {
			return evicted, err
		}
		store := map[Id]SidecarStore{}
		over := self.total.byteCount + self.gitStoreByteCount - self.capByteCount
		kept := make([]*evsCacheEntry, 0, len(entries))
		for index, entry := range entries {
			if 0 < over && entry.pins == 0 && entry.accessed <= oldest {
				repoStore := store[entry.repoId]
				if repoStore == nil {
					if repoStore, err = self.repoStore(entry.repoId); err != nil {
						return evicted, errors.Join(err, self.writePageWithLock(page, append(kept, entries[index:]...)))
					}
					store[entry.repoId] = repoStore
				}
				if err := repoStore.Remove(entry.name); err != nil {
					// what went so far leaves the index with its files
					return evicted, errors.Join(err, self.writePageWithLock(page, append(kept, entries[index:]...)))
				}
				over -= entry.byteCount
				evicted += 1
				continue
			}
			kept = append(kept, entry)
		}
		// a page whose summary named an access none of its entries holds is summarized again, so the loop moves on
		if err := self.writePageWithLock(page, kept); err != nil {
			return evicted, err
		}
	}
	return evicted, nil
}

// The selected holder and the Genesis its evs/store link authenticated. Both can change during a migration.
type evsCacheStoreRef struct {
	HolderId      Id                `json:"holder_id"`
	GenesisSha256 [sha256.Size]byte `json:"genesis_sha256"`
}

// A repo's record in its cache's directory: how far its ERASEs are applied to the cache (evs_mirror_cache_erased.go). The
// ERASEs themselves are evsCacheErasuresName's.
const evsCacheErasedName = "erased"

// A place in the erasure ref's history: the version, and the chain there, by which another history shows.
type evsCacheErased struct {
	Version uint64            `json:"version"`
	Chain   [sha256.Size]byte `json:"chain"`
}

// How far the repo's ERASEs are applied to the cache, nil where none are or the record does not read. Taken before
// what it answers for is looked up: the record is written after what the ERASEs name is gone.
func (self *evsMirrorCache) erasedThrough(repoId Id) *evsCacheErased {
	store, err := self.repoStore(repoId)
	if err != nil {
		return nil
	}
	erased, err := evsCacheReadJson[evsCacheErased](store, evsCacheErasedName)
	if err != nil {
		return nil
	}
	return erased
}

// Whether no ERASE through pin, the erasure ref's, names what this was read with: it was read at that pin, or the
// cache had let go of all those ERASEs name before it was looked up. A pin that a reseed lowered vouches for its own
// reads alone, since an earlier one may be of the history lost.
func (self *evsCachedVersion) matchesErasurePin(pin *EvsPin) bool {
	switch {
	case pin == nil:
		return self.erasureVersion == 0 && self.erasureChain == nil
	case self.erasureVersion == pin.Version && self.erasureChain != nil:
		return *self.erasureChain == pin.Chain
	case pin.Loss != nil:
		return false
	case pin.Version == 0:
		// read before anything asked for the ref, which holds nothing
		return true
	}
	return self.erased != nil && *self.erased == evsCacheErased{Version: pin.Version, Chain: pin.Chain} &&
		self.erasureVersion < pin.Version
}

// Whether other names the same store, whichever device holds it. A store that moved whole keeps its Genesis, its repos'
// ids and their histories (§11.13.1's move row), and a device goes over to a holder only once it verified that Genesis
// there, so what waits for the store is delivered to the device that holds it now.
func (self evsCacheStoreRef) sameStore(other evsCacheStoreRef) bool {
	return self.GenesisSha256 == other.GenesisSha256
}

// A version a read verified, as the cache keeps it: what an offline read reconstructs from (evs_read_offline.go).
type evsCachedVersion struct {
	refId          Id
	path           string
	version        uint64
	commitVersion  uint64
	headVersion    uint64
	headChain      [sha256.Size]byte
	reseedId       []byte
	excludedDropId *Id
	store          evsCacheStoreRef
	changePath     [][]byte
	// the statement and entry as evs served them and the read verified them
	statement []byte
	entry     []byte
	// where the entry's inline records' bodies lie in it, each kept as a file of its own the cache may evict
	inline []evsCachedInline
	// the erasure ref's pin before it was read: missing chain for a read made before any erasure pin
	erasureVersion uint64
	erasureChain   *[sha256.Size]byte
	// how far the repo's ERASEs were applied to the cache before this was looked up, nil for none; never stored with it
	erased *evsCacheErased
	// read with its push's provenance, nil where the push gave none
	provenanceRead bool
	provenance     *EvsPushProvenance
	// the cache's names of what its chain used
	objects  []string
	cachedAt time.Time
}

// A cached version's stored form.
type evsCachedVersionRecord struct {
	RefId          string            `json:"ref_id"`
	Path           string            `json:"path"`
	Version        uint64            `json:"version"`
	CommitVersion  uint64            `json:"commit_version"`
	HeadVersion    uint64            `json:"head_version"`
	HeadChain      [sha256.Size]byte `json:"head_chain"`
	ReseedId       []byte            `json:"reseed_id,omitempty"`
	ExcludedDropId *Id               `json:"excluded_drop_id,omitempty"`
	Statement      []byte            `json:"statement"`
	Store          evsCacheStoreRef  `json:"store"`
	ChangePath     [][]byte          `json:"change_path,omitempty"`
	// the entry with each inline record's body cut out, Inline saying where each was, and the whole entry's SHA-256
	Entry          []byte               `json:"entry"`
	Inline         []evsCachedInline    `json:"inline,omitempty"`
	EntrySha256    []byte               `json:"entry_sha256"`
	ErasureVersion uint64               `json:"erasure_version"`
	ErasureChain   *[sha256.Size]byte   `json:"erasure_chain,omitempty"`
	ProvenanceRead bool                 `json:"provenance_read"`
	Provenance     *evsCachedProvenance `json:"provenance,omitempty"`
	Objects        []string             `json:"objects"`
	CachedAtMs     int64                `json:"cached_at_ms"`
}

// An inline record's body in a cached version's entry: where it lies in the entry's bytes, and its file.
type evsCachedInline struct {
	Offset int    `json:"offset"`
	Length int    `json:"length"`
	Name   string `json:"name"`
}

// A push's provenance as a cached version keeps it.
type evsCachedProvenance struct {
	State      int    `json:"state"`
	AgentId    string `json:"agent_id,omitempty"`
	Tainted    bool   `json:"tainted"`
	LimitedUse bool   `json:"limited_use"`
	Imported   bool   `json:"imported"`
	Refused    bool   `json:"refused"`
}

// The stored form of a cached version: its entry with each inline record's body cut out.
func (self *evsCachedVersion) record() *evsCachedVersionRecord {
	entry := self.entry
	if 0 < len(self.inline) {
		entry = make([]byte, 0, len(self.entry))
		at := 0
		for _, inline := range self.inline {
			entry = append(entry, self.entry[at:inline.Offset]...)
			at = inline.Offset + inline.Length
		}
		entry = append(entry, self.entry[at:]...)
	}
	sum := sha256.Sum256(self.entry)
	record := &evsCachedVersionRecord{
		RefId: self.refId.String(), Path: self.path, Version: self.version, CommitVersion: self.commitVersion,
		HeadVersion: self.headVersion, HeadChain: self.headChain, ReseedId: self.reseedId, ExcludedDropId: self.excludedDropId,
		Statement: self.statement, Entry: entry, Inline: self.inline, EntrySha256: sum[:],
		Store: self.store, ChangePath: self.changePath, ErasureVersion: self.erasureVersion, ErasureChain: self.erasureChain,
		ProvenanceRead: self.provenanceRead, Objects: self.objects, CachedAtMs: self.cachedAt.UnixMilli(),
	}
	if provenance := self.provenance; provenance != nil {
		record.Provenance = &evsCachedProvenance{
			State: int(provenance.State), Tainted: provenance.Tainted, LimitedUse: provenance.LimitedUse,
			Imported: provenance.Imported, Refused: provenance.Refused,
		}
		if provenance.AgentId != nil {
			record.Provenance.AgentId = provenance.AgentId.String()
		}
	}
	return record
}

// The cached version a stored record gives.
func (self *evsCachedVersionRecord) cached() (*evsCachedVersion, error) {
	refId, err := ParseId(self.RefId)
	if err != nil {
		return nil, fmt.Errorf("%w: a cached version's ref", ErrSidecarStoreFailed)
	}
	cached := &evsCachedVersion{
		refId: refId, path: self.Path, version: self.Version, commitVersion: self.CommitVersion, headVersion: self.HeadVersion,
		headChain: self.HeadChain, reseedId: self.ReseedId, excludedDropId: self.ExcludedDropId,
		statement: self.Statement, entry: self.Entry, inline: self.Inline, erasureVersion: self.ErasureVersion,
		store: self.Store, changePath: self.ChangePath, erasureChain: self.ErasureChain,
		provenanceRead: self.ProvenanceRead, objects: self.Objects,
		cachedAt: time.UnixMilli(self.CachedAtMs).UTC(),
	}
	if provenance := self.Provenance; provenance != nil {
		cached.provenance = &EvsPushProvenance{
			State: EvsPushProvenanceState(provenance.State), Tainted: provenance.Tainted, LimitedUse: provenance.LimitedUse,
			Imported: provenance.Imported, Refused: provenance.Refused,
		}
		if provenance.AgentId != "" {
			agentId, err := ParseId(provenance.AgentId)
			if err != nil {
				return nil, fmt.Errorf("%w: a cached version's agent", ErrSidecarStoreFailed)
			}
			cached.provenance.AgentId = &agentId
		}
	}
	return cached, nil
}

// The version of a path the cache holds, nil where it holds none. A version whose file is gone, a kill's or a
// Forget's, has its entry dropped.
func (self *evsMirrorCache) versionWithLock(repoId Id, refId Id, path string, version uint64) (*evsCachedVersion, string, error) {
	pathKey := self.pathKeyOf(repoId, refId, path)
	name := self.versionName(pathKey, version)
	page := self.pathPage(pathKey)
	record, err := self.versionRecordWithLock(repoId, name, page)
	if err != nil || record == nil {
		return nil, "", err
	}
	cached, err := record.cached()
	if err != nil {
		return nil, "", err
	}
	if cached.refId != refId || cached.path != path || cached.version != version {
		return nil, "", fmt.Errorf("%w: a cached version under another's name", ErrSidecarStoreFailed)
	}
	store, err := self.repoStore(repoId)
	if err != nil {
		return nil, "", err
	}
	entry, ok, err := self.spliceWithLock(repoId, store, record)
	if err != nil || !ok {
		return nil, "", err
	}
	cached.entry = entry
	return cached, name, nil
}

// Reads sealed version metadata independently of its evictable inline records.
func (self *evsMirrorCache) versionRecordWithLock(repoId Id, name string, page int) (*evsCachedVersionRecord, error) {
	entries, err := self.readPage(page)
	if err != nil {
		return nil, err
	}
	if evsCacheFind(entries, repoId, name) < 0 {
		return nil, nil
	}
	store, err := self.repoStore(repoId)
	if err != nil {
		return nil, err
	}
	record, err := evsCacheReadVersionRecord(store, name)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, self.removeWithLock(repoId, name, page)
	}
	return record, nil
}

// A cached version's whole entry: its stored bytes with each inline record's body put back where it lay, false where
// the cache evicted one, whose entry the lookup drops where its file is gone.
func (self *evsMirrorCache) spliceWithLock(repoId Id, store SidecarStore, record *evsCachedVersionRecord) ([]byte, bool, error) {
	refused := fmt.Errorf("%w: a cached version's entry that does not splice", ErrSidecarStoreFailed)
	entry := make([]byte, 0, len(record.Entry))
	at, end := 0, 0
	for _, inline := range record.Inline {
		gap := inline.Offset - end
		if gap < 0 || inline.Length <= 0 || len(record.Entry) < at+gap || !strings.HasPrefix(inline.Name, evsCacheInlineDirectory) {
			return nil, false, refused
		}
		entry = append(entry, record.Entry[at:at+gap]...)
		at += gap
		reader, err := store.Open(inline.Name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			return nil, false, self.removeWithLock(repoId, inline.Name, self.objectPage(repoId, inline.Name))
		}
		if err != nil {
			return nil, false, err
		}
		body, err := io.ReadAll(io.LimitReader(reader, int64(inline.Length)+1))
		reader.Close()
		if err != nil {
			return nil, false, err
		}
		if len(body) != inline.Length || evsCacheInlineName(body) != inline.Name {
			return nil, false, refused
		}
		entry = append(entry, body...)
		end = inline.Offset + inline.Length
	}
	entry = append(entry, record.Entry[at:]...)
	if sum := sha256.Sum256(entry); !bytes.Equal(sum[:], record.EntrySha256) {
		return nil, false, refused
	}
	return entry, true, nil
}

// The fields an inline record's body lies in: an entry's chain (EvsEntryVersion.chain) and a locator's inline record
// (EvsLocator.inline), as the generated descriptors number them.
func evsInlineRecordFields() (protowire.Number, protowire.Number) {
	chain := (&protocol.EvsEntryVersion{}).ProtoReflect().Descriptor().Fields().ByName("chain").Number()
	inline := (&protocol.EvsLocator{}).ProtoReflect().Descriptor().Fields().ByName("inline").Number()
	return protowire.Number(chain), protowire.Number(inline)
}

// Where an entry's inline records' bodies lie in its bytes, in order: each chain locator's inline field's value.
func evsEntryInlineRecords(entryBytes []byte) ([]evsCachedInline, error) {
	refused := fmt.Errorf("%w: an entry that does not parse", ErrEvsReplyInvalid)
	chainField, inlineField := evsInlineRecordFields()
	inline := []evsCachedInline{}
	for at := 0; at < len(entryBytes); {
		number, kind, n := protowire.ConsumeTag(entryBytes[at:])
		if n < 0 {
			return nil, refused
		}
		at += n
		if number != chainField || kind != protowire.BytesType {
			if n = protowire.ConsumeFieldValue(number, kind, entryBytes[at:]); n < 0 {
				return nil, refused
			}
			at += n
			continue
		}
		locator, n := protowire.ConsumeBytes(entryBytes[at:])
		if n < 0 {
			return nil, refused
		}
		start := at + n - len(locator)
		at += n
		for inner := 0; inner < len(locator); {
			innerNumber, innerKind, m := protowire.ConsumeTag(locator[inner:])
			if m < 0 {
				return nil, refused
			}
			inner += m
			if innerNumber != inlineField || innerKind != protowire.BytesType {
				if m = protowire.ConsumeFieldValue(innerNumber, innerKind, locator[inner:]); m < 0 {
					return nil, refused
				}
				inner += m
				continue
			}
			body, m := protowire.ConsumeBytes(locator[inner:])
			if m < 0 {
				return nil, refused
			}
			if 0 < len(body) {
				offset := start + inner + m - len(body)
				inline = append(inline, evsCachedInline{Offset: offset, Length: len(body), Name: evsCacheInlineName(body)})
			}
			inner += m
		}
	}
	return inline, nil
}

// Keeps a version a read verified, with pins, and answers whether it is the newest of its path the cache holds,
// which the read record names, and the objects the version it took the record pin from had used. The versions of
// the path below it lose the record pin.
func (self *evsMirrorCache) putVersionWithLock(repoId Id, cached *evsCachedVersion, pins EvsCachePin, now time.Time) (bool, []string, error) {
	pathKey := self.pathKeyOf(repoId, cached.refId, cached.path)
	name := self.versionName(pathKey, cached.version)
	page := self.pathPage(pathKey)
	entries, err := self.readPage(page)
	if err != nil {
		return false, nil, err
	}
	newest := true
	lowered := []*evsCacheEntry{}
	for _, entry := range entries {
		if entry.kind != evsCacheVersion || entry.repoId != repoId || entry.pathKey != pathKey || entry.name == name {
			continue
		}
		if entry.pins&EvsCachePinRecord == 0 {
			continue
		}
		if cached.version < entry.version {
			// an older version read by number: the read record names the newer
			newest = false
			continue
		}
		lowered = append(lowered, entry)
	}
	if newest {
		pins |= EvsCachePinRecord
	} else {
		pins &^= EvsCachePinSearch
	}
	previousObjects := []string{}
	if newest && 0 < len(lowered) {
		for _, entry := range lowered {
			if entry.pins&EvsCachePinSearch != 0 {
				if previous, _, err := self.versionWithLock(repoId, cached.refId, cached.path, entry.version); err == nil && previous != nil {
					previousObjects = append(previousObjects, previous.objects...)
				}
			}
		}
		// the page again: a lookup above may have dropped an entry whose file was gone
		if entries, err = self.readPage(page); err != nil {
			return false, nil, err
		}
		for _, entry := range entries {
			if entry.kind == evsCacheVersion && entry.repoId == repoId && entry.pathKey == pathKey && entry.name != name &&
				entry.version <= cached.version {
				entry.pins &^= EvsCachePinRecord | EvsCachePinSearch
			}
		}
		if err := self.writePageWithLock(page, entries); err != nil {
			return false, nil, err
		}
	}
	data, err := json.Marshal(cached.record())
	if err != nil {
		return false, nil, err
	}
	entry := &evsCacheEntry{kind: evsCacheVersion, name: name, byteCount: int64(len(data)), pins: pins, pathKey: pathKey, version: cached.version}
	if err := self.putWithLock(repoId, entry, now, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	}); err != nil {
		return false, nil, err
	}
	return newest, previousObjects, nil
}

// Keeps what a verified, reconstructed read of a version carried (evs_read.go's evsReadCache): its segment ranges
// and slots, then the version. Each segment the mirror's family or the cache holds whole is named, never copied.
func (self *EvsClient) cacheRead(
	ctx context.Context, repoId Id, result *evsReadResult, verified *EvsVerifiedPath, args *EvsReadArgs, info *EvsFileInfo,
	store evsCacheStoreRef, erasurePin *EvsPin, swapped <-chan struct{}, unreadCount uint64,
) error {
	now := self.clock.Now()
	pins := self.cacheRepoPins(repoId)
	mirror, err := self.Mirror(repoId)
	if err != nil {
		return err
	}
	search := verified.Entry.GetVersioning() == uint32(protocol.EvsVersioning_EVS_VERSIONING_INDEX)
	cache := self.mirrorCache()
	select {
	case <-swapped:
		return nil
	default:
	}
	cache.lock.Lock()
	err = cache.loadWithLock()
	cache.lock.Unlock()
	if err != nil {
		return err
	}
	cached := &evsCachedVersion{
		refId: result.refId, path: args.Path, version: verified.Entry.GetVersion(), commitVersion: verified.CommitVersion,
		headVersion: result.head.Version, headChain: result.head.Chain, statement: verified.Statement.Bytes,
		entry: verified.EntryBytes, changePath: verified.ChangePath.Components(),
		store: store, provenanceRead: args.Provenance && evsProvenanceRead != nil, cachedAt: now,
	}
	cached.reseedId = evsCacheReseedOf(result.head)
	if erasurePin != nil {
		cached.erasureVersion, cached.erasureChain = erasurePin.Version, &erasurePin.Chain
	}
	// Upgrading a legacy cancellation can wait for the config log and reenter this cache.
	// Scan without the page lock and recheck the evidence revision before admitting the read.
	scope, finish := cache.holdDropScope(repoId, result.refId, store, cached.reseedId)
	defer finish()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		revision := scope.observe()
		deadline, err := cache.checkDrop(ctx, repoId, cached, verified.Statement, result.keys, now, result.head)
		if err != nil {
			if errors.Is(err, ErrEvsDropped) {
				return nil
			}
			return err
		}
		now = self.clock.Now()
		if !deadline.IsZero() && !now.Before(deadline) {
			continue
		}
		cache.lock.Lock()
		if revision == scope.observe() {
			break
		}
		cache.lock.Unlock()
	}
	defer cache.lock.Unlock()
	select {
	case <-swapped:
		return nil
	default:
	}
	if err := cache.loadWithLock(); err != nil {
		return err
	}
	// a read that began before an ERASE this device heard of since would put back what the ERASE took
	// (evs_mirror_cache_erased.go)
	pin, _, err := self.pins.Pin(repoId, EvsErasureRefId(repoId))
	if err != nil {
		return err
	}
	if !cached.matchesErasurePin(pin) {
		return nil
	}
	if gone, err := self.cacheDestroyedSinceWithLock(cache, repoId, erasurePin, result.head); err != nil || gone {
		return err
	}
	if cache.lostSinceWithLock(unreadCount, repoId, store) {
		return nil
	}
	if cache.offline[repoId] {
		pins |= EvsCachePinOffline
	}
	if cached.provenanceRead && info.Provenance != nil {
		provenance := *info.Provenance
		cached.provenance = &provenance
	}
	if cached.inline, err = evsEntryInlineRecords(verified.EntryBytes); err != nil {
		return err
	}
	// the objects first, the version after them, so a version the cache holds finds what its chain used
	keys := slices.SortedFunc(func(yield func(evsReadObjectKey) bool) {
		for key := range result.objects.objects {
			if !yield(key) {
				return
			}
		}
	}, func(a evsReadObjectKey, b evsReadObjectKey) int {
		return strings.Compare(fmt.Sprintf("%d/%s/%010d", a.kind, a.id, a.offset), fmt.Sprintf("%d/%s/%010d", b.kind, b.id, b.offset))
	})
	objectPins := pins
	touched := []string{}
	// each inline record's body a file of its own, content the cache may evict as any, the version's statement and
	// entry pinned without it
	for _, inline := range cached.inline {
		body := verified.EntryBytes[inline.Offset : inline.Offset+inline.Length]
		entry := &evsCacheEntry{kind: evsCacheInline, name: inline.Name, byteCount: int64(inline.Length), pins: objectPins}
		if err := cache.putWithLock(repoId, entry, now, func(writer io.Writer) error {
			_, err := writer.Write(body)
			return err
		}); err != nil {
			return err
		}
		cached.objects = append(cached.objects, inline.Name)
	}
	for _, key := range keys {
		blob := result.objects.objects[key]
		objectId, err := hex.DecodeString(key.id)
		if err != nil || blob.Size() == 0 {
			continue
		}
		switch key.kind {
		case protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT:
			if len(objectId) != sha256.Size {
				continue
			}
			whole := evsCacheSegmentName(objectId)
			if held, err := cache.heldWithLock(repoId, whole); err != nil {
				return err
			} else if held {
				cached.objects = append(cached.objects, whole)
				touched = append(touched, whole)
				continue
			}
			if held, err := mirror.Has(EvsMirrorSegmentKey(objectId)); err != nil {
				return err
			} else if held {
				// a full sync's: the family keeps it, and an offline read takes it from there
				continue
			}
			if math.MaxUint32 < blob.Size() {
				continue
			}
			name := evsCacheRangeName(objectId, key.offset, blob.Size())
			if result.keptRanges[name] {
				// kept with an earlier file of this reader's
				if held, err := cache.heldWithLock(repoId, name); err != nil {
					return err
				} else if held {
					cached.objects = append(cached.objects, name)
					touched = append(touched, name)
					continue
				}
			}
			entry := &evsCacheEntry{kind: evsCacheRange, name: name, byteCount: blob.Size(), pins: objectPins}
			if err := cache.putWithLock(repoId, entry, now, func(writer io.Writer) error {
				return evsCacheCopy(writer, blob.Reader(), blob.Size())
			}); err != nil {
				return err
			}
			if result.keptRanges != nil {
				result.keptRanges[name] = true
			}
			cached.objects = append(cached.objects, name)
		case protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT:
			if !isIdDigits(key.id) || DefaultEvsFormatSettings().SlotMaxByteCount < int(blob.Size()) {
				continue
			}
			// a slot copy as this read fetched it, replacing the one held: evs rewrites a slot only to drop erased keys
			name := evsCacheSlotName(objectId)
			if result.keptSlots[name] {
				// this read's own copy, kept with an earlier file of it
				if held, err := cache.heldWithLock(repoId, name); err != nil {
					return err
				} else if held {
					cached.objects = append(cached.objects, name)
					touched = append(touched, name)
					continue
				}
			}
			entry := &evsCacheEntry{kind: evsCacheSlot, name: name, byteCount: blob.Size(), pins: objectPins}
			if err := cache.putWithLock(repoId, entry, now, func(writer io.Writer) error {
				return evsCacheCopy(writer, blob.Reader(), blob.Size())
			}); err != nil {
				return err
			}
			select {
			case cache.slotAdded <- struct{}{}:
			default:
			}
			if result.keptSlots != nil {
				result.keptSlots[name] = true
			}
			cached.objects = append(cached.objects, name)
		}
	}
	if err := cache.touchWithLock(repoId, touched, now); err != nil {
		return err
	}
	versionPins := pins
	if search {
		versionPins |= EvsCachePinSearch
	}
	newest, previousObjects, err := cache.putVersionWithLock(repoId, cached, versionPins, now)
	if err != nil {
		return err
	}
	if search && newest {
		// the search index's newest bucket of the path: what its chain used is pinned with it, and the bucket it
		// replaced lets go of what this one does not use
		current := map[string]bool{}
		names := []string{}
		for _, name := range cached.objects {
			current[name] = true
			names = append(names, name)
		}
		if err := cache.pinWithLock(repoId, names, EvsCachePinSearch); err != nil {
			return err
		}
		released := []string{}
		for _, name := range previousObjects {
			if !current[name] {
				released = append(released, name)
			}
		}
		if err := cache.unpinWithLock(repoId, released, EvsCachePinSearch); err != nil {
			return err
		}
	}
	_, err = cache.evictWithLock()
	return err
}

// Adds pins to files of repo's, each where it is held.
func (self *evsMirrorCache) pinWithLock(repoId Id, names []string, pins EvsCachePin) error {
	pages := map[int][]string{}
	for _, name := range names {
		page := self.objectPage(repoId, name)
		pages[page] = append(pages[page], name)
	}
	for page, pageNames := range pages {
		entries, err := self.readPage(page)
		if err != nil {
			return err
		}
		changed := false
		for _, name := range pageNames {
			if index := evsCacheFind(entries, repoId, name); 0 <= index && entries[index].pins|pins != entries[index].pins {
				entries[index].pins |= pins
				changed = true
			}
		}
		if changed {
			if err := self.writePageWithLock(page, entries); err != nil {
				return err
			}
		}
	}
	return nil
}

// Copies exactly byteCount bytes of source to writer, failing on fewer or more.
func evsCacheCopy(writer io.Writer, source io.Reader, byteCount int64) error {
	copied, err := io.Copy(writer, io.LimitReader(source, byteCount+1))
	if err != nil {
		return err
	}
	if copied != byteCount {
		return fmt.Errorf("%w: a cached object of %d bytes where %d were promised", ErrEvsMirrorObjectInvalid, copied, byteCount)
	}
	return nil
}

// Keeps a whole segment of repo's under its SHA-256 id, with pins: the hash and the size are checked as it is
// written, and a segment held already is only touched.
func (self *evsMirrorCache) putSegmentWithLock(repoId Id, segmentId []byte, source io.Reader, byteCount int64, pins EvsCachePin, now time.Time) error {
	if len(segmentId) != sha256.Size || byteCount <= 0 || EvsSegmentMaxByteCount < byteCount {
		return fmt.Errorf("%w: a segment of %d bytes", ErrEvsMirrorObjectInvalid, byteCount)
	}
	entry := &evsCacheEntry{kind: evsCacheSegment, name: evsCacheSegmentName(segmentId), byteCount: byteCount, pins: pins}
	return self.putWithLock(repoId, entry, now, func(writer io.Writer) error {
		digest := sha256.New()
		if err := evsCacheCopy(io.MultiWriter(writer, digest), source, byteCount); err != nil {
			return err
		}
		if !bytes.Equal(digest.Sum(nil), segmentId) {
			return fmt.Errorf("%w: a segment whose SHA-256 is not its id", ErrEvsMirrorObjectInvalid)
		}
		return nil
	})
}

// A segment this device uploaded, once the holder's receipt held to it (evs_upload.go): written segments stay
// cached, clean, where the store is another device's. A failure only logs: the write stands.
func (self *EvsClient) cacheWrittenSegment(repoId Id, segmentId []byte, content *Blob) {
	if _, ok := self.cacheHolder(); !ok {
		return
	}
	if err := self.cacheSegment(repoId, segmentId, content.Reader(), content.Size(), 0); err != nil {
		self.log.Warningf("[evs]a written segment of repo %s left uncached: %v", repoId, err)
	}
}

// Keeps a whole segment with pins beside the repo's own, then evicts past the cap.
func (self *EvsClient) cacheSegment(repoId Id, segmentId []byte, source io.Reader, byteCount int64, pins EvsCachePin) error {
	now := self.clock.Now()
	pins |= self.cacheRepoPins(repoId)
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if err := cache.loadWithLock(); err != nil {
		return err
	}
	if cache.offline[repoId] {
		pins |= EvsCachePinOffline
	}
	if err := cache.putSegmentWithLock(repoId, segmentId, source, byteCount, pins, now); err != nil {
		return err
	}
	_, err := cache.evictWithLock()
	return err
}

// The write queue's (storage-queue): a queued write's segment, kept with the queued pin, which no eviction passes,
// so a queue may hold the cache past its cap (§11.11's evict row).
func (self *EvsClient) cacheQueuedSegment(repoId Id, segmentId []byte, source io.Reader, byteCount int64) error {
	return self.cacheSegment(repoId, segmentId, source, byteCount, EvsCachePinQueued)
}

// The write queue's, once a queued segment's push committed at the holder: the segment is clean, and goes as any
// other once nothing else pins it.
func (self *EvsClient) cacheDeliveredSegment(repoId Id, segmentId []byte) error {
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return err
	}
	if err := cache.unpinWithLock(repoId, []string{evsCacheSegmentName(segmentId)}, EvsCachePinQueued); err != nil {
		return err
	}
	_, err := cache.evictWithLock()
	return err
}

// A sync's (EvsMirror's segments): where the cache holds a segment whole, put hands it to the mirror's family, and
// it leaves the cache, so it is held once and evicted never. false where the cache does not hold it, or its copy
// failed the family's checks, which drops it.
func (self *EvsClient) cacheMoveSegment(repoId Id, segmentId []byte, put func(body io.Reader) error) (bool, error) {
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return false, err
	}
	name := evsCacheSegmentName(segmentId)
	page := cache.objectPage(repoId, name)
	if held, err := cache.heldWithLock(repoId, name); err != nil || !held {
		return false, err
	}
	store, err := cache.repoStore(repoId)
	if err != nil {
		return false, err
	}
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, cache.removeWithLock(repoId, name, page)
	}
	if err != nil {
		return false, err
	}
	putErr := put(reader)
	reader.Close()
	if errors.Is(putErr, ErrEvsMirrorObjectInvalid) || errors.Is(putErr, ErrEvsMirrorConflict) {
		// bytes that are not the id's are no copy of the segment: the cache's goes, and the sync reads evs's
		return false, cache.removeWithLock(repoId, name, page)
	}
	if putErr != nil {
		return false, putErr
	}
	return true, cache.removeWithLock(repoId, name, page)
}

// One range a chain needs of a segment.
type evsCacheRangeNeed struct {
	offset uint32
	length int64
}

// Fills objects with what entry's chain needs from the cache and the mirror's families, each range or slot into a
// blob in the read's budget, and answers the cache's names it used; false where anything is missing, objects then
// holding what was found, which the caller closes. A cached file that will not open is missing.
func (self *EvsClient) cacheFill(repoId Id, entry *protocol.EvsEntryVersion, objects *evsReadObjects) (bool, []string, error) {
	needs := map[string][]evsCacheRangeNeed{}
	order := []string{}
	need := func(segmentId []byte, offset uint32, length int64) {
		id := hex.EncodeToString(segmentId)
		if _, ok := needs[id]; !ok {
			order = append(order, id)
		}
		for i, held := range needs[id] {
			if held.offset == offset {
				needs[id][i].length = max(held.length, length)
				return
			}
		}
		needs[id] = append(needs[id], evsCacheRangeNeed{offset: offset, length: length})
	}
	for _, locator := range entry.GetChain() {
		headerByteCount := int64(evsSegmentKeyedHeaderByteCount)
		switch protocol.EvsLocatorKind(locator.GetKind()) {
		case protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT:
		case protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT:
			headerByteCount = evsKind5KeyedRecordOffset
		default:
			continue
		}
		if len(locator.GetId()) != sha256.Size {
			return false, nil, nil
		}
		if locator.GetStaged() {
			need(locator.GetId(), 0, int64(locator.GetOffset())+int64(locator.GetLength()))
			continue
		}
		need(locator.GetId(), 0, headerByteCount)
		need(locator.GetId(), locator.GetOffset(), int64(locator.GetLength()))
	}
	mirror, err := self.Mirror(repoId)
	if err != nil {
		return false, nil, err
	}
	cache := self.mirrorCache()
	store, err := cache.repoStore(repoId)
	if err != nil {
		return false, nil, err
	}
	used := []string{}
	for _, id := range order {
		segmentId, _ := hex.DecodeString(id)
		// a whole segment, the cache's or a sync's, else the ranges a read kept
		var open func() (io.ReadCloser, error)
		wholeName := evsCacheSegmentName(segmentId)
		if reader, err := store.Open(wholeName); err == nil {
			reader.Close()
			open = func() (io.ReadCloser, error) { return store.Open(wholeName) }
			used = append(used, wholeName)
		} else if reader, err := mirror.Open(EvsMirrorSegmentKey(segmentId)); err == nil {
			reader.Close()
			open = func() (io.ReadCloser, error) { return mirror.Open(EvsMirrorSegmentKey(segmentId)) }
		}
		var ranges []SidecarStoreEntry
		if open == nil {
			if ranges, err = store.List(evsCacheRangeDirectory + id + "/"); err != nil {
				return false, nil, err
			}
		}
		for _, wanted := range needs[id] {
			lengths := []int64{wanted.length}
			if wanted.offset == 0 && wanted.length < evsKind5KeyedRecordOffset {
				// a kind-1 locator may name a kind-5 segment, whose key block reaches further (openRecord): a segment's
				// head is taken to the longer bound where what the cache holds reaches it
				lengths = []int64{evsKind5KeyedRecordOffset, wanted.length}
			}
			var blob *Blob
			ok := false
			for _, length := range lengths {
				if open != nil {
					if blob, ok, err = evsCacheSection(open, int64(wanted.offset), length, self.args.Store, objects.blobBudget()); err != nil {
						return false, used, err
					}
				} else {
					for _, held := range ranges {
						offset, heldLength, parsed := parseEvsCacheRangeName(held.Name)
						if !parsed || wanted.offset < offset || int64(offset)+heldLength < int64(wanted.offset)+length {
							continue
						}
						name := held.Name
						rangeOpen := func() (io.ReadCloser, error) { return store.Open(name) }
						if blob, ok, err = evsCacheSection(rangeOpen, int64(wanted.offset-offset), length, self.args.Store, objects.blobBudget()); err != nil {
							return false, used, err
						}
						if ok {
							used = append(used, name)
							break
						}
					}
				}
				if ok {
					break
				}
			}
			if !ok {
				return false, used, nil
			}
			key := evsReadObjectKey{kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, id: id, offset: wanted.offset}
			if held := objects.objects[key]; held != nil {
				held.Close()
			}
			objects.objects[key] = blob
		}
	}
	for _, slotId := range entry.GetSlotIds() {
		name := evsCacheSlotName(slotId)
		open := func() (io.ReadCloser, error) { return store.Open(name) }
		blob, ok, err := evsCacheSection(open, 0, -1, self.args.Store, objects.blobBudget())
		if err != nil {
			return false, used, err
		}
		if ok {
			used = append(used, name)
		} else {
			// a sync's copy, which an ERASE it applied removed
			open = func() (io.ReadCloser, error) { return mirror.Open(EvsMirrorSlotKey(slotId)) }
			if blob, ok, err = evsCacheSection(open, 0, -1, self.args.Store, objects.blobBudget()); err != nil || !ok {
				return false, used, err
			}
		}
		key := evsReadObjectKey{kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT, id: hex.EncodeToString(slotId)}
		if held := objects.objects[key]; held != nil {
			held.Close()
		}
		objects.objects[key] = blob
	}
	return true, used, nil
}

// length bytes from offset of what open opens, into a blob in budget, false where the file is not there or ends
// before; a negative length takes it all, to a slot's bound.
func evsCacheSection(open func() (io.ReadCloser, error), offset int64, length int64, store SidecarStore, budget *BlobBudget) (*Blob, bool, error) {
	reader, err := open()
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer reader.Close()
	if 0 < offset {
		if skipped, err := io.CopyN(io.Discard, reader, offset); err != nil || skipped != offset {
			return nil, false, nil
		}
	}
	// exactly length bytes, what follows them being the file's own; or the whole file, past the bound too large
	var source io.Reader = io.LimitReader(reader, length)
	limit := length
	if length < 0 {
		source, limit = reader, int64(DefaultEvsFormatSettings().SlotMaxByteCount)
	}
	blob, err := CopyToBlob(store, budget, source, limit)
	if errors.Is(err, ErrBlobTooLarge) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if 0 <= length && blob.Size() != length {
		blob.Close()
		return nil, false, nil
	}
	return blob, true, nil
}
