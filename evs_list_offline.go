//go:build !sidecar_http && !ios_extension

// Lists away from the store's holder (§11.11's offline row; D-EVS-76; QD-1886): on Community a device whose store
// another device holds lists over evs/store (storage_current_remote.go), and while the holder cannot be reached a List
// (evs_list.go) is answered so:
//
//	keep     a List verified online at the newest head keeps the directory's listing in the cache
//	         (evs_mirror_cache_listing.go): evs's folded rows as they opened, the head, the erasure ref's pin before it
//	         was listed, the directory's entry its read record names, and the store whose holder served it; and a path
//	         the ref never wrote is kept as absent, so what a device was told is not there it needs no holder to miss
//	answer   a List the holder's absence meets answers the directory's cached listing where it is held to this
//	         device's pins as a cached read is (evs_read_offline.go's cachedPinsMatch): the same store and holder, the
//	         erasure ref's pin unmoved since it was listed (an ERASE this device has since learned of refuses it until
//	         it is applied to the cache, evs_mirror_cache_erased.go), the ref's pin at or past its head and not lowered
//	         by a reseed, and the directory's read record still naming the entry it was listed at. A path kept as absent,
//	         or one with no listing of its own whose parent's listing so held shows no such name, is absent,
//	         ErrEvsPathAbsent, as of the later of the two. Anything else answers EVS_HOLDER_OFFLINE at once, never
//	         waiting: a listing the cache cannot give is the holder's to give. A device that reads the repo no more is
//	         refused (evs_read_access.go)
//	own      over it lie the files this device's own pushes wrote and removed since it was listed, in the order they
//	         committed, by the queued row's rule, so it is never stale by this device's own writes while the client
//	         runs, and a push to one directory leaves another's listing to be read. The directory's read record may
//	         then name an entry such a push made, where every entry since the listing's is one of theirs: past another
//	         device's, which this device learned of, the listing is the holder's to give. The client remembers the newest
//	         EvsSettings.OwnChangeCount of a ref's (evsClientEpochs.ownChangesAfter); a listing made before a push it
//	         does not remember, or before one whose paths it was not told, as a deposit's consumption, is the holder's
//	         to give
//	queued   over them lie this device's own waiting changes of the repo and ref for the store it reaches now, by
//	         evs_queue_read.go's rule (a foreground change's excepted): a name whose path's newest queued change writes
//	         it is a file row, one it removes is gone, and a waiting write below a name makes that name a directory row.
//	         A listing asked by ref id lays none over it, the queue keeping its changes by ref name
//
// EvsListing.Offline names the holder, since when it is away and when the listing was made. What such a listing may
// not show, accepted (QD-1886): what other devices pushed since it was listed, and, after a restart, a push of this
// device's own made after it was listed, what is remembered of its pushes being the running client's alone. A write held to what
// it showed (its IfVersion, a creation's empty history) meets PATH_CONFLICT at delivery. A DROP never takes a name from
// a head, so a listing has no drop check. A listing asked fresh, by version or with its files' settings is the
// holder's alone (evs_list.go).
//
// These registrations share evs_read_offline.go's build constraints.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the cache's seams for List (evs_list.go).
func init() {
	evsListCache = evsCacheBeginList
	evsListOffline = evsListOfflineCached
}

// The keep row: see the file header. nil where the store is not another device's.
func evsCacheBeginList(repo *EvsRepo) evsListCacheFunction {
	client := repo.client
	swapped := client.http.endpointSwapped()
	store, ok := client.cacheReadStore()
	if !ok {
		return nil
	}
	unreadCount := client.mirrorCache().unreadCount.Load()
	erasurePin, _, err := client.pins.Pin(repo.repoId, EvsErasureRefId(repo.repoId))
	if err != nil {
		client.log.Warningf("[evs]a listing of repo %s left uncached: %v", repo.repoId, err)
		return nil
	}
	return func(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, rows []*evsCachedListRow) {
		if verified.Entry == nil && !verified.Absent || result.head == nil || len(result.paths) != 1 {
			return
		}
		if err := client.cacheListing(repo.repoId, result, verified, rows, store, erasurePin, swapped, unreadCount); err != nil {
			client.log.Warningf("[evs]a listing of repo %s left uncached: %v", repo.repoId, err)
		}
	}
}

// Keeps a verified listing in the cache, with the repo's own pins, unless the store was swapped or the repo lost since the
// List began.
func (self *EvsClient) cacheListing(
	repoId Id, result *evsReadResult, verified *EvsVerifiedPath, rows []*evsCachedListRow, store evsCacheStoreRef,
	erasurePin *EvsPin, swapped <-chan struct{}, unreadCount uint64,
) error {
	now := self.clock.Now()
	listing := &evsCachedListing{
		RefId: result.refId.String(), Path: result.paths[0].path, EntryVersion: verified.Entry.GetVersion(),
		CommitVersion: verified.CommitVersion, HeadVersion: result.head.Version, HeadChain: result.head.Chain,
		ReseedId: evsCacheReseedOf(result.head), Store: store, Rows: rows, CachedAtMs: now.UnixMilli(),
		Absent: verified.Entry == nil,
	}
	if erasurePin != nil {
		chain := erasurePin.Chain
		listing.ErasureVersion, listing.ErasureChain = erasurePin.Version, &chain
	}
	pins := self.cacheRepoPins(repoId)
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	select {
	case <-swapped:
		return nil
	default:
	}
	if err := cache.loadWithLock(); err != nil {
		return err
	}
	if cache.lostSinceWithLock(unreadCount, repoId, store) {
		return nil
	}
	if cache.offline[repoId] {
		pins |= EvsCachePinOffline
	}
	if err := cache.putListingWithLock(repoId, result.refId, listing, pins, now); err != nil {
		return err
	}
	_, err := cache.evictWithLock()
	return err
}

// The answer row and the queued row: see the file header.
func evsListOfflineCached(ctx context.Context, repo *EvsRepo, refId Id, args *EvsReadArgs, offline *EvsHolderOfflineError) (*EvsListing, error) {
	client := repo.client
	if err := client.checkNotOut(); err != nil {
		return nil, err
	}
	endpoint := client.http.endpoint.Load()
	store, ok := client.cacheReadStoreOf(endpoint)
	if !ok || store.HolderId != offline.HolderId {
		return nil, offline
	}
	base, err := repo.cachedListingBase(refId, args.Path, store)
	if err != nil {
		client.log.Warningf("[evs]the cache of repo %s: %v", repo.repoId, err)
		return nil, offline
	}
	if base == nil {
		return nil, offline
	}
	if err := repo.checkCachedRead(); err != nil {
		return nil, err
	}
	own, ok := client.epochs.ownChangesAfter(repo.repoId, refId, base.listing.HeadVersion)
	if !ok {
		return nil, offline
	}
	for _, change := range own {
		if !change.directory {
			evsLayListedChange(base.rows, args.Path, change.path, change.remove)
		}
	}
	if err := repo.layQueuedRows(args, base.rows); err != nil {
		return nil, err
	}
	// the pins again, and the endpoint, past the queue's reading: a listing answers only as of what still holds
	if ok, err := repo.cachedListingPinsMatch(refId, base.listing); err != nil || !ok {
		return nil, offline
	}
	if client.http.endpoint.Load() != endpoint {
		return nil, offline
	}
	if base.absent && len(base.rows) == 0 {
		return nil, fmt.Errorf("%w: as this device's cached listing of its parent shows, its holder away", ErrEvsPathAbsent)
	}
	listing := &EvsListing{
		RefId: refId, Path: args.Path, HeadVersion: base.listing.HeadVersion,
		Offline: &EvsOfflineRead{HolderId: offline.HolderId, Holder: offline.Holder, Since: offline.Since, CachedAt: base.listing.cachedAt()},
	}
	for name, entry := range base.rows {
		if args.Path == "" && !args.IndexFiles && name == strings.TrimSuffix(indexFileModePrefix, "/") {
			// the index files' root, shown only when asked (§16.2)
			continue
		}
		listing.Entries = append(listing.Entries, entry)
	}
	slices.SortFunc(listing.Entries, func(a *EvsListEntry, b *EvsListEntry) int { return bytes.Compare(a.Name, b.Name) })
	return listing, nil
}

// What a List away from the holder starts from: a cached listing held to this device's pins and its rows by name,
// absent where it is one kept as absent or the parent's listing that shows no such name.
type evsCachedListingBase struct {
	listing *evsCachedListing
	rows    map[string]*EvsListEntry
	absent  bool
}

// The directory's cached listing, else its absence, by the later of the one kept and its parent's listing (the file
// header's answer row); nil where none is held, or held to pins this device no longer holds.
func (self *EvsRepo) cachedListingBase(refId Id, path string, store evsCacheStoreRef) (*evsCachedListingBase, error) {
	listing, err := self.heldListing(refId, path, store)
	if err != nil {
		return nil, err
	}
	if listing != nil && !listing.Absent {
		rows := map[string]*EvsListEntry{}
		for _, row := range listing.Rows {
			rows[string(row.Name)] = &EvsListEntry{Name: row.Name, Kind: protocol.EvsEntryKind(row.Kind), CarriedEpoch: row.CarriedEpoch}
		}
		return &evsCachedListingBase{listing: listing, rows: rows}, nil
	}
	if path == "" {
		return nil, nil
	}
	parentPath, name := "", path
	if index := strings.LastIndex(path, "/"); 0 <= index {
		parentPath, name = path[:index], path[index+1:]
	}
	parent, err := self.heldListing(refId, parentPath, store)
	if err != nil {
		return nil, err
	}
	if listing != nil && (parent == nil || parent.HeadVersion <= listing.HeadVersion) {
		return &evsCachedListingBase{listing: listing, rows: map[string]*EvsListEntry{}, absent: true}, nil
	}
	if parent == nil {
		return nil, nil
	}
	for _, row := range parent.Rows {
		if string(row.Name) == name {
			// the name stands: a file, or a directory whose own listing the cache does not hold
			return nil, nil
		}
	}
	return &evsCachedListingBase{listing: parent, rows: map[string]*EvsListEntry{}, absent: true}, nil
}

// The listing of path the cache holds for store, nil where none is held or its pins no longer hold; a held one's
// access moves to now.
func (self *EvsRepo) heldListing(refId Id, path string, store evsCacheStoreRef) (*evsCachedListing, error) {
	client := self.client
	cache := client.mirrorCache()
	listing, err := func() (*evsCachedListing, error) {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
			return nil, err
		}
		erased := cache.erasedThrough(self.repoId)
		listing, name, err := cache.listingWithLock(self.repoId, refId, path)
		if err != nil || listing == nil || listing.Store != store {
			return nil, err
		}
		listing.erased = erased
		if err := cache.touchWithLock(self.repoId, []string{name}, client.clock.Now()); err != nil {
			client.log.Warningf("[evs]the cache of repo %s: %v", self.repoId, err)
		}
		return listing, nil
	}()
	if err != nil || listing == nil {
		return nil, err
	}
	if ok, err := self.cachedListingPinsMatch(refId, listing); err != nil || !ok {
		return nil, err
	}
	return listing, nil
}

// Whether a listing holds to this device's pins, as a cached read does, its directory's read record naming the entry it
// was listed at or one this device's own pushes made on it since, with no other device's between (the file header's own
// row).
func (self *EvsRepo) cachedListingPinsMatch(refId Id, listing *evsCachedListing) (bool, error) {
	record := listing.readRecord()
	ok, err := self.cachedPinsMatch(refId, listing.pinView(), record)
	if ok || err != nil {
		return ok, err
	}
	own, _ := self.client.epochs.ownChangesAfter(self.repoId, refId, listing.HeadVersion)
	for _, change := range own {
		if !change.directory || change.path != listing.Path {
			continue
		}
		if change.entryVersion != record.EntryVersion+1 {
			return false, nil
		}
		record = &EvsReadRecord{Path: listing.Path, EntryVersion: change.entryVersion, CommitVersion: change.version}
		if ok, err := self.cachedPinsMatch(refId, listing.pinView(), record); ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}

// Lays one change of a file, its write or its removal, over the rows of the directory listed; a change elsewhere leaves
// them.
func evsLayListedChange(rows map[string]*EvsListEntry, directory string, path string, remove bool) {
	rest := path
	if directory != "" {
		below := false
		if rest, below = strings.CutPrefix(path, directory+"/"); !below {
			return
		}
	}
	name, _, below := strings.Cut(rest, "/")
	switch {
	case name == "":
	case below && !remove:
		if rows[name] == nil {
			rows[name] = &EvsListEntry{Name: []byte(name), Kind: protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY}
		}
	case below:
		// a removal below a name leaves the name: what else stands under it the listing cannot say
	case remove:
		delete(rows, name)
	default:
		rows[name] = &EvsListEntry{Name: []byte(name), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE}
	}
}

// Lays this device's waiting changes of the listing's repo and ref over rows (the file header's queued row).
func (self *EvsRepo) layQueuedRows(args *EvsReadArgs, rows map[string]*EvsListEntry) error {
	client := self.client
	if args.RefId != nil || client.queueWhereHeld() == nil {
		return nil
	}
	waiting, err := client.QueueWaiting(false)
	if err != nil {
		return err
	}
	refName := evsQueueRefName(args.RefName)
	prefix := ""
	if args.Path != "" {
		prefix = args.Path + "/"
	}
	seen := map[string]bool{}
	for _, entry := range waiting {
		if entry.Kind != EvsQueueKindFile || entry.RepoId != self.repoId || !bytes.Equal(evsQueueRefName(entry.RefName), refName) {
			continue
		}
		for _, path := range entry.Paths {
			if !strings.HasPrefix(path, prefix) || seen[path] {
				continue
			}
			seen[path] = true
			// the path's newest change for the store reached now, as a read of it would answer
			record, _, err := self.queuedRecord(args.RefName, path)
			if err != nil {
				return err
			}
			if record == nil {
				continue
			}
			index := slices.IndexFunc(record.Writes, func(write *evsQueueWrite) bool { return write.Path == path })
			if index < 0 {
				return fmt.Errorf("%w: a queued change that does not write its path", ErrEvsQueueInvalid)
			}
			write := record.Writes[index]
			evsLayListedChange(rows, args.Path, path, write.Remove)
		}
	}
	return nil
}
