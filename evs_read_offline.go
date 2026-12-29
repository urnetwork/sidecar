//go:build !sidecar_http && !ios_extension

// Reads away from the store's holder (§11.11's offline row; D-EVS-76, D-SDK-37, D-MCP-36; FS-130's cache cases,
// FI-32's read clause): on Community a device whose store another device holds reads over evs/store
// (storage_current_remote.go), and while the holder cannot be reached every call answers EVS_HOLDER_OFFLINE. A
// ReadHead or ReadVersion pass that meets it (evs_read.go's evsReadOffline) is answered so:
//
//	cache    the version comes from the cache (evs_mirror_cache.go) as verified when it was fetched and as of this
//	         device's pins: the version the path's read record names, or the one asked by number, never one below
//	         the record; and none read before an ERASE this device has since learned of (its erasure ref's pin moved)
//	         until the cache let go of all that ERASE names (evs_mirror_cache_erased.go), none read before a DROP of the
//	         ref whose list this device has not applied yet (evs_mirror_cache_destroyed.go), none read at a head a reseed
//	         lowered the ref's pin below, and none of a repo under prefix rules, whose version is the rules' walk. Its
//	         chain's objects come from the cache and the mirror's own families, and it is reconstructed and checked as an
//	         online read is, the receipt gate first, so nothing but the holder's answer is taken on trust. A mail body is
//	         held to the erasures it was checked against as it was kept (mail_read_erasure.go's cachedMailBodyChecked).
//	         EvsFileInfo.Offline names the holder and when the version was fetched. A Fresh read asks for the holder's
//	         head, which no cache answers
//	no wait  a caller that asks not to wait (EvsReadArgs.NoWait), an MCP tool among them, gets EVS_HOLDER_OFFLINE
//	         naming the holder at once for content the cache lacks
//	wait     any other waits for the holder, the apps showing it "on <holder>, offline" (EvsClient.OfflineWaits beside
//	         the storage status's holder and reachability): it asks again at the holder link's next change of state,
//	         at an endpoint swap, or every EvsSettings.OfflineReadRetryInterval, until it is answered or its ctx ends
//
// A device that knows it is out (Sidecar.out) shows nothing of its cache or queue and queues nothing: its reads, lists
// and writes answer ErrSidecarServiceTokenNoClient, as they do on hosted.
//
// These registrations share storage_current_remote.go's build constraints. The sidecar_http and ios_extension builds
// leave the hooks nil and pass holder errors through unchanged. Lists and histories always answer EVS_HOLDER_OFFLINE
// when the holder is away.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the cache a read keeps its version in and the read away from the holder (evs_read.go's seams).
func init() {
	evsReadCache = evsCacheBeginRead
	evsReadOffline = evsReadOfflineFile
	evsObserveReadDrop = evsCacheObserveDrop
	evsMirrorCachedDrops = evsCacheMirrorDropStore
	evsReadFill = func(client *EvsClient, repoId Id, entry *protocol.EvsEntryVersion, objects *evsReadObjects) error {
		_, _, err := client.cacheFill(repoId, entry, objects)
		return err
	}
}

// Uses one endpoint snapshot for both parts of the store identity.
func (self *EvsClient) cacheReadStore() (evsCacheStoreRef, bool) {
	return self.cacheReadStoreOf(self.http.currentEndpoint())
}

// A peer-authenticated transport must name the Genesis bound to its holder.
func (self *storageRemoteTransport) HintStoreGenesis() [sha256.Size]byte {
	if len(self.store.holder.StoreGenesis) != sha256.Size {
		return [sha256.Size]byte{}
	}
	return [sha256.Size]byte(self.store.holder.StoreGenesis)
}

// The authenticated source for this immutable endpoint, including test and adapter transports.
func (self *EvsClient) cacheReadStoreOf(endpoint *evsHttpEndpoint) (evsCacheStoreRef, bool) {
	if endpoint == nil {
		return evsCacheStoreRef{}, false
	}
	holderId, ok := self.cacheHolderOf(endpoint)
	if !ok {
		return evsCacheStoreRef{}, false
	}
	transport, ok := endpoint.transport.(interface{ HintStoreGenesis() [sha256.Size]byte })
	if !ok {
		return evsCacheStoreRef{}, false
	}
	store := evsCacheStoreRef{HolderId: holderId, GenesisSha256: transport.HintStoreGenesis()}
	return store, store.GenesisSha256 != ([sha256.Size]byte{})
}

// Keeps the checked path's cutoff under the store that actually answered, even if a replacement is now selected.
func evsCacheObserveDrop(
	repo *EvsRepo, endpoint *evsHttpEndpoint, head *EvsVerifiedHead, path string, verified *EvsVerifiedPath,
) error {
	client := repo.client
	source, active := client.cacheReadStoreOf(endpoint)
	if !active || verified.dropLineage == nil || verified.dropStatement == nil {
		return nil
	}
	now := client.clock.Now()
	cache := client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if err := cache.loadWithLock(); err != nil {
		return err
	}
	return cache.keepPathDrop(repo.repoId, head, path, source, verified, now)
}

// Opens mirror DROP evidence for the answering store.
func evsCacheMirrorDropStore(
	client *EvsClient, endpoint *evsHttpEndpoint, head *EvsVerifiedHead,
) (*evsMirrorCacheDropStore, error) {
	source, active := client.cacheReadStoreOf(endpoint)
	if !active {
		return nil, nil
	}
	cache := client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if err := cache.loadWithLock(); err != nil {
		return nil, err
	}
	store, err := cache.repoStore(head.RepoId)
	if err != nil {
		return nil, err
	}
	return &evsMirrorCacheDropStore{cache: cache, store: store, source: source, head: head}, nil
}

// Captures the selected endpoint and erasure pin before any objects are fetched. An online read can finish
// after an erasure or endpoint change, but its objects only belong to the state it read from.
func evsCacheBeginRead(repo *EvsRepo) evsReadCacheFunction {
	client := repo.client
	swapped := client.http.endpointSwapped()
	store, ok := client.cacheReadStore()
	if !ok {
		return nil
	}
	unreadCount := client.mirrorCache().unreadCount.Load()
	erasurePin, _, err := client.pins.Pin(repo.repoId, EvsErasureRefId(repo.repoId))
	if err != nil {
		client.log.Warningf("[evs]a read of repo %s left uncached: %v", repo.repoId, err)
		return nil
	}
	return func(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, args *EvsReadArgs, info *EvsFileInfo) {
		defer func() {
			if err := client.cacheApplyDestroyed(ctx, repo); err != nil {
				client.log.Warningf("[evs]the cache of repo %s keeps what was destroyed until its next read: %v", repo.repoId, err)
			}
		}()
		switch {
		case verified.Entry == nil, verified.Statement == nil, verified.Drop != nil, verified.Collected, verified.Lacking != nil,
			result.head == nil, result.searchReceipt != nil, result.objects == nil:
			return
		}
		if err := client.cacheRead(ctx, repo.repoId, result, verified, args, info, store, erasurePin, swapped, unreadCount); err != nil {
			client.log.Warningf("[evs]a read of repo %s left uncached: %v", repo.repoId, err)
		}
	}
}

// evsReadOfflineFunction's: see the file header.
func evsReadOfflineFile(ctx context.Context, repo *EvsRepo, refId Id, args *EvsReadArgs, fresh bool, out io.Writer, mailSegment bool, offline *EvsHolderOfflineError) (*EvsFileInfo, error) {
	for {
		if err := repo.client.checkNotOut(); err != nil {
			return nil, err
		}
		if !args.Fresh {
			info, served, err := repo.readCached(ctx, refId, args, out, mailSegment, offline)
			if err != nil || served {
				return info, err
			}
		}
		if args.NoWait {
			return nil, offline
		}
		info, again, err := repo.awaitHolder(ctx, refId, args, fresh, out, mailSegment)
		if again == nil {
			return info, err
		}
		offline = again
	}
}

// One wait for the holder: the link's change and the endpoint's swap are taken before the attempt they guard, so a
// change between the attempt and the wait is not missed; then, while the holder is still away, the read is counted
// waiting until either fires, the retry interval passes or ctx ends. The answer is the attempt's, or the holder's
// absence again, after which the caller looks in the cache once more, which a read meanwhile may have filled.
func (self *EvsRepo) awaitHolder(ctx context.Context, refId Id, args *EvsReadArgs, fresh bool, out io.Writer, mailSegment bool) (*EvsFileInfo, *EvsHolderOfflineError, error) {
	client := self.client
	ctx = WithHolderWait(ctx)
	changed, swapped := client.holderChanged(), client.http.endpointSwapped()
	info, err := self.readFileOnline(ctx, refId, args, fresh, out, mailSegment)
	again, ok := EvsHolderOfflineOf(err)
	if !ok {
		return info, nil, err
	}
	done := client.noteOfflineWait(again)
	defer done()
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-changed:
	case <-swapped:
	case <-client.clock.After(client.settings.OfflineReadRetryInterval):
	}
	return nil, again, nil
}

// The holder link's change of state where the client's store is another device's over evs/store: closed at the link's
// next move between offline and online. nil, which never fires, for any other store.
func (self *EvsClient) holderChanged() <-chan struct{} {
	if transport, ok := self.http.currentEndpoint().transport.(*storageRemoteTransport); ok {
		return transport.store.link.Changed()
	}
	return nil
}

// The version a pass asks for from the cache: see the file header. false, and nothing written to out, where the cache
// cannot answer it; an error only for the read's own refusal, which an online read would give too (a file past
// MaxByteCount, a repo this device reads no more, the receipt gate's refusal, content that fails its checks).
func (self *EvsRepo) readCached(ctx context.Context, refId Id, args *EvsReadArgs, out io.Writer, mailSegment bool, offline *EvsHolderOfflineError) (*EvsFileInfo, bool, error) {
	// Listener reads require the online version's path and signer checks.
	// Existing cached data cannot supply the same current authorization.
	if view, err := self.listenersRepoState(); err != nil || view != nil {
		return nil, false, err
	}
	client := self.client
	endpoint := client.http.endpoint.Load()
	store, ok := client.cacheReadStoreOf(endpoint)
	if !ok || store.HolderId != offline.HolderId || client.http.endpoint.Load() != endpoint {
		return nil, false, nil
	}
	if ruled, err := self.prefixRuled(); err != nil || ruled != nil {
		return nil, false, nil
	}
	version := args.Version
	var record *EvsReadRecord
	if version == 0 {
		held, ok, err := client.pins.ReadRecord(self.repoId, refId, args.Path)
		if err != nil {
			return nil, false, err
		}
		if !ok || held.EntryVersion == 0 {
			// never read, or its record evicted: the path's newest is the holder's to say
			return nil, false, nil
		}
		record, version = held, held.EntryVersion
	}
	cache := client.mirrorCache()
	cached, err := func() (*evsCachedVersion, error) {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
			return nil, err
		}
		erased := cache.erasedThrough(self.repoId)
		cached, _, err := cache.versionWithLock(self.repoId, refId, args.Path, version)
		if cached != nil {
			cached.erased = erased
		}
		return cached, err
	}()
	if err != nil {
		client.log.Warningf("[evs]the cache of repo %s: %v", self.repoId, err)
		return nil, false, nil
	}
	// Older records with no store identity can be replaced by the next verified online read.
	if cached == nil || cached.store != store {
		return nil, false, nil
	}
	if err := self.checkCachedRead(); err != nil {
		return nil, false, err
	}
	switch {
	case record != nil && record.CommitVersion != 0 && cached.commitVersion != 0 && record.CommitVersion != cached.commitVersion:
		// the record's version committed elsewhere than the one cached: another history's, a reseed's
		return nil, false, nil
	case args.Provenance && evsProvenanceRead != nil && !cached.provenanceRead:
		return nil, false, nil
	}
	if ok, err := self.cachedPinsMatch(refId, cached, record); err != nil || !ok {
		return nil, false, err
	}
	statement, err := ParseEvsStatement(cached.statement)
	if errors.Is(err, ErrEvsFormatUnsupported) {
		statement, err = ParseEvsStatementFormat2(cached.statement)
	}
	if err != nil {
		client.log.Warningf("[evs]a cached statement of repo %s: %v", self.repoId, err)
		return nil, false, nil
	}
	keys := newEvsReadKeys(self)
	checkDrop := func() (time.Time, error) {
		return cache.checkDrop(ctx, self.repoId, cached, statement, keys, client.clock.Now(), nil)
	}
	if _, err := checkDrop(); err != nil {
		if errors.Is(err, ErrEvsDropped) {
			if selected, active := client.cacheReadStoreOf(endpoint); !active || selected != store {
				return nil, false, nil
			}
			if ok, pinErr := self.cachedPinsMatch(refId, cached, record); pinErr != nil || !ok {
				return nil, false, pinErr
			}
			if client.http.endpoint.Load() != endpoint {
				return nil, false, nil
			}
			return nil, false, err
		}
		if !errors.Is(err, errEvsCacheDropUnresolved) {
			client.log.Warningf("[evs]the cache of repo %s: %v", self.repoId, err)
		}
		return nil, false, nil
	}
	if maybe, err := cache.maybeDropped(self.repoId, cached, client.clock.Now()); err != nil || maybe {
		if err != nil {
			client.log.Warningf("[evs]the cache of repo %s: %v", self.repoId, err)
		}
		return nil, false, nil
	}
	entry := &protocol.EvsEntryVersion{}
	if err := proto.Unmarshal(cached.entry, entry); err != nil || entry.GetVersion() != cached.version ||
		entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
		client.log.Warningf("[evs]a cached entry of repo %s that does not read", self.repoId)
		return nil, false, nil
	}
	verified := &EvsVerifiedPath{EntryBytes: cached.entry, Entry: entry, Statement: statement, CommitVersion: cached.commitVersion}
	head := &EvsVerifiedHead{RepoId: self.repoId, RefId: refId, Version: cached.headVersion, Chain: cached.headChain}
	result := &evsReadResult{
		refId:        refId,
		head:         head,
		keys:         keys,
		paths:        []*evsReadPath{{path: args.Path, version: args.Version}},
		replies:      []*EvsVerifiedPath{verified},
		objects:      newEvsReadObjects(client),
		mailSegment:  mailSegment,
		maxByteCount: args.MaxByteCount,

		provenanceRead: cached.provenanceRead,
		provenance:     cached.provenance,
	}
	defer result.objects.close()
	filled, used, err := client.cacheFill(self.repoId, entry, result.objects)
	if err != nil {
		client.log.Warningf("[evs]the cache of repo %s: %v", self.repoId, err)
		return nil, false, nil
	}
	if !filled {
		return nil, false, nil
	}
	content, fields, oid, err := self.reconstructContent(ctx, result, verified, nil)
	if err == nil {
		defer content.Close()
		err = self.checkMailRead(ctx, result, verified, content)
		if errors.Is(err, ErrEvsHolderOffline) && cachedMailBodyChecked(args.Path) {
			err = nil
		}
	}
	if errors.Is(err, ErrEvsHolderOffline) {
		// past the cache: the receipt gate's deposit, a raw mail segment's erasures, a versionless version's gone row
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	scope, finish := cache.holdDropScope(self.repoId, refId, store, cached.reseedId)
	defer finish()
	pins := client.pins
	// Authorize release against one revision of both evidence indexes and recheck the other authorities afterward.
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if client.http.endpoint.Load() != endpoint {
			return nil, false, nil
		}
		revision := scope.observe()
		deadline, dropErr := checkDrop()
		selected, active := client.cacheReadStoreOf(endpoint)
		if !active || selected != store {
			return nil, false, nil
		}
		now := client.clock.Now()
		ready, again, err := func() (bool, bool, error) {
			// Neither lock may wait after the clock sample. Identity and clock callbacks have finished.
			if !scope.lock.TryLock() {
				return false, true, nil
			}
			defer scope.lock.Unlock()
			if scope.revision != revision {
				return false, true, nil
			}
			if !pins.stateLock.TryLock() {
				return false, true, nil
			}
			defer pins.stateLock.Unlock()
			if !self.cachedPinsMatchWithLock(refId, cached, record) || client.http.endpoint.Load() != endpoint {
				return false, false, nil
			}
			if errors.Is(dropErr, errEvsCacheDropUnresolved) {
				return false, false, nil
			}
			if dropErr != nil {
				return false, false, dropErr
			}
			if !deadline.IsZero() && !now.Before(deadline) {
				return false, true, nil
			}
			// Release linearizes while the pins and DROP revision are held and the endpoint token still matches.
			return true, false, nil
		}()
		if again {
			pins.stateLock.Lock()
			pins.stateLock.Unlock()
			continue
		}
		if !ready {
			return nil, false, err
		}
		break
	}
	if _, err := io.Copy(out, content.Reader()); err != nil {
		return nil, false, err
	}
	info := evsFileInfoOf(refId, result.head, verified)
	info.Mode, info.GitOid, info.Size = fields.GetMode(), oid, fields.GetSize()
	info.Path = args.Path
	info.Offline = &EvsOfflineRead{HolderId: offline.HolderId, Holder: offline.Holder, Since: offline.Since, CachedAt: cached.cachedAt}
	if args.Provenance && cached.provenance != nil {
		provenance := *cached.provenance
		info.Provenance = &provenance
	}
	now := client.clock.Now()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if err := cache.touchVersionWithLock(self.repoId, refId, args.Path, version, now); err != nil {
		client.log.Warningf("[evs]the cache of repo %s: %v", self.repoId, err)
	}
	for _, inline := range cached.inline {
		used = append(used, inline.Name)
	}
	if err := cache.touchWithLock(self.repoId, used, now); err != nil {
		client.log.Warningf("[evs]the cache of repo %s: %v", self.repoId, err)
	}
	return info, true, nil
}

// Checks both pins and the selected path's read record in the same live snapshot.
func (self *EvsRepo) cachedPinsMatch(refId Id, cached *evsCachedVersion, record *EvsReadRecord) (bool, error) {
	pins := self.client.pins
	if err := pins.load(); err != nil {
		return false, err
	}
	pins.stateLock.Lock()
	defer pins.stateLock.Unlock()
	return self.cachedPinsMatchWithLock(refId, cached, record), nil
}

// Checks the cached history while the shared pin authority is held.
func (self *EvsRepo) cachedPinsMatchWithLock(refId Id, cached *evsCachedVersion, record *EvsReadRecord) bool {
	state := self.client.pins.repoIdRepos[self.repoId]
	if state == nil {
		return false
	}
	if !cached.matchesErasurePin(state.refIdPins[EvsErasureRefId(self.repoId)]) {
		return false
	}
	pin := state.refIdPins[refId]
	if pin == nil || !cached.matchesHeadPin(pin) {
		return false
	}
	if record != nil {
		current := state.reads[evsReadKey{refId: refId, path: cached.path}]
		if record.EntryVersion == 0 {
			return current == nil || current.EntryVersion == 0
		}
		if current == nil || current.EntryVersion != record.EntryVersion || current.CommitVersion != record.CommitVersion {
			return false
		}
	}
	return true
}
