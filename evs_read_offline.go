//go:build !sidecar_http && !sidecar_page && !ios_extension

// Reads away from the store's holder (§11.11's offline row; D-EVS-76, D-SDK-37, D-MCP-36; FS-130's cache cases,
// FI-32's read clause): on Community a device whose store another device holds reads over evs/store
// (storage_current_remote.go), and while the holder cannot be reached every call answers EVS_HOLDER_OFFLINE. A
// ReadHead or ReadVersion pass that meets it (evs_read.go's evsReadOffline) is answered so:
//
//	cache    the version comes from the cache (evs_mirror_cache.go) as verified when it was fetched and as of this
//	         device's pins: the version the path's read record names, or the one asked by number, never one below
//	         the record; and none read before an ERASE this device has since learned of (its erasure ref's pin moved),
//	         none read at a head a reseed lowered the ref's pin below, and none of a repo under prefix rules, whose
//	         version is the rules' walk. Its chain's objects come from the cache and the mirror's own families, and it
//	         is reconstructed and checked as an online read is, the receipt gate first, so nothing but the holder's
//	         answer is taken on trust. EvsFileInfo.Offline names the holder and when the version was fetched. A Fresh
//	         read asks for the holder's head, which no cache answers
//	no wait  a caller that asks not to wait (EvsReadArgs.NoWait), an MCP tool among them, gets EVS_HOLDER_OFFLINE
//	         naming the holder at once for content the cache lacks
//	wait     any other waits for the holder, the apps showing it "on <holder>, offline" (EvsClient.OfflineWaits beside
//	         the storage status's holder and reachability): it asks again at the holder link's next change of state,
//	         at an endpoint swap, or every EvsSettings.OfflineReadRetryInterval, until it is answered or its ctx ends
//
// The reads these registrations serve are the held store's alone, so they link on the legs that reach one, every leg
// but the js legs and the forwarding role's, as storage_current_remote.go does: on those the seams stay nil, a read
// caches nothing, and an offline holder's error reaches the caller as it came. Lists and histories are not read from
// the cache: they answer EVS_HOLDER_OFFLINE as before.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the cache a read keeps its version in and the read away from the holder (evs_read.go's seams).
func init() {
	evsReadCache = evsCacheBeginRead
	evsReadOffline = evsReadOfflineFile
}

// Uses one endpoint snapshot for both parts of the store identity.
func (self *EvsClient) cacheReadStore() (evsCacheStoreRef, bool) {
	endpoint := self.http.currentEndpoint()
	holderId, ok := self.cacheHolderOf(endpoint)
	if !ok {
		return evsCacheStoreRef{}, false
	}
	store := evsCacheStoreRef{HolderId: holderId}
	if transport, ok := endpoint.transport.(*storageRemoteTransport); ok {
		copy(store.GenesisSha256[:], transport.store.holder.StoreGenesis)
	}
	return store, true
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
	erasurePin, _, err := client.pins.Pin(repo.repoId, EvsErasureRefId(repo.repoId))
	if err != nil {
		client.log.Warningf("[evs]a read of repo %s left uncached: %v", repo.repoId, err)
		return nil
	}
	return func(result *evsReadResult, verified *EvsVerifiedPath, args *EvsReadArgs, info *EvsFileInfo) {
		switch {
		case verified.Entry == nil, verified.Statement == nil, verified.Drop != nil, verified.Collected,
			result.head == nil, result.searchReceipt != nil, result.objects == nil:
			return
		}
		if err := client.cacheRead(repo.repoId, result, verified, args, info, store, erasurePin, swapped); err != nil {
			client.log.Warningf("[evs]a read of repo %s left uncached: %v", repo.repoId, err)
		}
	}
}

// evsReadOfflineFunction's: see the file header.
func evsReadOfflineFile(ctx context.Context, repo *EvsRepo, refId Id, args *EvsReadArgs, fresh bool, out io.Writer, mailSegment bool, offline *EvsHolderOfflineError) (*EvsFileInfo, error) {
	for {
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
// MaxByteCount, the receipt gate's refusal, content that fails its checks).
func (self *EvsRepo) readCached(ctx context.Context, refId Id, args *EvsReadArgs, out io.Writer, mailSegment bool, offline *EvsHolderOfflineError) (*EvsFileInfo, bool, error) {
	client := self.client
	store, ok := client.cacheReadStore()
	if !ok || store.HolderId != offline.HolderId {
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
		cached, _, err := cache.versionWithLock(self.repoId, refId, args.Path, version)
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
	switch {
	case record != nil && record.CommitVersion != 0 && cached.commitVersion != 0 && record.CommitVersion != cached.commitVersion:
		// the record's version committed elsewhere than the one cached: another history's, a reseed's
		return nil, false, nil
	case args.Provenance && evsProvenanceRead != nil && !cached.provenanceRead:
		return nil, false, nil
	}
	if ok, err := self.cachedPinsMatch(refId, cached); err != nil || !ok {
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
		keys:         newEvsReadKeys(self),
		paths:        []*evsReadPath{{path: args.Path, version: args.Version}},
		replies:      []*EvsVerifiedPath{verified},
		objects:      newEvsReadObjects(client),
		mailSegment:  mailSegment,
		maxByteCount: args.MaxByteCount,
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
	}
	if errors.Is(err, ErrEvsHolderOffline) {
		// past the cache: the receipt gate's deposit, a mail read's erasures, a versionless version's gone row
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	// Cache reconstruction can take time. Recheck the selection and pins before releasing plaintext.
	if selected, active := client.cacheReadStore(); !active || selected != store {
		return nil, false, nil
	}
	if ok, err := self.cachedPinsMatch(refId, cached); err != nil || !ok {
		return nil, false, err
	}
	if record != nil {
		current, ok, err := client.pins.ReadRecord(self.repoId, refId, args.Path)
		if err != nil {
			return nil, false, err
		}
		if !ok || current.EntryVersion != record.EntryVersion || current.CommitVersion != record.CommitVersion {
			return nil, false, nil
		}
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

// Checks that the cached version belongs to the history of both pins still held by the device.
func (self *EvsRepo) cachedPinsMatch(refId Id, cached *evsCachedVersion) (bool, error) {
	pin, ok, err := self.client.pins.Pin(self.repoId, EvsErasureRefId(self.repoId))
	if err != nil {
		return false, err
	}
	if ok {
		if cached.erasureVersion != pin.Version || cached.erasureChain == nil || *cached.erasureChain != pin.Chain {
			return false, nil
		}
	} else if cached.erasureVersion != 0 || cached.erasureChain != nil {
		return false, nil
	}
	pin, ok, err = self.client.pins.Pin(self.repoId, refId)
	return ok && cached.matchesHeadPin(pin), err
}

// A later head can extend this cached history. A reseed can reuse the same version numbers with a different history.
func (self *evsCachedVersion) matchesHeadPin(pin *EvsPin) bool {
	if pin.Version < self.headVersion || (pin.Version == self.headVersion && pin.Chain != self.headChain) {
		return false
	}
	var reseedId []byte
	if pin.Loss != nil {
		reseedId = pin.Loss.IncidentId
	}
	return bytes.Equal(self.reseedId, reseedId)
}
