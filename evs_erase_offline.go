//go:build !sidecar_http && !ios_extension

// What a device knows of a repo's erasures away from the store's holder (§11.11's cache and offline rows; D-EVS-76): on
// Community a device whose store another device holds keeps, in its cache (evs_mirror_cache.go), every ERASE that a
// read of the repo's erasure ref verified, so that an app started again while the holder is away can still keep an erased
// message out of the mail it lists (mail_view.go). Without it the app knows of the erasures it read only while it runs,
// and must withhold the list.
//
//	keep     ReadErasures keeps what it verified, one file a repo (cache/erasures) replaced as the ref moves: each ERASE's
//	         version, erasure and note, and whether it counts in full (evs_erase_judged.go), none of the keys it
//	         destroyed, the head read, and the store whose holder served it. An erasure ref with no version is kept as
//	         read, with none. A read on from a version is kept only over the kept read of just that head, so what is
//	         kept is always the ref from its first version
//	answer   cachedErasures gives them only where they are all this device knows of: the same store and holder, and the
//	         erasure ref's pin exactly the head they were read at. An ERASE the device has since learned of, a pin a
//	         reseed lowered, or another store's answers EVS_HOLDER_OFFLINE. ReadErasures itself never answers from here:
//	         its other callers, an eraser among them, act on the ref as it stands
//
// The file takes the record pin, since cached content is held back by what it says: it goes with the repo's cache alone.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// A repo's verified ERASEs as the cache keeps them.
type evsCachedErasures struct {
	// the erasure ref's head they were read through, version 0 for a ref with none
	HeadVersion uint64            `json:"head_version"`
	HeadChain   [sha256.Size]byte `json:"head_chain"`
	Store       evsCacheStoreRef  `json:"store"`
	// oldest first
	Erasures []*evsCachedErasure `json:"erasures"`
}

// One ERASE, without the keys it destroyed.
type evsCachedErasure struct {
	Version    uint64 `json:"version"`
	ErasureId  Id     `json:"erasure_id"`
	Complete   bool   `json:"complete,omitempty"`
	Completion bool   `json:"completion,omitempty"`
	// nothing said, as it was read, that an admin signed it (EvsErasure.Unchecked)
	Unchecked bool   `json:"unchecked,omitempty"`
	Note      []byte `json:"note"`
}

// Registers the cache's seams for ReadErasures and the mail view (evs_erase.go).
func init() {
	evsErasuresCache = evsCacheBeginErasures
	evsErasuresOffline = evsErasuresOfflineCached
}

// The keep row: see the file header. nil where the store is not another device's.
func evsCacheBeginErasures(repo *EvsRepo) evsErasuresCacheFunction {
	client := repo.client
	swapped := client.http.endpointSwapped()
	store, ok := client.cacheReadStore()
	if !ok {
		return nil
	}
	return func(head *EvsVerifiedHead, afterVersion uint64, erasures []*EvsErasure) {
		if err := client.cacheDropErased(repo.repoId, head, afterVersion, erasures); err != nil {
			client.log.Warningf("[evs]the cache of repo %s keeps keys an erasure destroyed until its next read: %v", repo.repoId, err)
		}
		if err := client.cacheErasures(repo.repoId, head, afterVersion, erasures, store, swapped); err != nil {
			client.log.Warningf("[evs]the erasures of repo %s left uncached: %v", repo.repoId, err)
		}
	}
}

// Keeps the ERASEs after afterVersion that a read through head verified, unless the store was swapped since it began.
func (self *EvsClient) cacheErasures(
	repoId Id, head *EvsVerifiedHead, afterVersion uint64, erasures []*EvsErasure, store evsCacheStoreRef, swapped <-chan struct{},
) error {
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
	held, err := cache.erasuresWithLock(repoId)
	if err != nil {
		return err
	}
	if held != nil && held.Store == store && held.HeadVersion == head.Version && held.HeadChain == head.Chain &&
		(0 < afterVersion || held.judgedAs(erasures)) {
		return nil
	}
	kept := &evsCachedErasures{HeadVersion: head.Version, HeadChain: head.Chain, Store: store}
	if 0 < afterVersion {
		// only over the kept read this one went on from
		if held == nil || held.Store != store || held.HeadVersion != afterVersion {
			return nil
		}
		if chain, ok := head.chainAt(afterVersion); !ok || chain != held.HeadChain {
			return nil
		}
		kept.Erasures = held.Erasures
	}
	for _, erasure := range erasures {
		kept.Erasures = append(kept.Erasures, &evsCachedErasure{
			Version: erasure.Version, ErasureId: erasure.ErasureId, Complete: erasure.Complete, Completion: erasure.Completion,
			Unchecked: erasure.Unchecked, Note: erasure.Note,
		})
	}
	data, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	pins := self.cacheRepoPins(repoId) | EvsCachePinRecord
	entry := &evsCacheEntry{kind: evsCacheErasures, name: evsCacheErasuresName, byteCount: int64(len(data)), pins: pins}
	if err := cache.putWithLock(repoId, entry, self.clock.Now(), func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	}); err != nil {
		return err
	}
	_, err = cache.evictWithLock()
	return err
}

// Whether the kept ERASEs count as those of a whole read at the same head do. A signer's removal changes that later on.
func (self *evsCachedErasures) judgedAs(erasures []*EvsErasure) bool {
	return slices.EqualFunc(self.Erasures, erasures, func(held *evsCachedErasure, read *EvsErasure) bool {
		return held.Version == read.Version && held.Unchecked == read.Unchecked
	})
}

// The repo's kept ERASEs, nil where the cache holds none. An entry whose file is gone, a kill's or a Forget's, is
// dropped.
func (self *evsMirrorCache) erasuresWithLock(repoId Id) (*evsCachedErasures, error) {
	page := self.objectPage(repoId, evsCacheErasuresName)
	entries, err := self.readPage(page)
	if err != nil {
		return nil, err
	}
	if evsCacheFind(entries, repoId, evsCacheErasuresName) < 0 {
		return nil, nil
	}
	store, err := self.repoStore(repoId)
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(evsCacheErasuresName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, self.removeWithLock(repoId, evsCacheErasuresName, page)
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	kept := &evsCachedErasures{}
	if err := json.Unmarshal(bytes.TrimSpace(data), kept); err != nil {
		return nil, fmt.Errorf("%w: cached erasures that do not parse", ErrSidecarStoreFailed)
	}
	return kept, nil
}

// The answer row: see the file header. offline is the holder's absence as the caller met it.
func evsErasuresOfflineCached(repo *EvsRepo, offline *EvsHolderOfflineError) ([]*EvsErasure, error) {
	client := repo.client
	if err := client.checkNotOut(); err != nil {
		return nil, err
	}
	store, ok := client.cacheReadStoreOf(client.http.endpoint.Load())
	if !ok || store.HolderId != offline.HolderId {
		return nil, offline
	}
	kept, err := func() (*evsCachedErasures, error) {
		cache := client.mirrorCache()
		cache.lock.Lock()
		defer cache.lock.Unlock()
		if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
			return nil, err
		}
		return cache.erasuresWithLock(repo.repoId)
	}()
	if err != nil {
		client.log.Warningf("[evs]the cache of repo %s: %v", repo.repoId, err)
		return nil, offline
	}
	if kept == nil || kept.Store != store {
		return nil, offline
	}
	pin, held, err := client.pins.Pin(repo.repoId, EvsErasureRefId(repo.repoId))
	if err != nil {
		return nil, err
	}
	if held && 0 < pin.Version {
		if pin.Version != kept.HeadVersion || pin.Chain != kept.HeadChain {
			return nil, offline
		}
	} else if kept.HeadVersion != 0 {
		return nil, offline
	}
	erasures := []*EvsErasure{}
	for _, erasure := range kept.Erasures {
		erasures = append(erasures, &EvsErasure{
			Version: erasure.Version, ErasureId: erasure.ErasureId, Complete: erasure.Complete, Completion: erasure.Completion,
			Unchecked: erasure.Unchecked, Note: erasure.Note,
		})
	}
	return erasures, nil
}
