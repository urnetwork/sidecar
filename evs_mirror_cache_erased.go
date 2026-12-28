//go:build !sidecar_http && !ios_extension

// What the network's ERASEs name leaves this device's disk cache (§11.12's after row, §11.11's cache row). The cache
// (evs_mirror_cache.go) keeps what this device read from a store another device holds, a slot copy with its keys among
// it. The holder takes an erased key out of its own slot; each other device takes its copy out here:
//
//	when     as a generation attaches, which is each time the device connects, at the holder link's next change of
//	         state and an endpoint swap, and every EvsSettings.SubscribeResyncInterval, for each repo the cache holds a
//	         slot copy of; for one repo as soon as a pin of its erasure ref rises, whichever call of the client raised
//	         it. A pass that failed runs again after SubscribeRetryMaxWait at the latest. A cache with no slot copy
//	         asks nothing until a read puts its first. A read of the ERASEs for any other end (ReadErasures) applies
//	         what it verified too (cacheDropErased), one that a kept read of the repo makes for that alone among them
//	         (evs_mirror_cache_destroyed.go), so a device whose component runs no pass lets go as well
//	asks     a repo: its erasure ref's head, read fresh. Where that is past what this device did, the ref's
//	         statements, and each new ERASE's push record for the slots it names
//	takes    for each slot an ERASE that counts in full names: the versions read with that slot's copy, the segments,
//	         ranges and inline records no other cached version of the repo names, and the copy. All of it is a copy of
//	         what the holder has, so what another entry kept in the same slot is fetched again when it is next read
//	left     all of it, once the network's storage has moved from that device to the hosted store as a whole
//	stays    a queued write's content (EvsCachePinQueued), which no holder has yet; what an ERASE names that nothing
//	         shows was an admin's (evs_erase_judged.go), which is judged again at each full pass; and a segment this
//	         device wrote and no cached version names, which nobody opens without its key
//	order    objects, versions, slot copies, then the repo's record of how far it went (cache/erased), so a pass cut
//	         short finds the copy again and does the rest
//	reads    a read that began before this device heard of an ERASE keeps nothing (cacheRead), so none puts back what
//	         a pass took. Away from the holder, what was read before an ERASE this device knows of is read again once
//	         a pass applied it (evsCachedVersion.matchesErasurePin), and not before
//
// Not covered: a slot read again in the moment between an ERASE's commit and the holder's rewrite of that slot. Its
// path was removed or written anew before the ERASE, so only a read of an old version by its number could.
//
// It shares evs_component.go's build constraints. One loop per generation; safe beside every other use of the cache.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Takes what ERASEs name out of the cache until ctx ends: see the file header's when row.
func (self *EvsClient) runCacheErasures(ctx context.Context) {
	cache := self.mirrorCache()
	seen := map[Id]evsCacheErased{}
	holds := false
	// when every repo is due, zero for now: other repos' ERASEs never put it off
	var dueAt time.Time
	for ctx.Err() == nil {
		// before the pass, so a change of state meanwhile is not missed
		changed, swapped := self.holderChanged(), self.http.endpointSwapped()
		raised, now := self.subscriber.takeErased(), self.clock.Now()
		all := !now.Before(dueAt)
		if all {
			raised = nil
		}
		var err error
		if all || 0 < len(raised) {
			holds, err = self.passCacheErasures(ctx, seen, raised)
		}
		if ctx.Err() != nil {
			return
		}
		switch {
		case err != nil:
			if !errors.Is(err, ErrEvsHolderOffline) {
				self.log.Warningf("[evs]erased copies stay in the cache for now: %v", err)
			}
			// what failed is due again with everything else
			retryAt := now.Add(min(self.settings.SubscribeRetryMaxWait, self.settings.SubscribeResyncInterval))
			if all || retryAt.Before(dueAt) {
				dueAt = retryAt
			}
		case all:
			dueAt = now.Add(self.settings.SubscribeResyncInterval)
		}
		// a cache with no slot copy waits for its first, with no timer
		var again <-chan time.Time
		added := cache.slotAdded
		if holds {
			again, added = self.clock.After(dueAt.Sub(now)), nil
		}
		select {
		case <-ctx.Done():
		case <-self.subscriber.erasedWake:
			// a change of state beside it is not passed over
			select {
			case <-changed:
			case <-swapped:
			default:
				continue
			}
		case <-changed:
		case <-swapped:
		case <-added:
		case <-again:
		}
		dueAt = time.Time{}
	}
}

// One pass over the repos in only, every repo for nil, of those the cache holds a slot copy of. seen is each repo's
// erasure ref as the last pass found it. Answers false where the cache holds no slot copy.
func (self *EvsClient) passCacheErasures(ctx context.Context, seen map[Id]evsCacheErased, only []Id) (bool, error) {
	if _, active := self.cacheReadStore(); !active {
		if self.cacheLeftBehind() {
			return false, self.mirrorCache().dropUnqueued(ctx)
		}
		return false, nil
	}
	if only != nil {
		// a pass's own reads raise the pins too
		only = slices.DeleteFunc(slices.Clone(only), func(repoId Id) bool {
			pin, _, err := self.pins.Pin(repoId, EvsErasureRefId(repoId))
			return err == nil && pin != nil && seen[repoId] == evsCacheErased{Version: pin.Version, Chain: pin.Chain}
		})
		if len(only) == 0 {
			return true, nil
		}
	}
	repoIds, err := self.mirrorCache().slotRepoIds(ctx)
	if err != nil {
		return true, err
	}
	errs := []error{}
	for _, repoId := range repoIds {
		if only != nil && !slices.Contains(only, repoId) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return true, err
		}
		head, err := self.Repo(repoId).dropErasedCopies(ctx)
		if err == nil {
			seen[repoId] = head
			continue
		}
		errs = append(errs, fmt.Errorf("repo %s: %w", repoId, err))
		if errors.Is(err, ErrEvsHolderOffline) {
			break
		}
	}
	return 0 < len(repoIds), errors.Join(errs...)
}

// Applies the repo's ERASEs this device has not applied yet to its cache, and answers the erasure ref's head it read.
// An ERASE whose record does not read holds back the record of how far it went, never the others.
func (self *EvsRepo) dropErasedCopies(ctx context.Context) (evsCacheErased, error) {
	cache := self.client.mirrorCache()
	store, err := cache.repoStore(self.repoId)
	if err != nil {
		return evsCacheErased{}, err
	}
	refId := EvsErasureRefId(self.repoId)
	head, err := self.readHeadAlone(ctx, refId, true)
	if err != nil {
		return evsCacheErased{}, err
	}
	found := evsCacheErased{Version: head.Version, Chain: head.Chain}
	first := evsCacheErased{Chain: EvsChainStart(self.repoId, refId)}
	done := first
	stored, err := evsCacheReadJson[evsCacheErased](store, evsCacheErasedName)
	if err != nil {
		// what was applied is applied again, which takes nothing more
		self.client.log.Warningf("[evs]the record of repo %s's erasures in the cache: %v", self.repoId, err)
	} else if stored != nil {
		done = *stored
	}
	if head.Version == 0 || found == done {
		return found, nil
	}
	walked, unchecked, err := self.walkErasuresTo(ctx, head)
	if err != nil {
		return evsCacheErased{}, err
	}
	if 0 < done.Version && (uint64(len(walked)) < done.Version || walked[done.Version-1].Chain != done.Chain) {
		// another history, a reseed's
		done = first
	}
	slots := map[string]bool{}
	reached, held, uncounted := done, false, false
	errs := []error{}
	for _, statement := range walked[done.Version:] {
		destroys := evsIsErase(statement) && statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION) == 0
		switch {
		case destroys && unchecked[statement.Version]:
			held, uncounted = true, true
		case destroys:
			checked, err := self.pushPayload(ctx, head, statement)
			if err != nil {
				held = true
				errs = append(errs, fmt.Errorf("the ERASE at version %d: %w", statement.Version, err))
				break
			}
			for _, key := range checked.Erased {
				slots[evsCacheSlotName(key.SlotId.Bytes())] = true
			}
		}
		if err := ctx.Err(); err != nil {
			return evsCacheErased{}, err
		}
		if 0 < len(errs) && errors.Is(errs[len(errs)-1], ErrEvsHolderOffline) {
			break
		}
		if !held {
			reached = evsCacheErased{Version: statement.Version, Chain: statement.Chain}
		}
	}
	if err := cache.dropErased(ctx, self.repoId, slots, done, reached); err != nil {
		return evsCacheErased{}, errors.Join(append(errs, err)...)
	}
	cache.holdErasedBack(self.repoId, found, uncounted && len(errs) == 0)
	return found, errors.Join(errs...)
}

// Applies what a read of the erasure ref verified, every ERASE after afterVersion through head, as a pass does: see the
// file header's takes, stays and order rows.
func (self *EvsClient) cacheDropErased(repoId Id, head *EvsVerifiedHead, afterVersion uint64, erasures []*EvsErasure) error {
	cache := self.mirrorCache()
	record, applied, err := func() (*evsCacheDestroyedRecord, *evsCacheErased, error) {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
			return nil, nil, err
		}
		record, err := self.cacheDestroyedWithLock(cache, repoId)
		return record, cache.erasedThrough(repoId), err
	}()
	if err != nil || record == nil {
		return err
	}
	if !bytes.Equal(evsCacheReseedOf(head), record.ErasureReseedId) {
		// read before the pin fell: its versions are the lost history's
		return nil
	}
	if head.Version <= afterVersion {
		// it read no ERASE
		return nil
	}
	first := evsCacheErased{Chain: EvsChainStart(repoId, head.RefId)}
	done := first
	if applied != nil {
		if chain, known := head.chainAt(applied.Version); known && chain == applied.Chain {
			done = *applied
		} else if 0 < afterVersion {
			// another history's: the next read takes the ref from its first
			return cache.dropErased(context.Background(), repoId, nil, *applied, first)
		}
	}
	if done.Version < afterVersion || head.Version <= done.Version {
		// the read left out an ERASE not applied yet, or holds none that is new
		return nil
	}
	slots := map[string]bool{}
	reached, heldBack := evsCacheErased{Version: head.Version, Chain: head.Chain}, false
	for _, erasure := range erasures {
		switch {
		case erasure.Version <= done.Version || erasure.Completion:
		case erasure.Unchecked:
			if !heldBack {
				reached, heldBack = done, true
				if chain, known := head.chainAt(erasure.Version - 1); known && done.Version < erasure.Version-1 {
					reached = evsCacheErased{Version: erasure.Version - 1, Chain: chain}
				}
			}
		default:
			for _, key := range erasure.Keys {
				slots[evsCacheSlotName(key.SlotId.Bytes())] = true
			}
		}
	}
	// one cut short leaves the rest to the next
	if err := cache.dropErased(context.Background(), repoId, slots, done, reached); err != nil {
		return err
	}
	cache.holdErasedBack(repoId, evsCacheErased{Version: head.Version, Chain: head.Chain}, heldBack)
	return nil
}

// Takes the slots' copies and what was read with them, and then notes that the repo's ERASEs are applied through reached,
// where they were through done.
func (self *evsMirrorCache) dropErased(ctx context.Context, repoId Id, slots map[string]bool, done evsCacheErased, reached evsCacheErased) error {
	if err := self.dropSlots(ctx, repoId, slots); err != nil {
		return err
	}
	if reached == done {
		return nil
	}
	store, err := self.repoStore(repoId)
	if err != nil {
		return err
	}
	return evsCacheWriteJson(store, evsCacheErasedName, &reached)
}

// Notes whether an ERASE that doesn't count in full is all that is left of the repo's through head, its erasure ref's.
func (self *evsMirrorCache) holdErasedBack(repoId Id, head evsCacheErased, heldBack bool) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if !heldBack {
		delete(self.erasedHeldBack, repoId)
		return
	}
	if self.erasedHeldBack == nil {
		self.erasedHeldBack = map[Id]evsCacheErased{}
	}
	self.erasedHeldBack[repoId] = head
}

// The repos the cache holds a slot copy of, none where it was never made.
func (self *evsMirrorCache) slotRepoIds(ctx context.Context) ([]Id, error) {
	seen := map[Id]bool{}
	repoIds := []Id{}
	err := self.eachEntry(ctx, func(entry *evsCacheEntry) bool {
		return entry.kind == evsCacheSlot
	}, func(entry *evsCacheEntry, page int) error {
		if !seen[entry.repoId] {
			seen[entry.repoId] = true
			repoIds = append(repoIds, entry.repoId)
		}
		return nil
	})
	slices.SortFunc(repoIds, func(a Id, b Id) int { return a.Cmp(b) })
	return repoIds, err
}

// Each entry of the index that want takes, with its page. The lock is held for a page's reading alone, so a read is not
// held up for the length of the walk, and an entry visit is handed may be gone.
func (self *evsMirrorCache) eachEntry(ctx context.Context, want func(entry *evsCacheEntry) bool, visit func(entry *evsCacheEntry, page int) error) error {
	pageCount, err := func() (int, error) {
		self.lock.Lock()
		defer self.lock.Unlock()
		made, err := self.loadIfMadeWithLock()
		if err != nil || !made {
			return 0, err
		}
		return len(self.pages), nil
	}()
	if err != nil {
		return err
	}
	for page := range pageCount {
		if err := ctx.Err(); err != nil {
			return err
		}
		wanted, err := func() ([]*evsCacheEntry, error) {
			self.lock.Lock()
			defer self.lock.Unlock()
			if self.pages[page].fileCount == 0 {
				return nil, nil
			}
			entries, err := self.readPage(page)
			return slices.DeleteFunc(entries, func(entry *evsCacheEntry) bool { return !want(entry) }), err
		}()
		if err != nil {
			return err
		}
		for _, entry := range wanted {
			if err := visit(entry, page); err != nil {
				return err
			}
		}
	}
	return nil
}

// The objects each cached version of the repo names, with the version's name and page. A version that does not read
// serves nobody and goes.
func (self *evsMirrorCache) eachVersionObjects(ctx context.Context, repoId Id, visit func(name string, page int, objects []string)) error {
	return self.eachEntry(ctx, func(entry *evsCacheEntry) bool {
		return entry.kind == evsCacheVersion && entry.repoId == repoId
	}, func(entry *evsCacheEntry, page int) error {
		self.lock.Lock()
		defer self.lock.Unlock()
		record, err := self.versionRecordWithLock(repoId, entry.name, page)
		if err != nil {
			return self.removeWithLock(repoId, entry.name, page)
		}
		if record != nil {
			visit(entry.name, page, record.Objects)
		}
		return nil
	})
}

// Takes the repo's copies of slots, by their names in the cache, and what was read with them: see the file header's
// takes, stays and order rows.
func (self *evsMirrorCache) dropSlots(ctx context.Context, repoId Id, slots map[string]bool) error {
	if len(slots) == 0 {
		return nil
	}
	versionPages := map[string]int{}
	objects := map[string]bool{}
	if err := self.eachVersionObjects(ctx, repoId, func(name string, page int, named []string) {
		if !slices.ContainsFunc(named, func(object string) bool { return slots[object] }) {
			return
		}
		versionPages[name] = page
		for _, object := range named {
			if !slots[object] {
				objects[object] = true
			}
		}
	}); err != nil {
		return err
	}
	if 0 < len(objects) {
		if err := self.eachVersionObjects(ctx, repoId, func(name string, page int, named []string) {
			if _, goes := versionPages[name]; goes {
				return
			}
			for _, object := range named {
				delete(objects, object)
			}
		}); err != nil {
			return err
		}
	}
	for object := range objects {
		if err := self.dropObject(ctx, repoId, object); err != nil {
			return err
		}
	}
	for name, page := range versionPages {
		if err := func() error {
			self.lock.Lock()
			defer self.lock.Unlock()
			return self.removeWithLock(repoId, name, page)
		}(); err != nil {
			return err
		}
	}
	return self.eachEntry(ctx, func(entry *evsCacheEntry) bool {
		return entry.kind == evsCacheSlot && entry.repoId == repoId && slots[entry.name]
	}, func(entry *evsCacheEntry, page int) error {
		return self.dropObject(ctx, repoId, entry.name)
	})
}

// Whether the cache is what is left of a store at home, once the whole of the network's storage is with the hosted store,
// which nothing is cached of. A store that is only out of reach says nothing of that.
func (self *EvsClient) cacheLeftBehind() bool {
	sidecar := func() *Sidecar {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.effectLookupSidecar
	}()
	return sidecar != nil && sidecar.usesHostedStoreAlone()
}

// Takes everything away but what a queued write pins, which exists nowhere else.
func (self *evsMirrorCache) dropUnqueued(ctx context.Context) error {
	return self.eachEntry(ctx, func(entry *evsCacheEntry) bool {
		return entry.pins&EvsCachePinQueued == 0
	}, func(entry *evsCacheEntry, page int) error {
		self.lock.Lock()
		defer self.lock.Unlock()
		entries, err := self.readPage(page)
		if err != nil {
			return err
		}
		if index := evsCacheFind(entries, entry.repoId, entry.name); index < 0 || entries[index].pins&EvsCachePinQueued != 0 {
			return nil
		}
		return self.removeWithLock(entry.repoId, entry.name, page)
	})
}

// Takes one object's file and entry away, unless a queued write pins it.
func (self *evsMirrorCache) dropObject(ctx context.Context, repoId Id, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	page := self.objectPage(repoId, name)
	entries, err := self.readPage(page)
	if err != nil {
		return err
	}
	if index := evsCacheFind(entries, repoId, name); 0 <= index && entries[index].pins&EvsCachePinQueued != 0 {
		return nil
	}
	return self.removeWithLock(repoId, name, page)
}
