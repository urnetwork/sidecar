//go:build !ios_extension

// What a device's cache lets go of once it learns that content was destroyed (§11.11's Drops and §11.12's after row;
// D-EVS-76). evs_mirror.go and Sidecar.ApplyExecutedDrop take it out of the mirror's families as a sync applies an ERASE
// or a DROP; a device that only reads and caches runs no such sync, so the cache does it here:
//
//	erase    the keys an ERASE destroyed go out of the slot copies, a copy left with none whole, as a read of the repo's
//	         erasure ref verifies the ERASE; the head that holds it is noted before it is pinned, and the next kept read
//	         of the repo reads the ref where nobody else has. No version cached before the ERASE is shown meanwhile
//	         (evs_read_offline.go's pins)
//	fell     a reseed or an import lowers the erasure ref's pin: what was noted of the ref is of the history that went, and
//	         the store in use numbers its own ERASEs over again. The erase row starts anew from the pin as it fell, with
//	         every ERASE through it still to be applied
//	drop     once a DROP's window passed, every segment, range, inline record and slot copy goes that no cached version
//	         it does not list names, a queued write's aside; statements and entries stay. The DROP's statement is noted before
//	         the head that holds it is pinned; its list is read, from its push's record, at the end of the next kept
//	         read of the repo, usually the one that verified the head. Until then no version read before the DROP is
//	         shown away from the holder, since the list may name it. A cancel takes back a DROP still waiting; one that a
//	         mirror's sync read already holds nothing back, since it lists nothing, and no more does the DROP it took back
//	gap      a head past the catch-up budget comes without the statements before it: the repo's drop table names the
//	         DROPs among them
//	lost     a repo this device may read no longer, or that is deleted, leaves the cache whole as the config log says so
//	         (search_lost_read.go), a queued write's files aside (§5.9's delete row, §11.12's start row)
//	late     a read that began before the ERASE, the DROP or the look that found the repo lost keeps nothing: what it
//	         fetched may be what went
//
// <repo>/cache/destroyed holds what was noted, so a restart loses none of it. It holds no path. A note or a removal that
// fails is logged and tried again by a later read, one in EvsSettings.QueueRetryInterval; the read that met it is answered
// as ever.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const evsCacheDestroyedName = "destroyed"

// What this device knows was destroyed of a repo, as the cache keeps it.
type evsCacheDestroyedRecord struct {
	// the history the erasure ref's versions below are of: what its pin was last lowered by, none before one
	ErasureReseedId []byte `json:"erasure_reseed_id,omitempty"`
	// the head of the erasure ref last verified, version 0 for none
	ErasureVersion uint64            `json:"erasure_version"`
	ErasureChain   [sha256.Size]byte `json:"erasure_chain"`
	// the version of that ref through which each ERASE's keys are out of the slot copies
	ErasedThrough uint64 `json:"erased_through"`
	// by ref id
	Refs map[string]*evsCacheRefDrops `json:"refs,omitempty"`
}

// A ref's DROPs.
type evsCacheRefDrops struct {
	// the history they are of: the reseed the ref's pin was last lowered by, none before one
	ReseedId []byte `json:"reseed_id,omitempty"`
	// the newest DROP noted
	Through uint64 `json:"through"`
	// a head came without the statements before it, so the drop table is to be asked
	AskTable bool `json:"ask_table,omitempty"`
	// the DROPs whose lists were not applied yet, by version
	Due []*evsCacheDueDrop `json:"due,omitempty"`
}

// A DROP or a cancel to be applied.
type evsCacheDueDrop struct {
	Version uint64 `json:"version"`
	PushId  []byte `json:"push_id"`
	// where its body was read and its window stands open: when it ends
	NotBeforeMs int64 `json:"not_before_ms,omitempty"`
	// its body was read, and it is a cancel, or a cancel whose body was read took it back
	Cancel bool `json:"cancel,omitempty"`
}

// Whether the window it can be canceled in still stands open at now.
func (self *evsCacheDueDrop) waits(now time.Time) bool {
	return self.NotBeforeMs != 0 && now.Before(evsTime(self.NotBeforeMs))
}

// Whether the statement is a DROP's or a cancel's.
func (self *EvsVerifiedStatement) dropped() bool {
	return self != nil && self.Statement != nil && self.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) != 0
}

// What the pin was last lowered by, a reseed's incident or an import's migration, nil for no pin and one that never fell.
func evsPinReseedId(pin *EvsPin) []byte {
	if pin == nil || pin.Loss == nil {
		return nil
	}
	return pin.Loss.IncidentId
}

// The fell row, pin being the erasure ref's as it stands: starts the erase row over where the pin fell since what was
// noted.
func (self *evsCacheDestroyedRecord) followErasurePin(pin *EvsPin) {
	reseedId := evsPinReseedId(pin)
	if bytes.Equal(self.ErasureReseedId, reseedId) {
		return
	}
	self.ErasureReseedId, self.ErasureVersion, self.ErasureChain, self.ErasedThrough = reseedId, 0, [sha256.Size]byte{}, 0
	if pin != nil {
		self.ErasureVersion, self.ErasureChain = pin.Version, pin.Chain
	}
}

// What this device knows was destroyed of the repo, its erase row under the history the erasure ref's pin stands in. The
// caller holds the cache's lock.
func (self *EvsClient) cacheDestroyedWithLock(cache *evsMirrorCache, repoId Id) (*evsCacheDestroyedRecord, error) {
	record, err := cache.destroyedWithLock(repoId)
	if err != nil {
		return nil, err
	}
	pin, _, err := self.pins.Pin(repoId, EvsErasureRefId(repoId))
	if err != nil {
		return nil, err
	}
	// kept with the next change: a device started again before one finds the same
	record.followErasurePin(pin)
	return record, nil
}

// Has every verified head noted in this build, which keeps a mirror cache.
func init() {
	evsCacheDestroyed = evsCacheNoteDestroyed
}

// Notes what a verified head says was destroyed, before the head is pinned: the erase, drop and gap rows.
func evsCacheNoteDestroyed(client *EvsClient, head *EvsVerifiedHead) {
	isErasures := head.RefId == EvsErasureRefId(head.RepoId)
	erased := isErasures && 0 < head.Version
	// no DROP stands on the erasure ref, nor one that a device which reads format 1 alone could verify
	gap := head.Gap && !isErasures && client.format2Reader() != nil
	drops := []*evsCacheDueDrop{}
	for _, statement := range slices.Concat(head.Statements, head.walkDrops) {
		if statement.dropped() {
			drops = append(drops, &evsCacheDueDrop{Version: statement.Version, PushId: bytes.Clone(statement.Statement.Push.GetPushId())})
		}
	}
	if !erased && len(drops) == 0 && !gap {
		return
	}
	if err := client.cacheNoteDestroyed(head, erased, drops, gap); err != nil {
		client.log.Warningf("[evs]the cache of repo %s keeps what was destroyed until its next read: %v", head.RepoId, err)
	}
}

// Notes the rows of a head under the history its ref's pin stands in.
func (self *EvsClient) cacheNoteDestroyed(head *EvsVerifiedHead, erased bool, drops []*evsCacheDueDrop, gap bool) error {
	pin, _, err := self.pins.Pin(head.RepoId, head.RefId)
	if err != nil {
		return err
	}
	reseedId := evsPinReseedId(pin)
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return err
	}
	record, err := self.cacheDestroyedWithLock(cache, head.RepoId)
	if err != nil {
		return err
	}
	changed := false
	// a page of the ref's history, or a head another read already passed, says nothing the pin does not
	passed := pin != nil && head.Version < pin.Version
	if erased && !passed && (record.ErasureVersion != head.Version || record.ErasureChain != head.Chain) {
		if head.Version <= record.ErasureVersion {
			// a shorter history under the same pin: which of its ERASEs were applied is not known
			record.ErasedThrough = 0
		}
		record.ErasureVersion, record.ErasureChain, changed = head.Version, head.Chain, true
	}
	if 0 < len(drops) || gap {
		name := head.RefId.String()
		ref := record.Refs[name]
		if ref == nil || !bytes.Equal(ref.ReseedId, reseedId) {
			ref = &evsCacheRefDrops{ReseedId: reseedId}
		}
		if ref.note(drops) || (gap && !ref.AskTable) {
			ref.AskTable = ref.AskTable || gap
			record.Refs[name] = ref
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return cache.writeDestroyedWithLock(head.RepoId, record)
}

// Takes the drops past the newest noted, in the order they committed, and answers whether there was one.
func (self *evsCacheRefDrops) note(drops []*evsCacheDueDrop) bool {
	noted := false
	for _, drop := range slices.SortedFunc(slices.Values(drops), func(a *evsCacheDueDrop, b *evsCacheDueDrop) int { return cmp.Compare(a.Version, b.Version) }) {
		if self.Through < drop.Version {
			self.Due = append(self.Due, drop)
			self.Through = drop.Version
			noted = true
		}
	}
	return noted
}

// What was noted of the repo, read from its file once.
func (self *evsMirrorCache) destroyedWithLock(repoId Id) (*evsCacheDestroyedRecord, error) {
	if record := self.destroyed[repoId]; record != nil {
		return record, nil
	}
	store, err := self.repoStore(repoId)
	if err != nil {
		return nil, err
	}
	record, err := evsCacheReadJson[evsCacheDestroyedRecord](store, evsCacheDestroyedName)
	if err != nil {
		return nil, err
	}
	if record == nil {
		record = &evsCacheDestroyedRecord{}
	}
	if record.Refs == nil {
		record.Refs = map[string]*evsCacheRefDrops{}
	}
	if self.destroyed == nil {
		self.destroyed = map[Id]*evsCacheDestroyedRecord{}
	}
	self.destroyed[repoId] = record
	return record, nil
}

// Keeps a repo's record of what was destroyed beside its cached versions. The caller holds lock.
func (self *evsMirrorCache) writeDestroyedWithLock(repoId Id, record *evsCacheDestroyedRecord) error {
	store, err := self.repoStore(repoId)
	if err != nil {
		return err
	}
	return evsCacheWriteJson(store, evsCacheDestroyedName, record)
}

// Whether a read that began at erasurePin and was answered at head began before something the cache let go of since: the
// late row. The caller holds the cache's lock.
func (self *EvsClient) cacheDestroyedSinceWithLock(cache *evsMirrorCache, repoId Id, erasurePin *EvsPin, head *EvsVerifiedHead) (bool, error) {
	record, err := self.cacheDestroyedWithLock(cache, repoId)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(evsPinReseedId(erasurePin), record.ErasureReseedId) {
		// the pin fell while it read, and its version says nothing of the ERASEs since
		return true, nil
	}
	began := uint64(0)
	if erasurePin != nil {
		began = erasurePin.Version
	}
	if began < record.ErasureVersion {
		return true, nil
	}
	ref := record.Refs[head.RefId.String()]
	return ref != nil && bytes.Equal(ref.ReseedId, evsCacheReseedOf(head)) && head.Version < ref.Through, nil
}

// Whether a DROP this device knows of may list the cached version and was not applied yet: the drop row.
func (self *evsMirrorCache) maybeDropped(repoId Id, cached *evsCachedVersion, now time.Time) (bool, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.maybeDroppedWithLock(repoId, cached, now)
}

// maybeDropped for a caller that holds lock.
func (self *evsMirrorCache) maybeDroppedWithLock(repoId Id, cached *evsCachedVersion, now time.Time) (bool, error) {
	record, err := self.destroyedWithLock(repoId)
	if err != nil {
		return false, err
	}
	ref := record.Refs[cached.refId.String()]
	if ref == nil || !bytes.Equal(ref.ReseedId, cached.reseedId) {
		return false, nil
	}
	return slices.ContainsFunc(ref.Due, func(due *evsCacheDueDrop) bool {
		return !due.Cancel && cached.headVersion < due.Version && !due.waits(now)
	}), nil
}

// Notes that the statement walked is a cancel, whose body a mirror's sync read and held to target, the DROP it names at
// version targetVersion: both stay due, since the DROP is to be taken back, and hold no version back meanwhile.
func (self *evsMirrorCache) noteCancel(
	repoId Id, refId Id, reseedId []byte, walked *EvsVerifiedStatement, targetVersion uint64, target *EvsStatement,
) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	if made, err := self.loadIfMadeWithLock(); err != nil || !made {
		return err
	}
	record, err := self.destroyedWithLock(repoId)
	if err != nil {
		return err
	}
	ref := record.Refs[refId.String()]
	if ref == nil || !bytes.Equal(ref.ReseedId, reseedId) {
		return nil
	}
	noted := false
	for _, due := range ref.Due {
		isCancel := due.Version == walked.Version && bytes.Equal(due.PushId, walked.Statement.Push.GetPushId())
		isTarget := due.Version == targetVersion && bytes.Equal(due.PushId, target.Push.GetPushId())
		if (isCancel || isTarget) && !due.Cancel {
			due.Cancel = true
			noted = true
		}
	}
	if !noted {
		return nil
	}
	return self.writeDestroyedWithLock(repoId, record)
}

// The erase row, once a read of the erasure ref verified every ERASE after afterVersion through head.
func (self *EvsClient) cacheDropErased(repoId Id, head *EvsVerifiedHead, afterVersion uint64, erasures []*EvsErasure) error {
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return err
	}
	record, err := self.cacheDestroyedWithLock(cache, repoId)
	if err != nil {
		return err
	}
	if !bytes.Equal(evsCacheReseedOf(head), record.ErasureReseedId) {
		// read before the pin fell: its versions are the lost history's
		return nil
	}
	if head.Version <= record.ErasedThrough || record.ErasedThrough < afterVersion {
		// nothing new, or the read left out an ERASE not applied yet
		return nil
	}
	slotIdKeyIndexes := map[Id][]uint32{}
	for _, erasure := range erasures {
		if record.ErasedThrough < erasure.Version {
			for _, key := range erasure.Keys {
				slotIdKeyIndexes[key.SlotId] = append(slotIdKeyIndexes[key.SlotId], uint32(key.KeyIndex))
			}
		}
	}
	for slotId, keyIndexes := range slotIdKeyIndexes {
		if err := cache.dropSlotKeysWithLock(repoId, slotId, keyIndexes, self.clock.Now()); err != nil {
			return err
		}
	}
	record.ErasedThrough = head.Version
	return cache.writeDestroyedWithLock(repoId, record)
}

// Takes the keys at keyIndexes out of the slot copy, as evs did of its own (EvsSlotWithoutKeys), and a copy left with
// none, or that does not read, away.
func (self *evsMirrorCache) dropSlotKeysWithLock(repoId Id, slotId Id, keyIndexes []uint32, now time.Time) error {
	name := evsCacheSlotName(slotId.Bytes())
	store, err := self.repoStore(repoId)
	if err != nil {
		return err
	}
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	defer reader.Close()
	held, err := io.ReadAll(io.LimitReader(reader, int64(DefaultEvsFormatSettings().SlotMaxByteCount)+1))
	if err != nil {
		return err
	}
	kept, removedCount, err := EvsSlotWithoutKeys(held, keyIndexes)
	if err == nil && removedCount == 0 {
		return nil
	}
	if err == nil {
		var slot *protocol.EvsSlotObject
		if slot, err = EvsDecodeSlotObject(kept); err == nil && 0 < len(slot.GetKeys()) {
			entry := &evsCacheEntry{kind: evsCacheSlot, name: name, byteCount: int64(len(kept))}
			return self.putWithLock(repoId, entry, now, func(writer io.Writer) error {
				_, err := writer.Write(kept)
				return err
			})
		}
	}
	return self.removeWithLock(repoId, name, self.objectPage(repoId, name))
}

// Takes away each file of the repo that gone names, none a queued write waits on, a page of the index at a time.
func (self *evsMirrorCache) sweepWithLock(repoId Id, gone func(entry *evsCacheEntry) bool) error {
	store, err := self.repoStore(repoId)
	if err != nil {
		return err
	}
	for page := range self.pages {
		if self.pages[page].fileCount == 0 {
			continue
		}
		entries, err := self.readPage(page)
		if err != nil {
			return err
		}
		kept := make([]*evsCacheEntry, 0, len(entries))
		for index, entry := range entries {
			if entry.repoId != repoId || entry.pins&EvsCachePinQueued != 0 || !gone(entry) {
				kept = append(kept, entry)
				continue
			}
			if err := store.Remove(entry.name); err != nil {
				// what went so far leaves the index with its files
				return errors.Join(err, self.writePageWithLock(page, append(kept, entries[index:]...)))
			}
		}
		if len(kept) == len(entries) {
			continue
		}
		if err := self.writePageWithLock(page, kept); err != nil {
			return err
		}
	}
	return nil
}

// Reads what was noted of the repo and not applied yet, and applies it: the erase, drop and gap rows. One caller at a
// time does it; another goes on without.
func (self *EvsClient) cacheApplyDestroyed(ctx context.Context, repo *EvsRepo) error {
	cache := self.mirrorCache()
	refs := map[string]*evsCacheRefDrops{}
	erased, erasedThrough := false, uint64(0)
	works, err := func() (bool, error) {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		now := self.clock.Now()
		if cache.applying[repo.repoId] || now.Before(cache.applyAfter[repo.repoId]) {
			return false, nil
		}
		if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
			return false, err
		}
		record, err := self.cacheDestroyedWithLock(cache, repo.repoId)
		if err != nil {
			return false, err
		}
		erased, erasedThrough = record.ErasedThrough < record.ErasureVersion, record.ErasedThrough
		for name, ref := range record.Refs {
			work := &evsCacheRefDrops{ReseedId: ref.ReseedId, Through: ref.Through, AskTable: ref.AskTable}
			for _, due := range ref.Due {
				if !due.waits(now) {
					work.Due = append(work.Due, &evsCacheDueDrop{Version: due.Version, PushId: due.PushId, NotBeforeMs: due.NotBeforeMs})
				}
			}
			if work.AskTable || 0 < len(work.Due) {
				refs[name] = work
			}
		}
		if !erased && len(refs) == 0 {
			return false, nil
		}
		if cache.applying == nil {
			cache.applying, cache.applyAfter = map[Id]bool{}, map[Id]time.Time{}
		}
		cache.applying[repo.repoId] = true
		return true, nil
	}()
	if err != nil || !works {
		return err
	}
	errs := []error{}
	defer func() {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		delete(cache.applying, repo.repoId)
		delete(cache.applyAfter, repo.repoId)
		if errors.Join(errs...) != nil {
			cache.applyAfter[repo.repoId] = self.clock.Now().Add(self.settings.QueueRetryInterval)
		}
	}()
	if erased {
		// what it verifies reaches cacheDropErased (evs_erase_offline.go)
		_, err := repo.ReadErasures(ctx, erasedThrough)
		errs = append(errs, err)
	}
	for name, ref := range refs {
		refId, err := ParseId(name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, self.cacheApplyRefDrops(ctx, repo, refId, ref))
	}
	return errors.Join(errs...)
}

// One ref's.
func (self *EvsClient) cacheApplyRefDrops(ctx context.Context, repo *EvsRepo, refId Id, ref *evsCacheRefDrops) error {
	head, err := repo.readHeadAlone(ctx, refId, false)
	if err != nil {
		return err
	}
	if ref.AskTable {
		statuses, err := repo.dropStatuses(ctx)
		if err != nil {
			return err
		}
		listed := []*evsCacheDueDrop{}
		for _, status := range statuses {
			held := slices.ContainsFunc(ref.Due, func(due *evsCacheDueDrop) bool { return due.Version == status.GetVersion() })
			if bytes.Equal(status.GetRefId(), refId[:]) && !held {
				listed = append(listed, &evsCacheDueDrop{Version: status.GetVersion(), PushId: status.GetPushId()})
			}
		}
		ref.Due = append(ref.Due, listed...)
		slices.SortFunc(ref.Due, func(a *evsCacheDueDrop, b *evsCacheDueDrop) int { return cmp.Compare(a.Version, b.Version) })
	}
	// what each says, before any is applied: a cancel comes after the DROP it takes back
	ended, waiting, cancelled := map[uint64]bool{}, map[uint64]int64{}, map[uint64]bool{}
	lists := map[uint64]*EvsDropLists{}
	for _, due := range ref.Due {
		statement, err := repo.dropStatement(ctx, head, &protocol.EvsDropStatus{Version: due.Version, PushId: due.PushId})
		if errors.Is(err, ErrEvsDropNotPending) {
			// the ref's history holds it no more
			ended[due.Version] = true
			continue
		}
		if err != nil {
			return err
		}
		listing, err := func() (*EvsDropLists, error) {
			content, err := repo.pushContentElided(ctx, head, statement)
			if err != nil {
				return nil, err
			}
			defer content.Close()
			if content.Payload.Drop == nil {
				return nil, fmt.Errorf("%w: a drop's push with no body", ErrEvsReplyInvalid)
			}
			return NewEvsDropLists(statement.Statement.Push, content.Payload.Drop.Body)
		}()
		if err != nil {
			return err
		}
		ended[due.Version] = true
		if history := listing.History(); history.GetAction() == evsDropActionCancel {
			cancelled[history.GetCancelsVersion()] = true
		} else if self.clock.Now().Before(evsTime(history.GetNotBeforeMs())) {
			ended[due.Version], waiting[due.Version] = false, history.GetNotBeforeMs()
		} else {
			lists[due.Version] = listing
		}
	}
	applied := []*EvsDropLists{}
	for version, listing := range lists {
		if !cancelled[version] {
			applied = append(applied, listing)
		}
	}
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if 0 < len(applied) {
		if err := cache.dropListedWithLock(repo.repoId, refId, applied); err != nil {
			return err
		}
	}
	record, err := cache.destroyedWithLock(repo.repoId)
	if err != nil {
		return err
	}
	held := record.Refs[refId.String()]
	if held == nil || !bytes.Equal(held.ReseedId, ref.ReseedId) {
		return nil
	}
	if ref.AskTable {
		held.AskTable = false
		for _, due := range ref.Due {
			if !slices.ContainsFunc(held.Due, func(other *evsCacheDueDrop) bool { return other.Version == due.Version }) {
				held.Due = append(held.Due, due)
			}
			held.Through = max(held.Through, due.Version)
		}
		slices.SortFunc(held.Due, func(a *evsCacheDueDrop, b *evsCacheDueDrop) int { return cmp.Compare(a.Version, b.Version) })
	}
	held.Due = slices.DeleteFunc(held.Due, func(due *evsCacheDueDrop) bool { return ended[due.Version] || cancelled[due.Version] })
	for _, due := range held.Due {
		if notBeforeMs, ok := waiting[due.Version]; ok {
			due.NotBeforeMs = notBeforeMs
		}
	}
	return cache.writeDestroyedWithLock(repo.repoId, record)
}

// Takes away every content file of the repo that no cached version names but those of the ref that one of lists covers. A
// segment this device wrote is cached before any version names it (evs_upload.go), so one of a version it never read back
// is found by nothing's naming it.
func (self *evsMirrorCache) dropListedWithLock(repoId Id, refId Id, lists []*EvsDropLists) error {
	store, err := self.repoStore(repoId)
	if err != nil {
		return err
	}
	var failed error
	named := map[[16]byte]bool{}
	err = self.sweepWithLock(repoId, func(entry *evsCacheEntry) bool {
		if entry.kind != evsCacheVersion || failed != nil {
			return false
		}
		record, err := evsCacheReadVersionRecord(store, entry.name)
		if err != nil {
			failed = err
			return false
		}
		if record == nil {
			// a kill's: its entry leaves the index
			return true
		}
		if record.listedBy(refId, lists) {
			return false
		}
		for _, name := range record.Objects {
			named[evsCacheNameSum(name)] = true
		}
		for _, inline := range record.Inline {
			named[evsCacheNameSum(inline.Name)] = true
		}
		return false
	})
	if err != nil || failed != nil {
		return errors.Join(err, failed)
	}
	return self.sweepWithLock(repoId, func(entry *evsCacheEntry) bool {
		switch entry.kind {
		case evsCacheSegment, evsCacheRange, evsCacheSlot, evsCacheInline:
			return !named[evsCacheNameSum(entry.name)]
		}
		return false
	})
}

// The lost row: lets go of what the cache holds of each repo that readable does not name, a queued write's files aside.
// genesis is the log's that readable was judged by: a repo with a version read in another store, as before an export was
// brought back, is that store's log to judge, and stays.
func (self *EvsClient) cacheDropUnread(genesis []byte, readable map[Id]bool) error {
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	// before the cache is looked at: a read under way may be the one that makes it
	cache.unreadGenesis, cache.unreadReadable = bytes.Clone(genesis), maps.Clone(readable)
	cache.unreadCount.Add(1)
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return err
	}
	errs := []error{}
	repoIdKept := map[Id]bool{}
	for page := range cache.pages {
		if cache.pages[page].fileCount == 0 {
			continue
		}
		entries, err := cache.readPage(page)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if readable[entry.repoId] || repoIdKept[entry.repoId] {
				continue
			}
			repoIdKept[entry.repoId] = false
			if entry.kind != evsCacheVersion {
				continue
			}
			store, err := cache.repoStore(entry.repoId)
			if err != nil {
				return err
			}
			record, err := evsCacheReadVersionRecord(store, entry.name)
			if err != nil {
				errs = append(errs, err)
				repoIdKept[entry.repoId] = true
				continue
			}
			if record != nil && record.Store.GenesisSha256 != ([sha256.Size]byte{}) && !bytes.Equal(record.Store.GenesisSha256[:], genesis) {
				repoIdKept[entry.repoId] = true
			}
		}
	}
	for repoId, kept := range repoIdKept {
		if !kept {
			errs = append(errs, cache.sweepWithLock(repoId, func(*evsCacheEntry) bool { return true }))
		}
	}
	return errors.Join(errs...)
}

// The late row's question of a repo lost: whether a look since the one a read of store counted as it began found that this
// device may not read the repo.
func (self *evsMirrorCache) lostSinceWithLock(unreadCount uint64, repoId Id, store evsCacheStoreRef) bool {
	return self.unreadCount.Load() != unreadCount && !self.unreadReadable[repoId] && bytes.Equal(self.unreadGenesis, store.GenesisSha256[:])
}

// A name shortened, so that a large cache's names take little memory while its files are held to them.
func evsCacheNameSum(name string) [16]byte {
	sum := sha256.Sum256([]byte(name))
	return [16]byte(sum[:16])
}

// A cached version's stored form, nil where its file is gone.
func evsCacheReadVersionRecord(store SidecarStore, name string) (*evsCachedVersionRecord, error) {
	reader, err := store.Open(name)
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
	record := &evsCachedVersionRecord{}
	if err := json.Unmarshal(data, record); err != nil {
		return nil, fmt.Errorf("%w: a cached version that does not parse", ErrSidecarStoreFailed)
	}
	return record, nil
}

// Whether one of lists, DROPs of refId, covers the version. One of the ref that does not say where its push wrote it is
// taken to be: a read fetches it again.
func (self *evsCachedVersionRecord) listedBy(refId Id, lists []*EvsDropLists) bool {
	if self.RefId != refId.String() {
		return false
	}
	statement, err := ParseEvsStatement(self.Statement)
	if errors.Is(err, ErrEvsFormatUnsupported) {
		statement, err = ParseEvsStatementFormat2(self.Statement)
	}
	if err != nil {
		return true
	}
	tokenPath, err := ParseEvsChangedTokenPath(self.ChangePath)
	if err != nil {
		return true
	}
	return slices.ContainsFunc(lists, func(listing *EvsDropLists) bool {
		_, listed := listing.Lists(max(1, statement.Push.GetPathEpoch()), tokenPath, self.Version, false)
		return listed
	})
}
