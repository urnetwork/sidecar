//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The trim (DESIGN-COMPUTE 52.10, D-JJ-7, JJ-13): a mount holds what this device pushed twice, in its bare repository
// and as the whole sealed segments the cache keeps of its writes (evs_mirror_cache.go). A segment leaves the cache once
// the store's holder has shown that it has it:
//
//	list      replay lists each cached segment a git version it applied introduced, trim/<ref_id> in the mount's sealed
//	          state, written before the ref's record moves past that version. A refused version's segments are never
//	          listed, nor a stopped ref's: their objects need not be in the bare repository
//	confirm   the whole segment read from the holder by the plain read route, which no cache answers, its SHA-256 its id.
//	          The answer counts for that holder and that Genesis alone, and is never stored: a pass that was cut asks
//	          again
//	remove    under one hold of the cache's lock: the store that answered is still the one selected, nothing pins the
//	          segment, and no version the cache keeps for offline reads names it. Before it, with the ref's apply lock and
//	          the upkeep lock held, the ref's record still covers the version, and refs/ur/evs/<ref> stands at the
//	          record's tip and reads
//
// Statements, heads, pins, slots and ranges always stay, and so does all of a device's store where it holds the store
// itself: it lists nothing and removes nothing. A full copy's own families (seg/, slot/, ...) are not trimmed: they are
// there for the loss of the very holder that would confirm. Should the holder go away later, the bare repository has the
// history, as it had it before.
//
// Desktop legs only: no other leg mounts.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// One cached segment of a git version replay applied, waiting for the holder's word.
type evsLocalTrim struct {
	Version uint64 `json:"v"`
	// the segment's id, 64 lowercase hex digits
	SegmentId string `json:"s"`
	ByteCount int64  `json:"n"`
	// when the segment was last put off, unix ms, 0 for never: the holder showed none, or a version kept for offline
	// reads named it
	AskedMs int64 `json:"a,omitempty"`
}

// What a pass found of a segment in the cache.
type evsLocalTrimState int

const (
	// in the cache, and nothing keeps it
	evsLocalTrimFree evsLocalTrimState = iota
	// pinned: looked at again at the next pass
	evsLocalTrimKept
	// named by a version kept for offline reads, which takes a look at every kept version to say
	evsLocalTrimRead
	// not in the cache any more
	evsLocalTrimGone
)

// A test's hook that ends a pass at a point: "confirmed", the holder's answers in and nothing removed, and "removed", the
// segments gone and the list not yet written; nil outside tests.
var evsLocalTrimKillHook func(point string) error

// The ref's list, empty where it has none.
func (self *evsLocalState) trims(refId Id) ([]*evsLocalTrim, error) {
	trims := []*evsLocalTrim{}
	_, err := self.readJson(EvsLocalKey{Family: EvsLocalTrims, RefId: refId}, &trims)
	return trims, err
}

// Writes the ref's list whole, an empty one as no file.
func (self *evsLocalState) writeTrims(refId Id, trims []*evsLocalTrim) error {
	key := EvsLocalKey{Family: EvsLocalTrims, RefId: refId}
	if len(trims) == 0 {
		return self.remove(key)
	}
	return self.writeJson(key, trims)
}

// Adds to the ref's list what it does not name yet: a replay cut before its record is made again from the same version.
func (self *evsLocalState) addTrims(refId Id, added []*evsLocalTrim) error {
	if len(added) == 0 {
		return nil
	}
	trims, err := self.trims(refId)
	if err != nil {
		return err
	}
	listed := map[string]bool{}
	for _, trim := range trims {
		listed[trim.SegmentId] = true
	}
	for _, trim := range added {
		if !listed[trim.SegmentId] {
			listed[trim.SegmentId] = true
			trims = append(trims, trim)
		}
	}
	return self.writeTrims(refId, trims)
}

// Notes the segments of a version whose every check passed and whose objects are in the bare repository or the sink:
// called at the ends of apply that apply it, never for a version merely passed.
func (self *evsGitReplayRun) noteTrims(version uint64, payload *EvsCheckedPayload) {
	for _, object := range payload.NewObjects {
		if object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT {
			self.trims = append(self.trims, &evsLocalTrim{
				Version: version, SegmentId: hex.EncodeToString(object.Id), ByteCount: int64(object.PaddedSize),
			})
		}
	}
}

// Those of trims the cache holds whole, none where the store is not another device's. A cache that cannot be read only
// logs: the replay goes on, and its segments stay.
func (self *EvsGitSyncEngine) cachedTrims(ctx context.Context, trims []*evsLocalTrim) []*evsLocalTrim {
	if len(trims) == 0 {
		return nil
	}
	_, endpoint := self.client.http.withQueueEndpoint(ctx)
	if _, active := self.client.cacheReadStoreOf(endpoint); !active {
		return nil
	}
	cached, err := func() ([]*evsLocalTrim, error) {
		cache := self.client.mirrorCache()
		cache.lock.Lock()
		defer cache.lock.Unlock()
		if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
			return nil, err
		}
		cached := []*evsLocalTrim{}
		for _, trim := range trims {
			held, err := cache.heldWithLock(self.mount.RepoId, evsCacheSegmentDirectory+trim.SegmentId)
			if err != nil {
				return nil, err
			}
			if held {
				cached = append(cached, trim)
			}
		}
		return cached, nil
	}()
	if err != nil {
		self.client.log.Warningf("[evs]repo %s's written segments stay cached: %v", self.mount.RepoId, err)
		return nil
	}
	return cached
}

// Whether replay applied version, by the ref's record: passed, and no version a refusal stopped.
func evsGitApplied(ref *EvsGitRef, version uint64) bool {
	return version != 0 && version <= ref.Version && (ref.StuckAt == 0 || version < ref.StuckAt) && !evsGitStoppedThrough(ref, version)
}

// Whether the bare repository still stands where the ref's record says: refs/ur/evs/<ref> at its tip, a deleted ref's
// last one, and that tip's commit and tree readable.
func (self *EvsGitSyncEngine) recordStands(ctx context.Context, ref *EvsGitRef) bool {
	tip := ref.Tip
	if tip == nil {
		tip = ref.LastTip
	}
	if tip == nil {
		return false
	}
	held, err := self.mount.localRef(ctx, evsLocalEvsRefPrefix+evsUrlId(ref.RefId))
	if err != nil || !evsOidEqual(held, tip) {
		return false
	}
	_, err = self.mount.Git(ctx, "cat-file", "tree", tip.String()+"^{tree}")
	return err == nil
}

// Whether a ref waits for a replay.
func (self *EvsGitSyncEngine) wakeWaits() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < len(self.wakes)
}

// One pass over the mount's lists: at most EvsSettings.TrimPassByteCount read back, and none once a ref waits for a
// replay, so what others push never waits for more than one segment. The next pass goes on. Nothing on a connection
// that costs by the byte, nor where the store is not another device's.
func (self *EvsGitSyncEngine) maybeTrim(ctx context.Context) error {
	if metered := self.client.args.Metered; metered != nil && metered() {
		return nil
	}
	ctx, endpoint := self.client.http.withQueueEndpoint(ctx)
	store, active := self.client.cacheReadStoreOf(endpoint)
	if !active {
		return nil
	}
	keys, err := self.state.list(EvsLocalTrims)
	if err != nil {
		return err
	}
	pass := &evsLocalTrimPass{engine: self, store: store, left: self.settings.TrimPassByteCount}
	for _, key := range keys {
		if err := pass.trimRef(ctx, key.RefId); err != nil {
			if errors.Is(err, ErrEvsHolderOffline) || errors.Is(err, errEvsQueueStoreChanged) {
				// the lists wait for the holder
				return nil
			}
			return err
		}
	}
	if pass.stopped && pass.moved {
		// more waits: again after the replays that came meanwhile
		select {
		case self.wakeup <- struct{}{}:
		default:
		}
	}
	return nil
}

// One pass: the store it asks, the bytes it may still read back, whether it stopped short of what is listed, and whether
// it took anything off a list or put it off, so a pass that can do nothing does not ask for the next.
type evsLocalTrimPass struct {
	engine  *EvsGitSyncEngine
	store   evsCacheStoreRef
	left    int64
	stopped bool
	moved   bool
}

// One ref's list: what is due and free read back from the holder, with no lock held, then what it showed taken from the
// cache and off the list. An answer that failed is returned after what came before it is finished.
func (self *evsLocalTrimPass) trimRef(ctx context.Context, refId Id) error {
	engine := self.engine
	ref, due, err := self.due(ctx, refId)
	if err != nil || len(due) == 0 || !engine.recordStands(ctx, ref) {
		return err
	}
	states, err := engine.client.cachedTrimStates(engine.mount.RepoId, due)
	if err != nil {
		return err
	}
	confirmed, asked := map[string]bool{}, map[string]bool{}
	gone := false
	var askErr error
	for _, trim := range due {
		switch states[trim.SegmentId] {
		case evsLocalTrimGone:
			gone = true
			continue
		case evsLocalTrimKept:
			continue
		case evsLocalTrimRead:
			// that look is not taken again at every replay
			asked[trim.SegmentId] = true
			continue
		}
		if self.left <= 0 || engine.wakeWaits() {
			self.stopped = true
			break
		}
		self.left -= trim.ByteCount
		store, shown, err := engine.holderShows(ctx, ref, trim)
		switch {
		case err != nil:
			askErr = err
			if ctx.Err() == nil && !errors.Is(err, ErrEvsHolderOffline) && !errors.Is(err, errEvsQueueStoreChanged) {
				// an answer that fails for this segment holds up none behind it
				asked[trim.SegmentId] = true
			}
		case shown && store == self.store:
			confirmed[trim.SegmentId] = true
		default:
			asked[trim.SegmentId] = true
			engine.client.log.Warningf("[evs]the store's holder did not show segment %s of repo %s ref %s, which stays cached", trim.SegmentId, engine.mount.RepoId, refId)
		}
		if askErr != nil {
			break
		}
	}
	if !gone && len(confirmed) == 0 && len(asked) == 0 {
		return askErr
	}
	if err := evsLocalKilled(evsLocalTrimKillHook, "confirmed"); err != nil {
		return err
	}
	if err := self.finish(ctx, refId, confirmed, asked); err != nil {
		return err
	}
	return askErr
}

// The ref's record, and those of its list that replay applied and that were not put off within
// EvsSettings.TrimRetryInterval.
func (self *evsLocalTrimPass) due(ctx context.Context, refId Id) (*EvsGitRef, []*evsLocalTrim, error) {
	engine := self.engine
	release, err := engine.mount.locks.LockApply(ctx, refId)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	ref, err := engine.state.gitRef(refId)
	if err != nil {
		return nil, nil, err
	}
	trims, err := engine.state.trims(refId)
	if err != nil {
		return nil, nil, err
	}
	askedBefore := engine.clock.Now().Add(-engine.settings.TrimRetryInterval).UnixMilli()
	trims = slices.DeleteFunc(trims, func(trim *evsLocalTrim) bool {
		return !evsGitApplied(ref, trim.Version) || trim.AskedMs != 0 && askedBefore < trim.AskedMs
	})
	return ref, trims, nil
}

// Takes what the holder showed from the cache, then writes the list as it stands now, which a replay may have added to
// since: M shared, so no upkeep prunes what was just looked at, and the ref's L_r, both held.
func (self *evsLocalTrimPass) finish(ctx context.Context, refId Id, confirmed map[string]bool, asked map[string]bool) error {
	engine := self.engine
	releaseUpkeep, err := engine.mount.locks.LockUpkeepShared(ctx)
	if err != nil {
		return err
	}
	defer releaseUpkeep()
	release, err := engine.mount.locks.LockApply(ctx, refId)
	if err != nil {
		return err
	}
	defer release()
	ref, err := engine.state.gitRef(refId)
	if err != nil {
		return err
	}
	trims, err := engine.state.trims(refId)
	if err != nil {
		return err
	}
	if !engine.recordStands(ctx, ref) {
		return nil
	}
	remove := map[string]bool{}
	for _, trim := range trims {
		if confirmed[trim.SegmentId] && evsGitApplied(ref, trim.Version) {
			remove[trim.SegmentId] = true
		}
	}
	gone, err := engine.client.removeCachedTrims(engine.mount.RepoId, self.store, trims, remove)
	if err != nil {
		return err
	}
	if err := evsLocalKilled(evsLocalTrimKillHook, "removed"); err != nil {
		return err
	}
	now := engine.clock.Now().UnixMilli()
	left := []*evsLocalTrim{}
	changed := false
	for _, trim := range trims {
		if gone[trim.SegmentId] {
			changed = true
			continue
		}
		if asked[trim.SegmentId] {
			trim.AskedMs, changed = now, true
		}
		left = append(left, trim)
	}
	if !changed {
		return nil
	}
	self.moved = true
	return engine.state.writeTrims(refId, left)
}

// Whether the holder gives the whole of a listed segment back, and the store that answered. The plain read, never a
// file's or a sync's, which this device's own copy could answer. A holder whose head is below the version, as one back
// from an old backup, shows nothing.
func (self *EvsGitSyncEngine) holderShows(ctx context.Context, ref *EvsGitRef, trim *evsLocalTrim) (evsCacheStoreRef, bool, error) {
	segmentId, err := hex.DecodeString(trim.SegmentId)
	if err != nil {
		return evsCacheStoreRef{}, false, err
	}
	reply, objects, err := self.client.postRead(ctx, self.mount.RepoId, &protocol.EvsReadRequest{
		RefId: ref.RefId.Bytes(), PinVersion: ref.Version,
		Ranges: []*protocol.EvsReadRange{{SegmentId: segmentId, Offset: 0, Length: uint32(trim.ByteCount)}},
	})
	if err != nil {
		return evsCacheStoreRef{}, false, err
	}
	defer objects.close()
	store, active := self.client.cacheReadStoreOf(reply.endpoint)
	if !active || reply.head.GetVersion() < trim.Version {
		return evsCacheStoreRef{}, false, nil
	}
	segment, ok := objects.segmentRange(segmentId, 0, uint32(trim.ByteCount))
	if !ok {
		return store, false, nil
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, segment); err != nil {
		return evsCacheStoreRef{}, false, err
	}
	return store, bytes.Equal(digest.Sum(nil), segmentId), nil
}

// What the cache holds of each of trims now.
func (self *EvsClient) cachedTrimStates(repoId Id, trims []*evsLocalTrim) (map[string]evsLocalTrimState, error) {
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	return cache.trimStatesWithLock(repoId, trims)
}

// The last look and the removal, under one hold of the cache's lock: of trims, those in remove that nothing keeps, and
// only while store is the one selected. It answers those the cache does not hold after it.
func (self *EvsClient) removeCachedTrims(repoId Id, store evsCacheStoreRef, trims []*evsLocalTrim, remove map[string]bool) (map[string]bool, error) {
	cache := self.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	states, err := cache.trimStatesWithLock(repoId, trims)
	if err != nil {
		return nil, err
	}
	selected, active := self.cacheReadStoreOf(self.http.currentEndpoint())
	gone := map[string]bool{}
	for _, trim := range trims {
		switch states[trim.SegmentId] {
		case evsLocalTrimGone:
			gone[trim.SegmentId] = true
		case evsLocalTrimFree:
			if !remove[trim.SegmentId] || !active || selected != store {
				continue
			}
			name := evsCacheSegmentDirectory + trim.SegmentId
			if err := cache.removeWithLock(repoId, name, cache.objectPage(repoId, name)); err != nil {
				return nil, err
			}
			gone[trim.SegmentId] = true
		}
	}
	return gone, nil
}

// Each of trims as the cache has it. A segment is kept by any pin, and by a version kept for offline reads that names
// it, whose records are read once a call.
func (self *evsMirrorCache) trimStatesWithLock(repoId Id, trims []*evsLocalTrim) (map[string]evsLocalTrimState, error) {
	states := map[string]evsLocalTrimState{}
	made, err := self.loadIfMadeWithLock()
	if err != nil {
		return nil, err
	}
	free := map[string]bool{}
	for _, trim := range trims {
		states[trim.SegmentId] = evsLocalTrimGone
		if !made {
			continue
		}
		name := evsCacheSegmentDirectory + trim.SegmentId
		held, err := self.heldWithLock(repoId, name)
		if err != nil {
			return nil, err
		}
		if !held {
			continue
		}
		entries, err := self.readPage(self.objectPage(repoId, name))
		if err != nil {
			return nil, err
		}
		index := evsCacheFind(entries, repoId, name)
		if index < 0 {
			continue
		}
		states[trim.SegmentId] = evsLocalTrimKept
		if entries[index].pins == 0 {
			states[trim.SegmentId], free[name] = evsLocalTrimFree, true
		}
	}
	if len(free) == 0 {
		return states, nil
	}
	for page := range self.pages {
		entries, err := self.readPage(page)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.kind != evsCacheVersion || entry.repoId != repoId {
				continue
			}
			record, err := self.versionRecordWithLock(repoId, entry.name, page)
			if err != nil {
				return nil, err
			}
			if record == nil {
				continue
			}
			for _, name := range record.Objects {
				if free[name] {
					states[name[len(evsCacheSegmentDirectory):]] = evsLocalTrimRead
				}
			}
		}
	}
	return states, nil
}

// Has every ref replayed from its first version: the records of what replay applied speak of a bare repository that is
// not there any more. Each git-mode ref's record starts again, so the mount goes on following it, and its tips, held
// paths, born journal and list go. Imports stay, and so do journals, since they hold what was never published: each is
// marked for the look that mend takes at it (evs_local_mend.go).
func (self *EvsGitSyncEngine) forgetAppliedWithSlot(ctx context.Context) error {
	refs, err := self.state.gitRefs()
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if ref.Mode != protocol.EvsRefMode_EVS_REF_GIT || ref.Version == 0 {
			continue
		}
		if err := func() error {
			release, err := self.mount.locks.LockApply(ctx, ref.RefId)
			if err != nil {
				return err
			}
			defer release()
			return self.state.writeGitRef(newEvsGitRef(self.mount.RepoId, ref.RefId))
		}(); err != nil {
			return err
		}
	}
	for _, family := range []EvsLocalFamily{EvsLocalTrims, EvsLocalTips, EvsLocalTipIndex, EvsLocalHeld, EvsLocalBorn} {
		keys, err := self.state.list(family)
		if err != nil {
			return err
		}
		for _, key := range keys {
			if err := self.state.remove(key); err != nil {
				return err
			}
		}
	}
	if err := self.markJournals(ctx); err != nil {
		return err
	}
	self.unregisterIndexes()
	for _, ref := range refs {
		if ref.Mode == protocol.EvsRefMode_EVS_REF_GIT {
			self.Wake(ref.RefId)
		}
	}
	return self.noteUnfilled()
}

// Notes for ready whether a ref the mount follows still waits for its first replay into a bare repository made again,
// by the records, so a restart in between knows it too.
func (self *EvsGitSyncEngine) noteUnfilled() error {
	refs, err := self.state.gitRefs()
	if err != nil {
		return err
	}
	unfilled := slices.ContainsFunc(refs, func(ref *EvsGitRef) bool {
		return ref.Mode == protocol.EvsRefMode_EVS_REF_GIT && ref.Version == 0
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unfilled = unfilled
	return nil
}
