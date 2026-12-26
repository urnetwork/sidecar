//go:build !ios_extension

// What the network's ERASEs name leaves this member's search cache (§5.9's delete row, D-CORE-16; §11.12's after row;
// I-EVS-13), as evs_mirror_cache_erased.go has it for the cache of what was read:
//
//	when     as soon as a pin of a repo's erasure ref rises, whichever call of the client raised it, for that repo; at
//	         each of the host's looks (its start once it reads, the foreground, Search.ResyncInterval) for every repo.
//	         A pass that failed runs again after EvsSettings.SubscribeRetryMaxWait at the latest
//	asks     only for a repo the cache holds something of that an ERASE could name, a record under a slot key or a
//	         retained bucket: the erasure ref's head, read fresh, and past what was applied before, its statements and
//	         each new ERASE's push record for the keys it names
//	takes    SearchCache.ApplyErase, for each ERASE that counts in full: every kept index file under a destroyed key,
//	         with its derived data, its open reads and its wrapped key; the repo's retained buckets; and the searches
//	         open on the repo. Then a round fetches the files that replaced them
//	stays    the repo itself and every other file; and what an ERASE names that nothing shows was an admin's
//	         (evs_erase_judged.go), which is judged again at each look at every repo
//	order    the files, then the cache's record of how far it went, so a pass cut short does it again
//
// What a CLOSURE replaced goes at the next round, which lists the head afresh and retires each file it doesn't name
// (search_retained.go), or before it with the ERASE that destroys the replaced file's key. The erased documents' own
// keys are masked from the CUT's erasure set, which that round reads first (SearchCache.ApplyCut). This host keeps no
// local layer, vocabulary or journal, whose parts of ApplyErase have nothing to reach.
//
// One loop a host, beside its rounds.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The ERASEs of a repo applied past from, the place the cache's record of them stands at because one there is held back:
// by their versions, so a later look at the repo doesn't apply them again and end its searches for nothing.
type memberSearchErasedPast struct {
	from     evsCacheErased
	versions map[uint64]bool
}

// Asks the erasure loop to look at one repo, or at every repo for nil, without waiting.
func (self *memberSearchHost) askErasures(repoId *Id) {
	self.erasureLock.Lock()
	if repoId == nil {
		self.erasureAll = true
	} else {
		if self.erasureRepoIds == nil {
			self.erasureRepoIds = map[Id]bool{}
		}
		self.erasureRepoIds[*repoId] = true
	}
	self.erasureLock.Unlock()
	select {
	case self.erasuresMoved <- struct{}{}:
	default:
	}
}

// What was asked since the last call: the repos, and whether every repo was.
func (self *memberSearchHost) takeErasures() (map[Id]bool, bool) {
	self.erasureLock.Lock()
	defer self.erasureLock.Unlock()
	repoIds, all := self.erasureRepoIds, self.erasureAll
	self.erasureRepoIds, self.erasureAll = nil, false
	return repoIds, all
}

// The erasure loop, until the host ends: see the file header.
func (self *memberSearchHost) runErasures() {
	var again <-chan time.Time
	for {
		select {
		case <-self.ctx.Done():
			return
		case <-again:
			again = nil
			self.askErasures(nil)
			continue
		case <-self.erasuresMoved:
		}
		repoIds, all := self.takeErasures()
		if _, err := self.open(); err != nil {
			// the host's next look asks for every repo
			continue
		}
		self.buildLock.Lock()
		source := self.source
		self.buildLock.Unlock()
		if all {
			repoIds = nil
		}
		if err := source.dropErased(self.ctx, repoIds); err != nil && self.ctx.Err() == nil {
			if !errors.Is(err, ErrEvsHolderOffline) {
				self.running.log.Warningf("[search]erased index files stay in the cache for now: %s", err)
			}
			if again == nil {
				again = self.running.clock.After(source.evs.settings.SubscribeRetryMaxWait)
			}
		}
	}
}

// One pass over the repos in only, every repo for nil, of those the cache holds.
func (self *memberSearchSource) dropErased(ctx context.Context, only map[Id]bool) error {
	cache := self.syncer.args.cache
	repoIds, err := cache.RepoIds()
	if err != nil {
		return err
	}
	errs := []error{}
	for _, repoId := range repoIds {
		if only != nil && !only[repoId] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if self.state() == nil {
			// locked, replaced or no longer admitted: it asks for nothing now
			return nil
		}
		applied, holds, err := cache.erasuresApplied(repoId)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !holds {
			continue
		}
		if only != nil {
			// a pass's own read raises the pin too
			pin, _, err := self.evs.pins.Pin(repoId, EvsErasureRefId(repoId))
			if err == nil && pin != nil && applied == (evsCacheErased{Version: pin.Version, Chain: pin.Chain}) {
				continue
			}
		}
		past := map[uint64]bool{}
		if held := self.erasedPast[repoId]; held != nil && held.from == applied {
			past = held.versions
		}
		erases, reached, readErr := self.evs.Repo(repoId).searchErasesAfter(ctx, applied, past)
		if readErr != nil {
			errs = append(errs, fmt.Errorf("repo %s: %w", repoId, readErr))
		}
		switch {
		case 0 < len(erases):
			hints := []*SearchErase{}
			for _, version := range slices.Sorted(maps.Keys(erases)) {
				hints = append(hints, erases[version])
			}
			if err := self.syncer.applyErases(ctx, repoId, hints, reached); err != nil {
				errs = append(errs, fmt.Errorf("repo %s: %w", repoId, err))
				continue
			}
			held := &memberSearchErasedPast{from: reached, versions: map[uint64]bool{}}
			for _, version := range slices.Concat(slices.Collect(maps.Keys(past)), slices.Collect(maps.Keys(erases))) {
				if reached.Version < version {
					held.versions[version] = true
				}
			}
			if self.erasedPast == nil {
				self.erasedPast = map[Id]*memberSearchErasedPast{}
			}
			self.erasedPast[repoId] = held
			// the files that replaced them, and the set that names the erased documents
			self.syncer.Trigger(repoId, nil, SearchSyncHint)
		case reached != applied:
			// nothing new to take: a completion, or what was applied already
			if err := cache.setErasuresApplied(repoId, reached); err != nil {
				errs = append(errs, fmt.Errorf("repo %s: %w", repoId, err))
			}
		}
		if errors.Is(readErr, ErrEvsHolderOffline) {
			break
		}
	}
	return errors.Join(errs...)
}

// The hints of the repo's ERASEs after done that count in full, by their versions, without those past names, which were
// applied; and how far all of them reach. An ERASE whose record doesn't read, or that nothing shows was an admin's,
// holds back how far, never the others; the error names those that don't read, beside the hints of the rest.
func (self *EvsRepo) searchErasesAfter(ctx context.Context, done evsCacheErased, past map[uint64]bool) (map[uint64]*SearchErase, evsCacheErased, error) {
	refId := EvsErasureRefId(self.repoId)
	head, err := self.readHeadAlone(ctx, refId, true)
	if err != nil {
		return nil, done, err
	}
	if head.Version == 0 || (evsCacheErased{Version: head.Version, Chain: head.Chain}) == done {
		return nil, done, nil
	}
	walked, unchecked, err := self.walkErasuresTo(ctx, head)
	if err != nil {
		return nil, done, err
	}
	if 0 < done.Version && (uint64(len(walked)) < done.Version || walked[done.Version-1].Chain != done.Chain) {
		// another history, a reseed's
		done, past = evsCacheErased{}, nil
	}
	erases := map[uint64]*SearchErase{}
	reached, held := done, false
	errs := []error{}
	for _, statement := range walked[done.Version:] {
		if err := ctx.Err(); err != nil {
			return nil, done, err
		}
		push := statement.Statement.Push
		destroys := evsIsErase(statement) && push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION) == 0
		switch {
		case destroys && unchecked[statement.Version]:
			held = true
		case destroys && !past[statement.Version]:
			checked, err := self.pushPayload(ctx, head, statement)
			if err != nil {
				held = true
				errs = append(errs, fmt.Errorf("the ERASE at version %d: %w", statement.Version, err))
				break
			}
			erases[statement.Version] = &SearchErase{
				RepoId: self.repoId, ErasureId: self.erasureIdOf(ctx, statement, checked), Keys: slices.Clone(checked.Erased),
			}
		}
		if 0 < len(errs) && errors.Is(errs[len(errs)-1], ErrEvsHolderOffline) {
			break
		}
		if !held {
			reached = evsCacheErased{Version: statement.Version, Chain: statement.Chain}
		}
	}
	return erases, reached, errors.Join(errs...)
}

// The erasure an ERASE belongs to, as its sealed note names it. The keys it destroys are in the clear, and go whatever
// its note says: where the note doesn't open here, the ERASE stands for itself, by its push id.
func (self *EvsRepo) erasureIdOf(ctx context.Context, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) Id {
	if manifest, err := newEvsReadKeys(self).manifest(ctx, statement.Statement.Push.GetGeneration()); err == nil {
		if metadata, err := EvsOpenMetadata(manifest, checked.SealedMetadata); err == nil {
			if erasureId, _, _, err := ParseEvsEraseNote(metadata.GetErasureNote()); err == nil && erasureId != (Id{}) {
				return erasureId
			}
		}
	}
	pushId, _ := IdFromBytes(statement.Statement.Push.GetPushId())
	return pushId
}
