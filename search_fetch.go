//go:build !ios_extension

// The sync round's fetch (DESIGN-DETAILS 7.2.7's step 4; §11.14's fetch and verify rows; FI-23; SEARCH-M10-19): the
// wanted files a round does not hold or have staged, whole, never a range, up to the evs client's read limits a read
// (64 paths, 32 MiB), in an order that reads nothing but sync state:
//
//	latest set  the settings and the erasure set, then a/m, then buckets newest first, in each its manifest, its
//	            shards, then its slots and large entries by path
//	all set     where it is kept or "search more" asks for it: all's shards, youngest (highest n) first
//
// Each file: SearchCache.PutRecord, which keeps it only once its plaintext's SHA-256 is its entry version's
// content_sha256, with what reopens it after the round beside it (QD-838): the source's record carries the 72 B block
// its segment header held, wrapping its object key under fek_g, and its file id, which PutRecord keeps with g. A
// slot-keyed repo's record (record-class repos and group inboxes) has its key in a slot instead, and the source, while
// its read holds the slot object, takes from it the 72 B block at the key the record's header names, exactly as the
// slot carries it, and that key's generation, and gives the generation of the segment that carried the record
// (SearchCacheRecord.SetSlotKey; QD-845); the engine passes all three to PutRecord with the record, which refuses a
// slot-keyed record without them, so none is kept that could not reopen or that an ERASE's hint could not find. Then
// indexValidateFile over the kept copy; then staged in the plan with its two times, the window or coverage its header
// names, a small file's plaintext, and the version-table run built from it while its keys are at hand, a shard's run
// and two times from one pass over its tables, which decrypts each frame once (QD-1007). A file that fails either
// check is listed bad at that version, its copy dropped, and raises index_malformed {repo, ref, path, signer}; a file
// in a newer format is listed newer and raises nothing. A read answering collected for a wanted version ends the
// fetch: the round starts again at step 1, on the new head (7.1's C).
//
// A file the manifest holds or the plan staged counts as had, except a record the cache kept before it kept those
// keys (SearchCacheFile.KeysKept false): a reader could not reopen it after the round, so it is fetched again, in the
// same order, and its new copy replaces the staged one. So is a record whose copy the cache lost since, evicted by its
// bounds, which tell the sync nothing, or dropped as it failed its checks: "search more" fetches each of the two sets
// again, and every other round the buckets' alone, where the cache has room for them, never an all that was evicted,
// which is then on demand (§18.4's caps row). Which records those are is cache state, never a query (FI-23).
//
// The plan is written after each read, so a round killed between reads resumes with what it staged.
//
// Before each read of the all set, in every round but "search more"'s, the ref's keepAll (§18.4's windows rule on a
// phone) is asked again, after the round's context and before the day's background budget (QD-1026; owner decision
// 583; §18.7's window does its work "while the reported conditions allow it"): a window or foreground round whose link
// turns metered, whose charger is unplugged or that enters Low Power Mode partway through all reads no further shard.
// Its fetch of all ends there, what landed staying staged in the plan, the budget neither spent nor holding anything
// back, and the next round the rule allows fetches on from what is staged, as after a window's budget. The latest set
// is read whole whatever the rule answers. A "search more" keeps its own metered wait, at the call
// (SearchPolicy.MoreWaiting), and is not asked again.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Which set a wanted file is in, and its place in the fetch order (lower first).
func searchFetchRank(parsed indexPath) (latest bool, rank int) {
	switch parsed.kind {
	case indexPathSettings, indexPathErasureSet:
		return true, 0
	case indexPathAllManifest:
		return true, 1
	case indexPathBucketManifest:
		return true, 2
	case indexPathBucketShard:
		return true, 3
	case indexPathSlot, indexPathLargeEntry:
		return true, 4
	case indexPathAllShard:
		return false, 5
	}
	// the lock: a roll-up's, which no reader needs
	return false, -1
}

// Whether a manifest or plan already has path at version: held, bad or newer there, and not a record the cache keeps
// without the keys that reopen it (lacking), which is fetched again.
func searchHas(manifest *SearchManifest, plan *SearchSyncPlan, lacking map[SearchVersionFile]bool, path string, version uint64) bool {
	if lacking[SearchVersionFile{Path: path, Version: version}] {
		return false
	}
	if manifest != nil {
		if file := manifest.file(path); file != nil && file.Version == version {
			return true
		}
	}
	return plan.staged(path, version) != nil
}

// The files of plan.Wanted under its root in the set asked (latest or all), in fetch order, that the round does not
// have yet, lacking's records among them.
func searchFetchOrder(manifest *SearchManifest, plan *SearchSyncPlan, lacking map[SearchVersionFile]bool, companion bool, latest bool) []*SearchSyncWanted {
	type ordered struct {
		wanted *SearchSyncWanted
		parsed indexPath
		rank   int
	}
	rootNumber := uint32(0)
	if parsed, ok := indexParsePath(plan.Root+"/settings", companion); ok {
		rootNumber = parsed.rootNumber
	}
	files := []ordered{}
	for _, wanted := range plan.Wanted {
		parsed, ok := indexParsePath(wanted.Path, companion)
		if !ok || !searchPathInRoot(parsed, rootNumber) {
			continue
		}
		inLatest, rank := searchFetchRank(parsed)
		if rank < 0 || inLatest != latest || searchHas(manifest, plan, lacking, wanted.Path, wanted.Version) {
			continue
		}
		files = append(files, ordered{wanted: wanted, parsed: parsed, rank: rank})
	}
	slices.SortFunc(files, func(a ordered, b ordered) int {
		if a.rank <= 1 || b.rank <= 1 {
			return cmp.Or(cmp.Compare(a.rank, b.rank), strings.Compare(a.wanted.Path, b.wanted.Path))
		}
		if a.parsed.kind == indexPathAllShard {
			return cmp.Compare(b.parsed.shardNumber, a.parsed.shardNumber)
		}
		// buckets newest first, then manifest, shards, slots and large entries by path
		return cmp.Or(
			cmp.Compare(b.parsed.bucketStartDay, a.parsed.bucketStartDay),
			cmp.Compare(a.rank, b.rank),
			strings.Compare(a.wanted.Path, b.wanted.Path),
		)
	})
	wanted := make([]*SearchSyncWanted, 0, len(files))
	for _, file := range files {
		wanted = append(wanted, file.wanted)
	}
	return wanted
}

// The all shards plan wants that the round holds and can read, manifest's and staged ones, in fetch order.
func searchAllHere(manifest *SearchManifest, plan *SearchSyncPlan, lacking map[SearchVersionFile]bool, companion bool) []*SearchManifestFile {
	_, all := searchPlanSets(plan, companion)
	numbers := map[*SearchManifestFile]uint32{}
	files := []*SearchManifestFile{}
	for _, wanted := range all {
		file := searchHad(manifest, plan, wanted)
		if file == nil || file.State != SearchManifestHeld || lacking[SearchVersionFile{Path: file.Path, Version: file.Version}] {
			continue
		}
		parsed, _ := indexParsePath(file.Path, companion)
		numbers[file] = parsed.shardNumber
		files = append(files, file)
	}
	slices.SortFunc(files, func(a *SearchManifestFile, b *SearchManifestFile) int {
		return cmp.Compare(numbers[b], numbers[a])
	})
	return files
}

// Cuts files into reads of at most the engine's paths and bytes; a file past the bytes alone goes in a read of its own.
func (self *SearchSync) fetchBatches(files []*SearchSyncWanted) [][]*SearchSyncWanted {
	batches := [][]*SearchSyncWanted{}
	batch := []*SearchSyncWanted{}
	byteCount := int64(0)
	for _, file := range files {
		if 0 < len(batch) && (self.args.readPathCount <= len(batch) || self.args.readByteCount < byteCount+file.ByteCount) {
			batches = append(batches, batch)
			batch, byteCount = []*SearchSyncWanted{}, 0
		}
		batch = append(batch, file)
		byteCount += file.ByteCount
	}
	if 0 < len(batch) {
		batches = append(batches, batch)
	}
	return batches
}

// The records of a ref that count as had and cannot be read, by path and version: kept without the keys that reopen
// them after their round, before the cache kept those (QD-838), or wanted by plan and no longer kept (the file header).
func (self *SearchSync) lackingRecords(ref *searchSyncRef, manifest *SearchManifest, plan *SearchSyncPlan, more bool) (map[SearchVersionFile]bool, error) {
	held, err := self.args.cache.Ref(ref.args.repoId, ref.args.refId)
	if err != nil {
		return nil, err
	}
	lacking := map[SearchVersionFile]bool{}
	kept := map[SearchVersionFile]bool{}
	if held != nil {
		for _, file := range held.Files {
			key := SearchVersionFile{Path: file.Key.Path, Version: file.Key.Version}
			kept[key] = true
			if file.Kind == searchCacheKindRecord && !file.KeysKept {
				lacking[key] = true
			}
		}
	}
	had := map[SearchVersionFile]bool{}
	files := plan.Staged
	if manifest != nil {
		files = slices.Concat(manifest.Files, plan.Staged)
	}
	for _, file := range files {
		if file.State == SearchManifestHeld {
			had[SearchVersionFile{Path: file.Path, Version: file.Version}] = true
		}
	}
	lost := []SearchVersionFile{}
	lostByteCount := int64(0)
	for _, wanted := range plan.Wanted {
		key := SearchVersionFile{Path: wanted.Path, Version: wanted.Version}
		if !had[key] || kept[key] || wanted.Partition.All && !more {
			continue
		}
		parsed, ok := indexParsePath(wanted.Path, ref.args.companion)
		if !ok {
			continue
		}
		switch parsed.kind {
		case indexPathBucketShard, indexPathSlot, indexPathLargeEntry, indexPathAllShard:
			lost = append(lost, key)
			lostByteCount += wanted.ByteCount
		default:
			// a small file is read from the manifest, which holds its content
		}
	}
	if more || self.args.cache.hasRoomFor(lostByteCount) {
		for _, key := range lost {
			lacking[key] = true
		}
	}
	return lacking, nil
}

// The bytes this device would keep of its network's all with the ref's kept whole: the ref's shards as its newest listing
// has them, and what the cache keeps of every other ref's (§18.4's caps row).
func (self *SearchSync) allByteCount(repoId Id, refId Id) (int64, error) {
	listing := func() []*SearchSyncWanted {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		ref := self.refs[[2]Id{repoId, refId}]
		switch {
		case ref == nil:
			return nil
		case ref.plan != nil:
			return ref.plan.Wanted
		case ref.manifest != nil:
			return ref.manifest.Listing
		}
		return nil
	}()
	byteCount, err := self.args.cache.allByteCountBut(repoId, refId)
	if err != nil {
		return 0, err
	}
	for _, wanted := range listing {
		if wanted.Partition.All {
			byteCount += wanted.ByteCount
		}
	}
	return byteCount, nil
}

// The bytes of all the cache keeps of the network now, less the ref's shards that replaced lists newer versions of.
func (self *SearchSync) allKeptByteCount(repoId Id, refId Id, replaced []*SearchSyncWanted) (int64, error) {
	byteCount, err := self.args.cache.allByteCountBut(repoId, refId)
	if err != nil {
		return 0, err
	}
	held, err := self.args.cache.Ref(repoId, refId)
	if err != nil || held == nil {
		return byteCount, err
	}
	paths := map[string]bool{}
	for _, wanted := range replaced {
		paths[wanted.Path] = true
	}
	for _, file := range held.Files {
		if file.Partition.All && !paths[file.Key.Path] {
			byteCount += file.ByteCount
		}
	}
	return byteCount, nil
}

// Step 4 over the latest set, or the all set: true where a read answered collected. Over the all set in a round that is
// not "search more"'s (more), the ref's keepAll is asked again before each read, and once it no longer keeps all the
// fetch ends before that read with errSearchSyncAllEnded, what landed staged in the plan (QD-1026).
func (self *SearchSync) fetch(ctx context.Context, ref *searchSyncRef, manifest *SearchManifest, plan *SearchSyncPlan, latest bool, more bool) (bool, error) {
	lacking, err := self.lackingRecords(ref, manifest, plan, more)
	if err != nil {
		return false, err
	}
	files := searchFetchOrder(manifest, plan, lacking, ref.args.companion, latest)
	if run := ref.moreRun; run != nil && !latest {
		// what the device holds already is searched with what it lacks
		if err := run.here(ctx, searchAllHere(manifest, plan, lacking, ref.args.companion)); err != nil {
			return false, err
		}
		// a call that goes on from a partial one fetches on from the first shard it has not searched, never restarting
		files = slices.DeleteFunc(files, run.searchedBefore)
	}
	if len(files) == 0 {
		return false, nil
	}
	if ref.args.nonWriter {
		// §16.10's receipts: the reader deposits one naming the round's wanted files before it opens the first
		if ref.args.depositReceipt == nil {
			return false, errSearchSyncReceipt
		}
		if err := ref.args.depositReceipt(ctx, files); err != nil {
			return false, fmt.Errorf("%w: %w", errSearchSyncReceipt, err)
		}
	}
	run := ref.moreRun
	for _, batch := range self.fetchBatches(files) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if !latest && !ref.keepsAll(more) {
			// the windows rule no longer keeps all, the link metered, the charger unplugged or Low Power Mode on: no
			// further read of all this round, and what landed stays staged for the next round the rule allows
			return false, errSearchSyncAllEnded
		}
		batchByteCount := int64(0)
		for _, wanted := range batch {
			batchByteCount += wanted.ByteCount
		}
		// a "search more" call is held to its own budget, a background round to the day's (SEARCH-M10-20)
		switch {
		case run != nil:
			if !run.admit(batchByteCount) {
				return false, errSearchMoreBudget
			}
		case self.args.budget != nil:
			if !self.args.budget.AdmitBackground(ref.args.repoId, batchByteCount) {
				return false, errSearchSyncHeldBack
			}
		}
		asked := make([]*indexFileVersion, 0, len(batch))
		for _, wanted := range batch {
			asked = append(asked, &indexFileVersion{
				path: wanted.Path, version: wanted.Version, commitVersion: wanted.CommitVersion,
				contentSha256: wanted.ContentSha256, byteCount: int(wanted.ByteCount), signerSidecarId: wanted.Signer,
			})
		}
		fetched, err := ref.args.source.Fetch(ctx, asked)
		if err != nil {
			return false, err
		}
		switch {
		case run != nil:
			run.spent(batchByteCount)
		case self.args.budget != nil:
			self.args.budget.SpentBackground(ref.args.repoId, batchByteCount)
		}
		byPath := map[string]*searchSyncFetched{}
		for _, answer := range fetched {
			if answer != nil && answer.file != nil {
				byPath[answer.file.path] = answer
			}
		}
		collected := false
		for _, wanted := range batch {
			answer := byPath[wanted.Path]
			switch {
			case answer == nil:
				return false, fmt.Errorf("%w: a read left a wanted file out", ErrSearchCacheArgs)
			case answer.collected:
				collected = true
				continue
			case answer.file.version != wanted.Version:
				return false, fmt.Errorf("%w: a read answered another version", ErrSearchCacheArgs)
			}
			var staged *SearchManifestFile
			if answer.settings != nil {
				staged, err = self.memberSettings(ref, wanted, answer.settings)
			} else {
				staged, err = self.stage(ctx, ref, plan, wanted, answer.record)
			}
			if err != nil {
				return false, err
			}
			// a copy fetched again for its keys replaces one staged before them
			plan.Staged = slices.DeleteFunc(plan.Staged, func(old *SearchManifestFile) bool {
				return old.Path == staged.Path && old.Version == staged.Version
			})
			testHookBarrier("search.sync.fetched", searchSyncBarrierKey(ref.args.repoId, ref.args.refId))
			if run != nil && !latest {
				// "search more" searches each all shard as it lands, and past a cap keeps the youngest within it
				drop, err := run.landed(ctx, staged)
				if err != nil {
					return false, err
				}
				if drop {
					// The shard stays out of this plan. Retirement preserves it only while a page still holds it.
					key := SearchCacheKey{RepoId: ref.args.repoId, RefId: ref.args.refId, Path: staged.Path, Version: staged.Version}
					self.stateLock.Lock()
					held := false
					for snapshot := range ref.open {
						held = held || snapshot.landed[key]
					}
					self.stateLock.Unlock()
					if !held {
						if err := self.args.cache.Remove(key); err != nil {
							return false, err
						}
					}
					continue
				}
			}
			plan.Staged = append(plan.Staged, staged)
		}
		if err := self.storePlan(ctx, ref, plan); err != nil {
			return false, err
		}
		if collected {
			// a wanted version was replaced: every file is brought to the new head together, never one alone
			return true, nil
		}
	}
	return false, nil
}

// Keeps, checks and stages one fetched file: held with its run, bad, or newer.
func (self *SearchSync) stage(ctx context.Context, ref *searchSyncRef, plan *SearchSyncPlan, wanted *SearchSyncWanted, record *SearchCacheRecord) (*SearchManifestFile, error) {
	cache, repoId, refId := self.args.cache, ref.args.repoId, ref.args.refId
	parsed, _ := indexParsePath(wanted.Path, ref.args.companion)
	staged := &SearchManifestFile{
		Path: wanted.Path, Version: wanted.Version, ContentSha256: wanted.ContentSha256, ByteCount: wanted.ByteCount,
		Partition: wanted.Partition, Signer: wanted.Signer,
	}
	key := SearchCacheKey{RepoId: repoId, RefId: refId, Path: wanted.Path, Version: wanted.Version}
	bad := func() (*SearchManifestFile, error) {
		staged.State = SearchManifestBad
		if err := cache.Remove(key); err != nil {
			return nil, err
		}
		self.raiseMalformed(ref, wanted.Path, wanted.Signer)
		return staged, nil
	}
	if record == nil {
		return nil, fmt.Errorf("%w: a read answered no record", ErrSearchCacheArgs)
	}
	// the record is kept as this round's listing names it, whatever the source said of it, with what reopens it as the
	// source took it at the read: its wrapped object key and file id, and a slot-keyed record's two generations
	kept := *record
	kept.Key, kept.RefVersion, kept.ContentSha256, kept.Partition = key, plan.Target.Version, wanted.ContentSha256, wanted.Partition
	if err := cache.PutRecord(ctx, &kept); err != nil {
		if errors.Is(err, ErrSearchCacheContent) {
			return bad()
		}
		return nil, err
	}
	frames, err := cache.OpenRecord(key)
	if err != nil {
		return nil, err
	}
	source := frames.frameSource(kept.Header, kept.ObjectKey, kept.FileId)
	validated, err := indexValidateFile(parsed, source, wanted.ContentSha256[:], self.args.format)
	switch {
	case errors.Is(err, errIndexNewerFormat):
		staged.State = SearchManifestNewer
		if err := cache.Remove(key); err != nil {
			return nil, err
		}
		return staged, nil
	case isIndexMalformed(err):
		return bad()
	case err != nil:
		return nil, err
	}
	if parsed.kind == indexPathErasureSet {
		if !wanted.Cut && !ref.args.mayErase(wanted.Signer, wanted.SignedTimeMs) {
			return bad()
		}
		// Readers already holding a page must observe a verified cut even if the rest of this round fails.
		if wanted.CommitVersion != 0 && wanted.CommitVersion == plan.IndexEpoch {
			if err := cache.ApplyCut(ctx, repoId, refId, validated.message.(*protocol.IndexErasureSet)); err != nil {
				return nil, err
			}
		}
	}
	staged.State = SearchManifestHeld
	file := SearchVersionFile{Path: wanted.Path, Version: wanted.Version}
	switch parsed.kind {
	case indexPathSlot, indexPathLargeEntry:
		slot := validated.slot
		staged.Extractor = slot.header.Extractor
		staged.WindowDays = slot.header.BucketDays
		for _, row := range slot.header.Coverage {
			refId, err := IdFromBytes(row.RefId)
			if err != nil {
				return bad()
			}
			staged.Coverage = append(staged.Coverage, &SearchManifestFileCoverage{RefId: refId, Version: row.Version, Horizon: row.Horizon})
		}
		for _, entry := range slot.entries {
			staged.observe(entry.timeSeconds)
		}
		if 0 < len(slot.entries) {
			staged.Run, err = ref.table.Merge(ctx, SearchVersionSlot{Kind: SearchVersionOthers, StartDay: parsed.bucketStartDay}, []SearchVersionSource{searchVersionEntriesSource(slot.entries, file)})
			if err != nil {
				return nil, err
			}
		}
	case indexPathBucketShard, indexPathAllShard:
		reader, err := indexOpenShardWithLayout(source, ref.args.companion, validated.shardLayout)
		if err != nil {
			return nil, err
		}
		staged.Extractor = reader.layout.header.Extractor
		slot := SearchVersionSlot{Kind: SearchVersionAll}
		if parsed.kind == indexPathBucketShard {
			slot = SearchVersionSlot{Kind: SearchVersionShards, StartDay: parsed.bucketStartDay}
			staged.WindowDays = reader.layout.header.BucketDays
		}
		if 0 < reader.documentCount() || 0 < reader.layout.header.Tombstones {
			// one pass over the shard's tables builds its run and takes every document's and tombstone's time into
			// the file's two times, so a deletion sorts where its push does (7.7's trap; QD-1007)
			times := &SearchManifestFile{}
			run, err := ref.table.Merge(ctx, slot, []SearchVersionSource{&searchVersionShardSource{reader: reader, file: file, observe: times.observe}})
			if err != nil {
				if isIndexMalformed(err) {
					return bad()
				}
				return nil, err
			}
			staged.Run, staged.TimeMinMs, staged.TimeMaxMs = run, times.TimeMinMs, times.TimeMaxMs
		}
	default:
		// A snapshot opens small files directly from its sealed manifest.
		small := make([]byte, source.indexLength())
		if err := indexNewFrameCursor(source).read(0, small); err != nil {
			return nil, err
		}
		staged.Small = small
		if manifest, ok := validated.message.(interface{ GetDays() uint32 }); ok && parsed.kind == indexPathBucketManifest {
			staged.WindowDays = manifest.GetDays()
		}
	}
	return staged, nil
}

// Takes one row or entry time, in seconds, into the file's two times.
func (self *SearchManifestFile) observe(timeSeconds uint64) {
	timeMs := int64(timeSeconds) * 1000
	if self.TimeMinMs == 0 || timeMs < self.TimeMinMs {
		self.TimeMinMs = timeMs
	}
	if self.TimeMaxMs < timeMs {
		self.TimeMaxMs = timeMs
	}
}

// Whether err says an index file broke its format.
func isIndexMalformed(err error) bool {
	return errors.Is(err, errIndexMalformed)
}
