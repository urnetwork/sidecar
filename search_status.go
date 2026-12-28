//go:build !ios_extension

// search_status (§16.10's search_status and coverage rows; §18.5's GetStatus; SEARCH-M10-26): per repo in scope, its
// index state, what its cache holds of all, what all lacks, and where the buckets cover from, read from the sync
// engine's snapshots and the cache, never a query. Reports exclusions from the same scope as search. CORE fills policy
// and remote mode after. With a nil repo the metrics summarize the network: on while any is, earliest coverage, and
// the sums of what all holds and lacks. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// A repo's status, or with a nil repoId every repo's together (SidecarSearchEngine).
func (self *SearchEngine) Status(repoId *Id) (*SearchStatus, error) {
	return self.status(repoId, nil)
}

// Computes status using the same repo grants as the caller's search.
func (self *SearchEngine) status(repoId *Id, allowRepo func(Id) bool) (*SearchStatus, error) {
	repos, err := self.args.Scope.Repos(context.Background())
	if err != nil {
		return nil, err
	}
	request := &SearchRequest{allowRepo: allowRepo}
	if repoId != nil {
		request.Repos = []Id{*repoId}
	}
	scoped, excluded := searchResolveScope(repos, request)
	status := &SearchStatus{FormatSupported: true, Excluded: excluded}
	counted, uncounted := false, false
	for _, entry := range scoped {
		refStatus, reason, err := self.refStatus(entry)
		if err != nil {
			return nil, err
		}
		if reason != "" {
			refId := entry.ref.RefId
			status.Excluded = append(status.Excluded, SearchExclusion{RepoId: entry.repo.RepoId, RefId: &refId, Reason: reason})
		}
		status.IndexOn = status.IndexOn || refStatus.IndexOn
		status.FormatSupported = status.FormatSupported && refStatus.FormatSupported
		if !refStatus.LatestFrom.IsZero() && (status.LatestFrom.IsZero() || refStatus.LatestFrom.Before(status.LatestFrom)) {
			status.LatestFrom = refStatus.LatestFrom
		}
		if status.AllCachedThrough.IsZero() || (!refStatus.AllCachedThrough.IsZero() && refStatus.AllCachedThrough.Before(status.AllCachedThrough)) {
			status.AllCachedThrough = refStatus.AllCachedThrough
		}
		status.AllCachedByteCount += refStatus.AllCachedByteCount
		status.AllMissingByteCount += refStatus.AllMissingByteCount
		status.Uncovered += refStatus.Uncovered
		if reason == "" {
			// one ref that nobody counted leaves the whole not counted
			counted, uncounted = counted || refStatus.UncoveredCounted, uncounted || !refStatus.UncoveredCounted
		}
	}
	status.UncoveredCounted = counted && !uncounted
	return status, nil
}

// One ref's status and reason it is unavailable to indexed search, from its snapshot and cache.
func (self *SearchEngine) refStatus(entry *searchScopedRef) (*SearchStatus, string, error) {
	status := &SearchStatus{FormatSupported: true, IndexOn: entry.scanReason == ""}
	repoId, refId := entry.repo.RepoId, entry.ref.RefId
	if entry.scanReason != "" {
		if entry.repo.ReceiptRequired && errors.Is(self.args.Sync.lastError(repoId, entry.ref.indexId()), errSearchSyncReceipt) {
			return status, SearchExcludedReceipt, nil
		}
		return status, entry.scanReason, nil
	}
	snapshot, err := self.args.Sync.Snapshot(repoId, entry.ref.indexId())
	switch {
	case errors.Is(err, errSearchSyncReceipt):
		return status, SearchExcludedReceipt, nil
	case errors.Is(err, ErrEvsIndexSettingsUnread):
		status.IndexOn = false
		return status, SearchExcludedSettingsUnread, nil
	case errors.Is(err, ErrSidecarStoreAbsent), errors.Is(err, ErrSearchSyncUnfollowed):
		return status, SearchExcludedUnbuilt, nil
	case err != nil:
		return nil, "", err
	}
	defer snapshot.Release()
	holding := searchHoldingOfSnapshot(snapshot, repoId, refId, nil)
	status.FormatSupported = holding.formatSupported(indexLinkedTables())
	status.IndexOn = !holding.off
	reason := ""
	switch {
	case holding.off:
		reason = SearchExcludedIndexOff
	case !status.FormatSupported:
		reason = SearchExcludedUpdate
	case !snapshot.manifest.readyForRoot(indexRepoRoot(entry.repo.Kind, entry.repo.GroupInbox)):
		// as a search leaves it out: after an erasure, until a device that writes the index lands the next
		reason = SearchExcludedUnbuilt
	}
	if fromMs := snapshot.LatestFromMs(); 0 < fromMs {
		status.LatestFrom = time.UnixMilli(fromMs).UTC()
	}
	if self.args.Uncovered != nil && !searchRootCompanion(snapshot.manifest.Root) {
		status.Uncovered = self.args.Uncovered(repoId, refId, snapshot.Pin().Version) + snapshot.Unindexed(refId)
		status.UncoveredCounted = true
	}
	held, err := self.args.Cache.Ref(repoId, entry.ref.indexId())
	if err != nil {
		return nil, "", err
	}
	kept := map[SearchVersionFile]bool{}
	if held != nil {
		for _, file := range held.Files {
			kept[SearchVersionFile{Path: file.Key.Path, Version: file.Key.Version}] = true
		}
	}
	for _, file := range snapshot.manifest.Files {
		// an all the cache evicted is missing, though the manifest names it until the next round
		if file.Partition.All && file.State == SearchManifestHeld && kept[SearchVersionFile{Path: file.Path, Version: file.Version}] {
			status.AllCachedByteCount += file.ByteCount
		}
	}
	lastDay := uint32(0)
	for _, shard := range holding.allShards {
		if shard.held {
			lastDay = max(lastDay, shard.lastDay+1)
		}
	}
	if 0 < lastDay {
		status.AllCachedThrough = time.UnixMilli(int64(lastDay) * indexDayMs).UTC()
	}
	missing, _, err := self.args.Sync.moreMissing(repoId, entry.ref.indexId())
	if err != nil {
		return nil, "", err
	}
	for _, wanted := range missing {
		status.AllMissingByteCount += wanted.ByteCount
	}
	return status, reason, nil
}
