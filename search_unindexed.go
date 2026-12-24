//go:build !ios_extension

// The pushes behind a search's index that the index holds nothing of (§11.14's coverage row; FIND-4's last Holds;
// FI-18). A writer that must merge before it can write, or that holds no free slot, leaves its push unindexed
// (evs_index_writer.go), and a backfill indexes it once it is BackfillAge old. Until then the index is whole at a
// version past the push and lacks it, so the count of versions past the index's own (SearchEngineArgs.Uncovered) says
// nothing of it.
//
//	counted    a push whose verified statement names no path under .ur-index (evs_search_notes.go), as
//	           evs_index_coverage.go counts one, and whose version neither a horizon nor its signer's own row reaches
//	unsaid     a statement whose covering prefix is the root does not say what it changed: the listing does, where a
//	           file of the index is of that commit; where none is and a later push wrote the index, which may have
//	           replaced its files, the push is not counted
//	asked      nothing: the statements came with the reads that raised the pin, the listing with the swap itself, and
//	           the key that names .ur-index opened that listing
//	kept       with the manifest, so a restart loses none. A push whose statement never passed this device, behind its
//	           first read of the ref or past the catch-up budget, is not counted
//
// Of a general repo's own index alone: a mailbox's, a vault's and the team directory's refs also carry files that are
// no documents, which their statements do not tell from the others, and a companion's coverage is its rows' to say.

package sidecar

import (
	"cmp"
	"context"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A sync source that can say which pushes behind the pin its index lacks.
type searchUnindexedSource interface {
	// The unindexed pushes at or below manifest's pin, ascending; previous is the manifest it replaces, nil for none.
	unindexed(ctx context.Context, previous *SearchManifest, manifest *SearchManifest, rows []*SearchManifestCoverage) ([]*SearchManifestUnindexed, error)
}

// See searchUnindexedSource.
func (self *memberIndexSource) unindexed(ctx context.Context, previous *SearchManifest, manifest *SearchManifest, rows []*SearchManifestCoverage) ([]*SearchManifestUnindexed, error) {
	if self.kind != protocol.RepoKind_REPO_KIND_GENERAL || self.store.companion {
		return nil, nil
	}
	repo := self.store.repo
	refId, err := self.store.refId(ctx)
	if err != nil {
		return nil, err
	}
	pushes := []*SearchManifestUnindexed{}
	if previous != nil {
		for _, content := range previous.Content {
			if content.RefId == refId {
				pushes = append(pushes, content.Unindexed...)
			}
		}
	}
	commits, newest := map[uint64]bool{}, uint64(0)
	for _, listed := range manifest.Listing {
		commits[listed.CommitVersion] = true
		newest = max(newest, listed.CommitVersion)
	}
	keys := newEvsReadKeys(repo)
	indexTokens := map[uint64]EvsToken{}
	for _, note := range self.member.evs.searchNotesThrough(repo.repoId, refId, manifest.Pin.Version) {
		if commits[note.version] || note.root && note.version < newest {
			continue
		}
		token, known := indexTokens[note.epoch]
		if !known {
			tokenPath, err := keys.tokenPathIn(ctx, [][]byte{evsReservedIndexDirectory}, note.epoch)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				// a path epoch this device has no key of: what the push named cannot be told
				continue
			}
			token = tokenPath.Last()
			indexTokens[note.epoch] = token
		}
		if !note.tops[token] {
			pushes = append(pushes, &SearchManifestUnindexed{Version: note.version, Signer: note.signer})
		}
	}
	return searchUnindexedPast(pushes, rows, manifest.Pin.Version), nil
}

// The pushes no row reaches, each once, ascending.
func searchUnindexedPast(pushes []*SearchManifestUnindexed, rows []*SearchManifestCoverage, pinVersion uint64) []*SearchManifestUnindexed {
	horizon, own := uint64(0), map[Id]uint64{}
	for _, row := range rows {
		if row.Horizon {
			horizon = max(horizon, row.Version)
		} else {
			own[row.Writer] = max(own[row.Writer], row.Version)
		}
	}
	left := slices.DeleteFunc(slices.Clone(pushes), func(push *SearchManifestUnindexed) bool {
		return pinVersion < push.Version || push.Version <= horizon || push.Version <= own[push.Signer]
	})
	slices.SortFunc(left, func(a *SearchManifestUnindexed, b *SearchManifestUnindexed) int {
		return cmp.Compare(a.Version, b.Version)
	})
	return slices.CompactFunc(left, func(a *SearchManifestUnindexed, b *SearchManifestUnindexed) bool { return a.Version == b.Version })
}
