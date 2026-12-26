//go:build !ios_extension

// What an ERASE does to a search cache that a sync keeps filling (§5.9's delete row; D-CORE-16, I-EVS-13): the cache's
// own ApplyErase, run beside the sync's rounds so that neither undoes the other.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// Applies the hints of a repo's ERASEs to its cached index files, and records that they were applied through reached.
//
// They run at once, whatever a round is doing, so what is held now goes and the repo's open searches end. Then they run
// again with the repo's rounds held off, which takes what a round had fetched before the ERASE and kept after the first
// pass; and each ref's manifest and plan stop naming the files that went, so a search until the next round goes over the
// files that are left rather than fail on one that isn't there, and that round fetches what is still listed.
//
// Nothing is recorded where a step failed: the caller does it again, and each step is idempotent.
func (self *SearchSync) applyErases(ctx context.Context, repoId Id, erases []*SearchErase, reached evsCacheErased) error {
	cache := self.args.cache
	apply := func() error {
		errs := []error{}
		for _, erase := range erases {
			errs = append(errs, cache.ApplyErase(ctx, erase))
		}
		return errors.Join(errs...)
	}
	// what fails here is done again below, whose answer counts
	if err := apply(); err != nil {
		self.args.log.V(1).Infof("[search]an erasure waits for the repo's rounds: %s", err)
	}
	return self.dropAndReset(&repoId, func() error {
		if err := apply(); err != nil {
			return err
		}
		refIds, err := cache.RefIds(repoId)
		if err != nil {
			return err
		}
		for _, refId := range refIds {
			if err := self.forgetGone(ctx, repoId, refId); err != nil {
				return err
			}
		}
		return cache.setErasuresApplied(repoId, reached)
	})
}

// Takes out of a ref's kept manifest and plan each posting file they name as held and the cache no longer holds. All's
// shards stay named in the manifest: a missing one makes all unusable until its next swap (searchAllUsable), where a
// shorter list would read as whole. The caller holds the ref's rounds and loads off, and has it loaded again.
func (self *SearchSync) forgetGone(ctx context.Context, repoId Id, refId Id) error {
	cache := self.args.cache
	held, err := cache.Ref(repoId, refId)
	if err != nil {
		return err
	}
	kept := map[SearchCacheKey]bool{}
	if held != nil {
		for _, file := range held.Files {
			kept[file.Key] = true
		}
	}
	// a small file is read from the manifest itself, and may have no record
	gone := func(file *SearchManifestFile) bool {
		return file.State == SearchManifestHeld && file.Small == nil &&
			!kept[SearchCacheKey{RepoId: repoId, RefId: refId, Path: file.Path, Version: file.Version}]
	}
	content, serial, err := searchLoadRefPart(cache, repoId, refId, SearchCachePartManifest)
	if err != nil {
		return err
	}
	if content != nil {
		// one that doesn't decode is dropped at its load
		if manifest, err := searchDecodeManifest(content); err == nil {
			count := len(manifest.Files)
			manifest.Files = slices.DeleteFunc(manifest.Files, func(file *SearchManifestFile) bool {
				return !file.Partition.All && gone(file)
			})
			if len(manifest.Files) != count {
				encoded, err := manifest.encode()
				if err != nil {
					return err
				}
				if _, err := searchStoreRefPart(ctx, cache, repoId, refId, SearchCachePartManifest, encoded, serial); err != nil {
					return err
				}
			}
		}
	}
	if content, serial, err = searchLoadRefPart(cache, repoId, refId, SearchCachePartPlan); err != nil {
		return err
	}
	if content != nil {
		if plan, err := searchDecodePlan(content); err == nil {
			count := len(plan.Staged)
			plan.Staged = slices.DeleteFunc(plan.Staged, gone)
			if len(plan.Staged) != count {
				encoded, err := plan.encode()
				if err != nil {
					return err
				}
				if _, err := searchStoreRefPart(ctx, cache, repoId, refId, SearchCachePartPlan, encoded, serial); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
