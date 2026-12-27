//go:build !sidecar_http && !sidecar_page && !ios_extension

// What a followed DROP takes out of the disk cache (evs_drop_executed.go; §11.7's rule row, §11.11's cache row): the
// versions it covers and what of their chains no other cached version names. Every file here but a queued write's is a
// clean copy the store's holder has, so one taken while a read was naming it is fetched again.
//
//	order    the DROP's evidence first, so a read in flight that began before it keeps nothing it covers and a read away
//	         from the holder answers dropped; then the objects, then the versions that name them, so a sweep stopped
//	         part way finds what is left by its version again
//	store    versions read from the store the DROP was read from alone: one of a store this device used before is no
//	         read's to serve, and the cache evicts it
//	shared   an object another cached version of the repo names stays, whatever ref or path that version is of
//	queued   an object a queued write pins stays: it is the person's, and not yet at the holder
//	memory   a page of the index and a version at a time, beside the covered versions' names
//
// It shares evs_read_offline.go's build constraints: no other leg's reads keep a version here.

package sidecar

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers what the follower asks the cache for (evs_drop_executed.go's seams).
func init() {
	evsDropCachedRepoIds = evsCacheHeldRepoIds
	evsDropSweepCache = evsCacheSweepDropped
}

// The repos this device keeps read versions of for the store it reads from now.
func evsCacheHeldRepoIds(client *EvsClient) ([]Id, error) {
	if _, active := client.cacheReadStore(); !active {
		return nil, nil
	}
	return client.mirrorCache().repoIds()
}

// The repos the cache holds a file of, none where it was never made.
func (self *evsMirrorCache) repoIds() ([]Id, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if made, err := self.loadIfMadeWithLock(); err != nil || !made {
		return nil, err
	}
	seen := map[Id]bool{}
	repoIds := []Id{}
	for page, summary := range self.pages {
		if summary.fileCount == 0 {
			continue
		}
		entries, err := self.readPage(page)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !seen[entry.repoId] {
				seen[entry.repoId] = true
				repoIds = append(repoIds, entry.repoId)
			}
		}
	}
	return repoIds, nil
}

// Each version the cache holds of a repo, without its inline records, with its name and page. The lock is let go
// between two, so a read is not held up for the length of the walk.
func (self *evsMirrorCache) eachVersion(ctx context.Context, repoId Id, visit func(cached *evsCachedVersion, name string, page int) error) error {
	pageCount := func() int {
		self.lock.Lock()
		defer self.lock.Unlock()
		return len(self.pages)
	}()
	for page := range pageCount {
		names, err := func() ([]string, error) {
			self.lock.Lock()
			defer self.lock.Unlock()
			entries, err := self.readPage(page)
			names := []string{}
			for _, entry := range entries {
				if entry.kind == evsCacheVersion && entry.repoId == repoId {
					names = append(names, entry.name)
				}
			}
			return names, err
		}()
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return err
			}
			record, err := func() (*evsCachedVersionRecord, error) {
				self.lock.Lock()
				defer self.lock.Unlock()
				return self.versionRecordWithLock(repoId, name, page)
			}()
			if err != nil {
				return err
			}
			if record == nil {
				continue
			}
			cached, err := record.cached()
			if err != nil {
				return err
			}
			if err := visit(cached, name, page); err != nil {
				return err
			}
		}
	}
	return nil
}

// Takes what a verified, started DROP covers out of the cache: see the file header. walked is its statement on head's
// ref.
func evsCacheSweepDropped(ctx context.Context, client *EvsClient, head *EvsVerifiedHead, walked *EvsVerifiedStatement, drop *EvsCheckedDrop) (*evsCacheSwept, error) {
	swept := &evsCacheSwept{}
	endpoint := client.http.currentEndpoint()
	source, active := client.cacheReadStoreOf(endpoint)
	if !active {
		return swept, nil
	}
	cache := client.mirrorCache()
	made, err := func() (bool, error) {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		return cache.loadIfMadeWithLock()
	}()
	if err != nil || !made {
		return swept, err
	}
	evidence, err := evsCacheMirrorDropStore(client, endpoint, head)
	if err != nil {
		return swept, err
	}
	if evidence != nil {
		if err := evidence.keep(walked, drop, nil); err != nil {
			return swept, err
		}
	}
	type coveredVersion struct {
		name string
		page int
	}
	covered := []coveredVersion{}
	coveredNames := map[string]bool{}
	objects := map[string]bool{}
	keys := newEvsReadKeys(client.Repo(head.RepoId))
	if err := cache.eachVersion(ctx, head.RepoId, func(cached *evsCachedVersion, name string, page int) error {
		if cached.store != source {
			return nil
		}
		covers, err := cached.coveredBy(ctx, head, walked, drop.History, keys)
		if errors.Is(err, errEvsCacheDropUnresolved) {
			swept.unprovedCount += 1
			return nil
		}
		if err != nil || !covers {
			return err
		}
		covered = append(covered, coveredVersion{name: name, page: page})
		coveredNames[name] = true
		for _, object := range cached.objects {
			objects[object] = true
		}
		return nil
	}); err != nil {
		return swept, err
	}
	if len(covered) == 0 {
		return swept, nil
	}
	if err := cache.eachVersion(ctx, head.RepoId, func(cached *evsCachedVersion, name string, page int) error {
		if coveredNames[name] {
			return nil
		}
		for _, object := range cached.objects {
			if objects[object] {
				delete(objects, object)
				swept.sharedCount += 1
			}
		}
		return nil
	}); err != nil {
		return swept, err
	}
	for object := range objects {
		if err := ctx.Err(); err != nil {
			return swept, err
		}
		taken, err := cache.sweepObject(head.RepoId, object)
		if err != nil {
			return swept, err
		}
		if taken {
			swept.objectCount += 1
		} else {
			swept.queuedCount += 1
		}
	}
	for _, version := range covered {
		if err := func() error {
			cache.lock.Lock()
			defer cache.lock.Unlock()
			return cache.removeWithLock(head.RepoId, version.name, version.page)
		}(); err != nil {
			return swept, err
		}
		swept.versionCount += 1
	}
	return swept, nil
}

// Takes one object's file away, false where a queued write pins it.
func (self *evsMirrorCache) sweepObject(repoId Id, name string) (bool, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	page := self.objectPage(repoId, name)
	entries, err := self.readPage(page)
	if err != nil {
		return false, err
	}
	if index := evsCacheFind(entries, repoId, name); 0 <= index && entries[index].pins&EvsCachePinQueued != 0 {
		return false, nil
	}
	return true, self.removeWithLock(repoId, name, page)
}

// Whether a DROP on head's ref covers the cached version: read on the same history of that ref, committed before the
// DROP, below the through_version of a lineage that is its own name's.
func (self *evsCachedVersion) coveredBy(ctx context.Context, head *EvsVerifiedHead, walked *EvsVerifiedStatement, history *protocol.EvsDropHistory, keys *evsReadKeys) (bool, error) {
	if self.refId != head.RefId || string(self.reseedId) != string(evsCacheReseedOf(head)) || walked.Version <= self.commitVersion {
		return false, nil
	}
	statement, err := ParseEvsStatement(self.statement)
	if errors.Is(err, ErrEvsFormatUnsupported) {
		statement, err = ParseEvsStatementFormat2(self.statement)
	}
	if err != nil {
		return false, err
	}
	if walked.Version <= statement.Push.GetBaseVersion() {
		return false, nil
	}
	names, err := evsReadPathNames(self.path)
	if err != nil {
		return false, err
	}
	epoch := max(1, statement.Push.GetPathEpoch())
	return evsCacheMirrorCovers(history, epoch, self.version, self.tokenPathIn(ctx, keys, names, epoch))
}

// The version's token path in each epoch: its own statement's as the change named it, else derived.
func (self *evsCachedVersion) tokenPathIn(ctx context.Context, keys *evsReadKeys, names [][]byte, epoch uint64) func(at uint64) (EvsTokenPath, error) {
	return func(at uint64) (EvsTokenPath, error) {
		if at == epoch && len(self.changePath) != 0 {
			return ParseEvsChangedTokenPath(self.changePath)
		}
		return keys.tokenPathIn(ctx, names, at)
	}
}
