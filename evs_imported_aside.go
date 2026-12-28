//go:build !sidecar_http && !ios_extension

// What an import takes from this device, kept aside for the person (§11.13.1's older row; storage_left.go lists and
// exports it). An export brought back holds nothing made after it, so before this device's pins fall to it
// (evs_imported.go), what the device still holds of the versions lost is set apart, never merged into the store in use
// and never dropped unsaid:
//
//	files     each path of main this device read or wrote a version of past the export, whose newest such version its
//	          cache holds whole (evs_mirror_cache.go), becomes a change of the write queue that waits for the store the
//	          export was taken from, as a left device's changes do (evs_queue_leave.go): its content the queue's own,
//	          sealed as the queue seals, so nothing evicts it
//	git       a mount keeps the tips an import took itself, as git pushes set aside (evs_local_imported.go)
//	waiting   a file change or a deposit that waited for that store already is set aside as it was made
//	erased    a version sealed under a key an ERASE this device holds destroyed is not kept: it was erased
//	uncounted a version the cache does not hold, as of a store no other device held for this one, which caches nothing,
//	          is counted (EvsImportTaken.UnkeptCount), so the storage status says it is not here
//	again     a stop part way keeps each path once: a path set aside under the same import is passed
//
// A version set aside is delivered to no store, not even the old one, whose history holds it; a change that waited goes
// there should the network use that store again, and is then counted and shown as any change that waits for its holder.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Gives the import's reader what this file keeps aside, and wakes the write queue once an import is settled.
func init() {
	evsImportedAside = keepImportedAside
	evsImportedSettled = func(client *EvsClient, repoId Id, taken *EvsImportTaken) { client.writeQueue().changed() }
}

// The storage status's words for what imports took (SidecarStorageState.ImportExport): the newest export, what of it is
// still aside, as the queue holds it now, and what was not kept over every one. An import taken from the store in use says
// nothing: the network uses that store again, which holds what the import lost.
func (self *EvsClient) fillImportStatus(state *SidecarStorageState) {
	losses, err := self.pins.ImportLosses()
	if err != nil {
		self.log.Warningf("[evs]what imports took: %v", err)
		return
	}
	if len(losses) == 0 {
		return
	}
	inUse := [sha256.Size]byte{}
	if view, err := self.verifier.config(); err == nil {
		if config, ok := view.(*ConfigState); ok {
			inUse = config.genesisChain
		}
	}
	for _, imports := range losses {
		for _, taken := range imports {
			if bytes.Equal(taken.SourceGenesisSha256, inUse[:]) {
				continue
			}
			if state.ImportExport.Before(taken.ExportTime) {
				state.ImportExport = taken.ExportTime
			}
			state.ImportUnkept += taken.UnkeptCount
		}
	}
	queue := self.writeQueue()
	if !queue.loadedOnce.Load() {
		// read once, at the first status, as fillQueueStatus does
		if _, err := self.QueueStatus(); err != nil {
			self.log.Warningf("[evs]what imports took: %v", err)
			return
		}
	}
	state.ImportKept = queue.asideCount(inUse)
}

// A read record's path and version, past an import.
type evsImportedPath struct {
	refId         Id
	path          string
	entryVersion  uint64
	commitVersion uint64
}

// The records of refId whose version committed past version, or whose commit was never kept.
func (self *EvsPinStore) readsPast(repoId Id, refId Id, version uint64) ([]*evsImportedPath, error) {
	if err := self.load(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.repoIdRepos[repoId]
	if state == nil {
		return nil, nil
	}
	past := []*evsImportedPath{}
	for key, record := range state.reads {
		if key.refId == refId && record.EntryVersion != 0 && (record.CommitVersion == 0 || version < record.CommitVersion) {
			past = append(past, &evsImportedPath{refId: refId, path: record.Path, entryVersion: record.EntryVersion, commitVersion: record.CommitVersion})
		}
	}
	return past, nil
}

// See the file header.
func keepImportedAside(ctx context.Context, client *EvsClient, repoId Id, taken *EvsImportTaken) error {
	repo := client.Repo(repoId)
	mainRefId, err := repo.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return err
	}
	queue := client.writeQueue()
	taken.KeptCount, taken.UnkeptCount = 0, 0
	kept, waited, err := queue.asideOf(repoId, taken.MigrationId, taken.SourceGenesisSha256)
	if err != nil {
		return err
	}
	taken.KeptCount = waited
	erased, err := client.pins.erasedKeys(repoId)
	if err != nil {
		return err
	}
	for _, loss := range taken.Losses {
		if loss.RefId != mainRefId {
			continue
		}
		paths, err := client.pins.readsPast(repoId, loss.RefId, loss.Version)
		if err != nil {
			return err
		}
		for _, path := range paths {
			if err := ctx.Err(); err != nil {
				return err
			}
			if kept[path.path] {
				taken.KeptCount += 1
				continue
			}
			keep, err := repo.keepPathAside(ctx, path, loss.Version, taken, erased)
			if err != nil {
				return err
			}
			switch keep {
			case evsAsideKept:
				taken.KeptCount += 1
			case evsAsideMissing:
				taken.UnkeptCount += 1
			}
		}
	}
	return nil
}

// What became of one path past an import.
type evsAside int

const (
	// committed within the export, or erased
	evsAsideNothing evsAside = iota
	evsAsideKept
	evsAsideMissing
)

// The keys every ERASE of the repo this device holds destroyed.
func (self *EvsPinStore) erasedKeys(repoId Id) (map[EvsErasedKey]bool, error) {
	self.erasureLock.Lock()
	defer self.erasureLock.Unlock()
	keys := map[EvsErasedKey]bool{}
	for _, directory := range []string{evsHeldErasureDirectory, evsDueErasureDirectory} {
		erasures, err := self.erasures(directory, repoId)
		if err != nil {
			return nil, err
		}
		for _, erasure := range erasures {
			for _, key := range erasure.destroyedKeys() {
				keys[*key] = true
			}
		}
	}
	return keys, nil
}

// Sets one path's newest version past the import aside. An error is one of this device, as a full disk, which stops the
// import; a version that does not read is missing.
func (self *EvsRepo) keepPathAside(ctx context.Context, path *evsImportedPath, version uint64, taken *EvsImportTaken, erased map[EvsErasedKey]bool) (evsAside, error) {
	client := self.client
	cache := client.mirrorCache()
	cached, err := func() (*evsCachedVersion, error) {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
			return nil, err
		}
		cached, _, err := cache.versionWithLock(self.repoId, path.refId, path.path, path.entryVersion)
		if err != nil || cached == nil {
			return nil, err
		}
		if maybe, err := cache.maybeDroppedWithLock(self.repoId, cached, client.clock.Now()); err != nil || maybe {
			// a person may have dropped it: it is not brought back
			return nil, err
		}
		return cached, nil
	}()
	if err != nil {
		client.log.Warningf("[evs]the cache of repo %s: %v", self.repoId, err)
		return evsAsideMissing, nil
	}
	if cached == nil {
		return evsAsideMissing, nil
	}
	if cached.commitVersion != 0 && cached.commitVersion <= version {
		return evsAsideNothing, nil
	}
	content, mode, err := self.cachedContent(ctx, path, cached, erased)
	switch {
	case ctx.Err() != nil:
		return evsAsideNothing, ctx.Err()
	case errors.Is(err, ErrEvsErased):
		return evsAsideNothing, nil
	case err != nil:
		client.log.Warningf("[evs]a version of repo %s past its import does not read here: %v", self.repoId, err)
		return evsAsideMissing, nil
	}
	defer content.Close()
	return evsAsideKept, client.writeQueue().keepAside(self.repoId, cached, path.path, mode, content, taken)
}

// A cached version's content and mode, from the cache alone. ErrEvsErased where a key of it is in erased.
func (self *EvsRepo) cachedContent(ctx context.Context, path *evsImportedPath, cached *evsCachedVersion, erased map[EvsErasedKey]bool) (*Blob, uint32, error) {
	statement, err := ParseEvsStatement(cached.statement)
	if errors.Is(err, ErrEvsFormatUnsupported) {
		statement, err = ParseEvsStatementFormat2(cached.statement)
	}
	if err != nil {
		return nil, 0, err
	}
	entry := &protocol.EvsEntryVersion{}
	if err := proto.Unmarshal(cached.entry, entry); err != nil {
		return nil, 0, err
	}
	if entry.GetVersion() != cached.version || entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
		return nil, 0, ErrEvsEntryRefused
	}
	keys := newEvsReadKeys(self)
	_, err = self.client.mirrorCache().checkDrop(ctx, self.repoId, cached, statement, keys, self.client.clock.Now(), nil)
	if errors.Is(err, ErrEvsDropped) {
		// its retention ended: it was to go
		return nil, 0, ErrEvsErased
	}
	verified := &EvsVerifiedPath{EntryBytes: cached.entry, Entry: entry, Statement: statement, CommitVersion: cached.commitVersion}
	result := &evsReadResult{
		refId:   path.refId,
		head:    &EvsVerifiedHead{RepoId: self.repoId, RefId: path.refId, Version: cached.headVersion, Chain: cached.headChain},
		keys:    keys,
		paths:   []*evsReadPath{{path: path.path, version: path.entryVersion}},
		replies: []*EvsVerifiedPath{verified},
		objects: newEvsReadObjects(self.client),
	}
	defer result.objects.close()
	filled, _, err := self.client.cacheFill(self.repoId, entry, result.objects)
	if err != nil {
		return nil, 0, err
	}
	if !filled {
		return nil, 0, ErrEvsReplyInvalid
	}
	gone := false
	content, fields, _, err := self.reconstructContent(ctx, result, verified, func(header *EvsRecordHeader, locator *protocol.EvsLocator) {
		gone = gone || erased[EvsErasedKey{SlotId: header.SlotId, KeyIndex: header.KeyIndex}]
	})
	if err != nil {
		return nil, 0, err
	}
	if gone {
		content.Close()
		return nil, 0, ErrEvsErased
	}
	return content, fields.GetMode(), nil
}

// The paths of repoId the import set aside already, and how many file changes and deposits waited for the store it was
// taken from, which are set aside as they are.
func (self *evsQueue) asideOf(repoId Id, migrationId Id, genesisSha256 []byte) (map[string]bool, int, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, 0, err
	}
	store, err := self.store()
	if err != nil {
		return nil, 0, err
	}
	records, err := self.waitingWithLock(store, func(record *evsQueueRecord) bool {
		return record.RepoId == repoId && !record.Filling && (record.Kind == EvsQueueKindFile || record.Kind == EvsQueueKindDeposit) &&
			(record.Aside != nil && record.Aside.MigrationId == migrationId ||
				record.Aside == nil && record.Source != nil && bytes.Equal(record.Source.GenesisSha256[:], genesisSha256))
	})
	if err != nil {
		return nil, 0, err
	}
	paths, waited := map[string]bool{}, 0
	for _, record := range records {
		if record.Aside != nil && record.Aside.CommitVersion != 0 {
			for _, write := range record.Writes {
				paths[write.Path] = true
			}
			continue
		}
		waited += 1
		if record.Aside != nil {
			continue
		}
		before := *record
		record.Aside = &evsQueueAside{MigrationId: migrationId}
		if err := self.writeRecord(store, record); err != nil {
			self.loaded = false
			return nil, 0, err
		}
		self.countSourceWithLock(&before, -1)
		self.countSourceWithLock(record, 1)
		self.asideTotal.Add(1)
		self.goesNoMoreWithLock(record.QueueId)
	}
	return paths, waited, nil
}

// Keeps one version's content as a change that waits for the store it committed in.
func (self *evsQueue) keepAside(repoId Id, cached *evsCachedVersion, path string, mode uint32, blob *Blob, taken *EvsImportTaken) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	if err := self.keyWithLock(store); err != nil {
		return err
	}
	seq, queueId := self.nextWithLock()
	content, err := self.contentManifest(queueId, blob)
	if err != nil {
		return err
	}
	source := cached.store
	record := &evsQueueRecord{
		Version: evsQueueRecordVersion, QueueId: queueId, Seq: seq, Kind: EvsQueueKindFile, RepoId: repoId,
		Writes: []*evsQueueWrite{{Path: path, Mode: mode, Content: content}}, MadeMs: cached.cachedAt.UnixMilli(),
		Filling: true, State: EvsQueueWaiting, Source: &source,
		Aside: &evsQueueAside{MigrationId: taken.MigrationId, CommitVersion: cached.commitVersion},
	}
	if named := self.client.args.QueueRepoName; named != nil {
		record.RepoName = named(repoId)
	}
	_, err = self.stageWithLock(store, record, nil, func() error {
		return self.keepContentChunks(repoId, queueId, blob, content)
	})
	return err
}

// The changes imports set aside, in the order made, with their repos' names: what a device whose network has the store
// shows as left.
func (self *evsQueue) aside() ([]*evsQueueRecord, map[string]string, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, nil, err
	}
	records, err := self.waitingWithLock(store, func(record *evsQueueRecord) bool { return !record.Filling && record.Aside != nil })
	names := map[string]string{}
	for _, record := range records {
		if record.RepoName != "" {
			names[record.RepoId.String()] = record.RepoName
		}
	}
	return records, names, err
}
