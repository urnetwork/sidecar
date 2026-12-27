//go:build !ios_extension

// The index settings that count, however much stands over them (§11.14's settings row). Any writer of a ref may write
// over <root>/settings or remove it, and only an admin's version counts, so a reader walks the path's history down past
// the others' versions and removals (evs_history_walk.go):
//
//	counted    versions of a writer who is no admin are never read, only their signers and times
//	bound      EvsSettings.HistoryVersionCount versions a read, one after another. A walk that ended there is unfinished,
//	           which is no answer about the settings: the root is off until a later read has gone on to the end
//	kept       how far a walk came stays in the client's memory, its writers alone and no version but an admin's that
//	           didn't read as settings. Each read judges those again before it goes on, so each view alarms them
//	judged     whether a writer passed over is an admin after all is asked at every read, for its earliest version: a
//	           right ends with time and never starts with it (AclState.EvsAccess), so the earliest answers for the rest
//
// Safe for concurrent use: the reads of one path wait for one another.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
)

// One settings path of one ref.
type indexSettingsKey struct {
	repoId Id
	refId  Id
	path   string
}

// The walks a client keeps, by path.
type indexSettingsWalks struct {
	stateLock sync.Mutex
	keyWalks  map[indexSettingsKey]*evsHistoryWalk[*indexSettingsNotes]
}

// What a walk notes of the versions it went past.
type indexSettingsNotes struct {
	// who wrote those that don't count
	writers indexSettingsWriters
	// an admin's that didn't read as settings, newest first
	unread []*EvsHistoryVersion
}

// Who wrote the versions passed over, by signer.
type indexSettingsWriters map[Id]*indexSettingsWriter

// A writer whose versions don't count: its newest one, which is alarmed, and the earliest time it signed one at.
type indexSettingsWriter struct {
	newest         *indexFileVersion
	earliestTimeMs int64
}

// What a read of a path's settings found.
type indexSettingsFound struct {
	// the newest version that counts, nil for none
	file *indexFileVersion
	// the newest version of each writer who is no admin, over the one that counts
	passedOver []*indexFileVersion
	// the walk ended at its bound, so one that counts may stand below: no answer yet
	unfinished bool
}

// The client's walks, made at the first call.
func (self *EvsClient) indexSettingsWalks() *indexSettingsWalks {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	walks, ok := self.indexSettings.(*indexSettingsWalks)
	if !ok {
		walks = &indexSettingsWalks{keyWalks: map[indexSettingsKey]*evsHistoryWalk[*indexSettingsNotes]{}}
		self.indexSettings = walks
	}
	return walks
}

// The newest version of path, committed at or below refVersion where that isn't 0, that isAdmin passes and take
// accepts. take reads an admin's version and answers it, nil where it doesn't read as settings; its error ends the read,
// which the next one repeats. ErrEvsPathAbsent where the path never stood.
func (self *indexSettingsWalks) read(ctx context.Context, repo *EvsRepo, refId Id, path string, refVersion uint64,
	isAdmin func(file *indexFileVersion) bool, take func(version *EvsHistoryVersion) (*indexFileVersion, error)) (*indexSettingsFound, error) {
	walk := self.walkOf(indexSettingsKey{repoId: repo.repoId, refId: refId, path: path})
	release, err := walk.take(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	countsOf := func(file *indexFileVersion) bool { return isAdmin != nil && isAdmin(file) }
	maxCount, walkedCount := max(1, repo.client.settings.HistoryVersionCount), 0
	below := func(at *EvsHistory) (*EvsHistory, error) {
		walkedCount += 1
		return repo.History(ctx, &EvsReadArgs{RefId: &refId, Path: path, VersionCount: 1, After: at})
	}

	head, err := repo.History(ctx, &EvsReadArgs{RefId: &refId, Path: path, VersionCount: 1})
	for err == nil && len(head.Versions) != 0 && refVersion != 0 && refVersion < head.Versions[0].CommitVersion {
		// written after the version asked for
		if maxCount <= walkedCount {
			return &indexSettingsFound{unfinished: true}, nil
		}
		head, err = below(head)
	}
	if err != nil {
		return nil, err
	}
	if len(head.Versions) == 0 {
		return &indexSettingsFound{unfinished: !head.Whole}, nil
	}
	for _, span := range walk.spans {
		if span.notes.writers.anyCounts(countsOf) {
			// a writer passed over is an admin by now
			walk.reset()
			break
		}
	}
	walk.start(head)
	fileOf := func(version *EvsHistoryVersion) *indexFileVersion {
		return &indexFileVersion{
			path: path, version: version.Version, commitVersion: version.CommitVersion,
			signerSidecarId: version.SignerSidecarId, signedTimeMs: version.Time.UnixMilli(),
		}
	}
	judged := map[*EvsHistoryVersion]bool{}
	// an admin's version, noted where it doesn't read as settings
	judge := func(notes *indexSettingsNotes, version *EvsHistoryVersion) (*indexFileVersion, error) {
		taken, err := take(version)
		if err != nil || taken != nil {
			return taken, err
		}
		judged[version] = true
		if !slices.Contains(notes.unread, version) {
			notes.unread = append(notes.unread, version)
		}
		return nil, nil
	}

	for {
		span, version := walk.current()
		// all above the version the walk stands at
		for _, unread := range slices.Clone(span.notes.unread) {
			if judged[unread] || !countsOf(fileOf(unread)) {
				continue
			}
			walkedCount += 1
			if taken, err := judge(span.notes, unread); err != nil {
				return nil, err
			} else if taken != nil {
				return span.notes.writers.found(taken, true), nil
			}
		}
		if version == nil {
			if !span.isWhole {
				// evs shows nothing more, and this isn't the path's first version: the next read starts again
				walk.reset()
			}
			return span.notes.writers.found(nil, span.isWhole), nil
		}
		file := fileOf(version)
		switch {
		case !countsOf(file):
			span.notes.writers.passOver(file)
		case version.Removed:
			// an admin's removal ends the settings, and nothing below it counts
			return span.notes.writers.found(nil, true), nil
		case version.State != "" && version.State != "kept":
		default:
			if taken, err := judge(span.notes, version); err != nil {
				return nil, err
			} else if taken != nil {
				return span.notes.writers.found(taken, true), nil
			}
		}
		if maxCount <= walkedCount {
			return span.notes.writers.found(nil, false), nil
		}
		if goesOn, err := span.next(below); err != nil {
			return nil, err
		} else if !goesOn {
			// the next read asks again
			return span.notes.writers.found(nil, false), nil
		}
	}
}

// The walk kept for key, begun at its first ask.
func (self *indexSettingsWalks) walkOf(key indexSettingsKey) *evsHistoryWalk[*indexSettingsNotes] {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	walk := self.keyWalks[key]
	if walk == nil {
		walk = newEvsHistoryWalk(func() *indexSettingsNotes { return &indexSettingsNotes{writers: indexSettingsWriters{}} })
		self.keyWalks[key] = walk
	}
	return walk
}

// Takes note of a version that doesn't count, newest first.
func (self indexSettingsWriters) passOver(file *indexFileVersion) {
	writer := self[file.signerSidecarId]
	if writer == nil {
		self[file.signerSidecarId] = &indexSettingsWriter{newest: file, earliestTimeMs: file.signedTimeMs}
		return
	}
	writer.earliestTimeMs = min(writer.earliestTimeMs, file.signedTimeMs)
}

// See evsHistoryNotes.
func (self *indexSettingsNotes) joinBelow(older *indexSettingsNotes) {
	for signerId, writer := range older.writers {
		if newer := self.writers[signerId]; newer != nil {
			newer.earliestTimeMs = min(newer.earliestTimeMs, writer.earliestTimeMs)
		} else {
			self.writers[signerId] = writer
		}
	}
	self.unread = append(self.unread, older.unread...)
}

// Whether a writer's version counts by now.
func (self indexSettingsWriters) anyCounts(countsOf func(file *indexFileVersion) bool) bool {
	for _, writer := range self {
		earliest := *writer.newest
		earliest.signedTimeMs = writer.earliestTimeMs
		if countsOf(&earliest) {
			return true
		}
	}
	return false
}

// What a read that passed over these found: file, or none, which is an answer only where isEnd.
func (self indexSettingsWriters) found(file *indexFileVersion, isEnd bool) *indexSettingsFound {
	found := &indexSettingsFound{file: file, unfinished: !isEnd}
	for _, writer := range self {
		found.passedOver = append(found.passedOver, writer.newest)
	}
	slices.SortFunc(found.passedOver, func(a *indexFileVersion, b *indexFileVersion) int { return cmp.Compare(b.version, a.version) })
	return found
}

// The settings that count among versions, newest first: for a store that holds them all.
func indexSettingsAmong(versions []*indexFileVersion, isAdmin func(file *indexFileVersion) bool, take func(file *indexFileVersion) (bool, error)) (*indexSettingsFound, error) {
	writers := indexSettingsWriters{}
	for _, file := range versions {
		if isAdmin == nil || !isAdmin(file) {
			writers.passOver(file)
			continue
		}
		if isTaken, err := take(file); err != nil {
			return nil, err
		} else if isTaken {
			return writers.found(file, true), nil
		}
	}
	return writers.found(nil, true), nil
}

// See indexRefStore. An admin's version evs no longer keeps, or whose key a committed ERASE destroyed, is passed over.
func (self *indexEvsStore) Settings(ctx context.Context, path string, refVersion uint64, isAdmin func(file *indexFileVersion) bool,
	take func(file *indexFileVersion) (bool, error)) (*indexSettingsFound, error) {
	refId, err := self.refId(ctx)
	if err != nil {
		return nil, err
	}
	return self.repo.client.indexSettingsWalks().read(ctx, self.repo, refId, path, refVersion, isAdmin, func(version *EvsHistoryVersion) (*indexFileVersion, error) {
		file, err := self.settingsFile(ctx, refId, path, version)
		if errors.Is(err, errIndexCollected) || errors.Is(err, ErrEvsErased) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if isTaken, err := take(file); err != nil || !isTaken {
			return nil, err
		}
		return file, nil
	})
}
