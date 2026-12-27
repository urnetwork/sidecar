//go:build !ios_extension

// The versions of one mailcfg path as a replay takes them, however many a writer that may not change its record wrote
// over it (MAIL-M7-04):
//
//	bound    counted by writer: past maxCount versions of one writer none of its versions is kept, and runs stand for
//	         them where they stood among the others'. A run counts for nothing while a record stands that none of its
//	         writers may change, which is what every version in it would have counted for one by one. Where one of them
//	         may, or no record stands, what they wrote can't be told: ErrMailConfigReplayBound
//	walk     maxCount versions a read (evs_history_walk.go). A path with more is unread until later reads have gone on to
//	         its first version: ErrMailConfigReplayUnfinished
//	kept     a long path's walk stays with the store, so a version written over it is one step more; a short path is
//	         walked again whenever it moves
//
// Safe for concurrent use: the reads of one path wait for one another.

package sidecar

import (
	"context"
	"fmt"
	"maps"
	"sync"
)

// One version of a mailcfg path, as a reader replays it.
type mailConfigVersion struct {
	Version         uint64
	SignerSidecarId Id
	// The log entry the version's push pins, at which its signer is judged.
	AuthPosition uint64
	// The removal that ended the path at this version.
	Removed bool
	// A creation, which starts a life of the path: its first version, or one made again after a removal.
	Created bool
	// 0 kept; anything else is passed over.
	Versioning uint32
	// Versions this one stands for, itself the newest of them; nil for a version of its own.
	run *mailConfigRun
}

// Versions one below the other, all by writers past the bound.
type mailConfigRun struct {
	oldest *mailConfigVersion
	// one of them is a removal
	isRemoved bool
	// the newest creation among them, nil for none
	created *mailConfigVersion
	// each writer's newest version
	signerVersions map[Id]*mailConfigVersion
}

// A path's versions, noted newest first.
type mailConfigVersions struct {
	maxCount int
	versions []*mailConfigVersion
	// how many each writer wrote, and all of them
	signerCounts map[Id]int
	count        int
	// the oldest noted
	oldestVersion uint64
}

// No version noted yet, of which at most maxCount may count.
func newMailConfigVersions(maxCount int) *mailConfigVersions {
	return &mailConfigVersions{maxCount: maxCount, signerCounts: map[Id]int{}}
}

// Notes the next older version; one noted already is passed over.
func (self *mailConfigVersions) add(version *mailConfigVersion) {
	if 0 < self.count && self.oldestVersion <= version.Version {
		return
	}
	self.count += 1
	self.oldestVersion = version.Version
	self.signerCounts[version.SignerSidecarId] += 1
	switch count := self.signerCounts[version.SignerSidecarId]; {
	case count <= self.maxCount:
		self.versions = append(self.versions, version)
	case count == self.maxCount+1:
		self.versions = append(self.versions, version)
		self.fold()
	default:
		self.versions = foldMailConfigVersion(self.versions, version)
	}
}

// See evsHistoryNotes.
func (self *mailConfigVersions) joinBelow(older *mailConfigVersions) {
	if older.count == 0 {
		return
	}
	self.count += older.count
	self.oldestVersion = older.oldestVersion
	for signerId, count := range older.signerCounts {
		self.signerCounts[signerId] += count
	}
	self.versions = append(self.versions, older.versions...)
	self.fold()
}

// Folds what writers past the bound wrote into runs.
func (self *mailConfigVersions) fold() {
	folded := []*mailConfigVersion{}
	for _, version := range self.versions {
		if version.run != nil || self.maxCount < self.signerCounts[version.SignerSidecarId] {
			folded = foldMailConfigVersion(folded, version)
		} else {
			folded = append(folded, version)
		}
	}
	self.versions = folded
}

// Puts version, a run or one of a run, below versions: in the run they end with, or in one of its own.
func foldMailConfigVersion(versions []*mailConfigVersion, version *mailConfigVersion) []*mailConfigVersion {
	older := version.run
	if older == nil {
		older = &mailConfigRun{oldest: version, isRemoved: version.Removed, signerVersions: map[Id]*mailConfigVersion{version.SignerSidecarId: version}}
		if version.Created {
			older.created = version
		}
	}
	if len(versions) == 0 || versions[len(versions)-1].run == nil {
		newest := *version
		newest.run = older
		return append(versions, &newest)
	}
	run := versions[len(versions)-1].run
	run.oldest = older.oldest
	run.isRemoved = run.isRemoved || older.isRemoved
	if run.created == nil {
		run.created = older.created
	}
	for signerId, newest := range older.signerVersions {
		if run.signerVersions[signerId] == nil {
			run.signerVersions[signerId] = newest
		}
	}
	return versions
}

// The versions, newest first, no later note changing them.
func (self *mailConfigVersions) list() []*mailConfigVersion {
	versions := make([]*mailConfigVersion, 0, len(self.versions))
	for _, version := range self.versions {
		if version.run != nil {
			run := *version.run
			run.signerVersions = maps.Clone(run.signerVersions)
			copied := *version
			copied.run = &run
			version = &copied
		}
		versions = append(versions, version)
	}
	return versions
}

// The walks of a store's long paths.
type mailConfigWalks struct {
	stateLock sync.Mutex
	pathWalks map[string]*evsHistoryWalk[*mailConfigVersions]
}

// No path walked yet.
func newMailConfigWalks() *mailConfigWalks {
	return &mailConfigWalks{pathWalks: map[string]*evsHistoryWalk[*mailConfigVersions]{}}
}

// The walk kept for path, begun at its first ask.
func (self *mailConfigWalks) walkOf(path string, maxCount int) *evsHistoryWalk[*mailConfigVersions] {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	walk := self.pathWalks[path]
	if walk == nil {
		walk = newEvsHistoryWalk(func() *mailConfigVersions { return newMailConfigVersions(maxCount) })
		self.pathWalks[path] = walk
	}
	return walk
}

// Forgets what was walked of path, so its next read begins at the newest version.
func (self *mailConfigWalks) drop(path string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.pathWalks, path)
}

// History's walk across every life: see mailConfigStore and the file header.
func (self *mailConfigEvsStore) Versions(ctx context.Context, path string, maxCount int) ([]*mailConfigVersion, error) {
	walk := self.walks.walkOf(path, maxCount)
	release, err := walk.take(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	head, err := self.repo.History(ctx, &EvsReadArgs{RefName: self.refName, Path: path, VersionCount: 1, Fresh: true})
	if err != nil {
		if walk.spans == nil {
			self.walks.drop(path)
		}
		return nil, err
	}
	if len(head.Versions) == 0 {
		// a head that doesn't read as one, alarmed
		return []*mailConfigVersion{}, nil
	}
	walk.start(head)
	below := func(at *EvsHistory) (*EvsHistory, error) {
		return self.repo.History(ctx, &EvsReadArgs{RefName: self.refName, Path: path, VersionCount: 1, After: at})
	}
	for walkedCount := 0; ; walkedCount += 1 {
		span, version := walk.current()
		if version == nil {
			switch {
			case !span.isWhole:
				// evs shows nothing more, and this isn't the path's first version: the next read starts again
				walk.reset()
				self.walks.drop(path)
			case span.notes.count <= self.repo.client.settings.HistoryVersionCount:
				self.walks.drop(path)
			}
			return span.notes.list(), nil
		}
		if maxCount <= walkedCount {
			return nil, ErrMailConfigReplayUnfinished
		}
		span.notes.add(&mailConfigVersion{
			Version:         version.Version,
			SignerSidecarId: version.SignerSidecarId,
			AuthPosition:    version.AuthPosition,
			Removed:         version.Removed,
			Created:         version.Created,
			Versioning:      version.Versioning,
		})
		if goesOn, err := span.next(below); err != nil {
			return nil, err
		} else if !goesOn {
			return nil, fmt.Errorf("%w: evs could not read below version %d", ErrMailConfigReplayBound, version.Version)
		}
	}
}
