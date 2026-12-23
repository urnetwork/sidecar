//go:build !ios_extension && !sidecar_http

// The versions of one file of a member's vault, walked past those that don't count: a removed device's, an enclave's or a
// tagged sidecar's (DESIGN §16.7; owner decision 1125). A removed device may have written any number of them, since each
// run adds a version of the notes, so nothing ends the walk but these:
//
//	counts   a version whose writer counts now
//	start    the path's first version, below which none stands
//	pin      a version signed at an authorization pin before every device that counts now was admitted: no later pin
//	         stands below it on the ref (§11.8's fence), so none of those devices wrote there
//	bound    maxCount versions a read, each with its bytes where the file folds them. The walk is then not at its end,
//	         which is no answer about the file, and the next read goes on from there
//
// What a read walked is kept in memory, by file, while the file's newest version stays the same: a read of a file nobody
// changed asks evs for that version alone.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"slices"
	"sync"
)

// Whose versions of a member's file count, at one verified state.
type vaultFileJudge struct {
	counts func(sidecarId Id) bool
	// no device that counts was admitted before this position; 0 where that isn't known
	since uint64
	// the writers whose versions passed over still say something, and what those add up to, newest first and from nil, at
	// most vaultFileFoldMaxCount at a time. Both nil where none do
	folds func(sidecarId Id) bool
	fold  func(ctx context.Context, held any, versions []*EvsHistoryVersion) (any, error)
}

// The most versions folded in one call, whose bytes come side by side.
const vaultFileFoldMaxCount = 8

// The devices whose versions count as memberId's config.
func newVaultFileJudge(authority MemberHarnessConfigAuthority, memberId Id) *vaultFileJudge {
	judge := &vaultFileJudge{counts: func(sidecarId Id) bool { return authority.ConfigWriter(sidecarId, memberId) }}
	if admissions, ok := authority.(memberHarnessConfigAdmissions); ok {
		judge.since = admissions.ConfigWritersSince(memberId)
	}
	return judge
}

// One file of one vault, and where a walk of it starts: below a version, or at its newest for 0.
type vaultFileKey struct {
	vaultId Id
	path    string
	below   uint64
}

// The most files whose walks are kept; one let go is walked again.
const vaultFileWalkMaxCount = 64

// How far one file has been walked. One that was kept or answered never changes.
type vaultFileWalk struct {
	newest *EvsHistoryVersion
	head   uint64
	// every version passed over, newest first, and the newest one each of their writers wrote
	passedOver []uint64
	writers    []*EvsHistoryVersion
	// whether the judge folds each writer's versions, and the fold
	isFolded []bool
	folded   any
	// the versions read and not judged yet, and the answer whose walk goes on below them
	rest []*EvsHistoryVersion
	last *EvsHistory
	// the newest version that counts, nil for none so far
	taken *EvsHistoryVersion
	// nothing below what was walked counts, and the judge's since where that is why, 0 where the path's start was reached
	isEnd bool
	since uint64
}

// The walks of a store's files.
type vaultFileWalks struct {
	stateLock sync.Mutex
	walks     map[vaultFileKey]*vaultFileWalk
}

// No walk yet.
func newVaultFileWalks() *vaultFileWalks {
	return &vaultFileWalks{walks: map[vaultFileKey]*vaultFileWalk{}}
}

// Walks key's file down to its newest version that counts, past at most maxCount versions more than the reads before.
// ErrEvsPathAbsent where the file never was. What was walked before an error is kept for the next read.
func (self *vaultFileWalks) read(ctx context.Context, vault MemberHarnessConfigVault, key vaultFileKey, judge *vaultFileJudge, args *EvsReadArgs, maxCount int) (*vaultFileWalk, error) {
	ask := *args
	ask.Path, ask.VersionCount = key.path, 1
	if key.below == 1 {
		return nil, ErrEvsPathAbsent
	} else if key.below != 0 {
		ask.Version = key.below - 1
	}
	history, err := vault.History(ctx, &ask)
	if err != nil {
		return nil, err
	}
	if history == nil || len(history.Versions) == 0 || history.Versions[0] == nil {
		return nil, ErrEvsPathAbsent
	}
	walk := self.held(key, history.Versions[0], judge)
	if walk == nil {
		walk = &vaultFileWalk{newest: history.Versions[0], rest: history.Versions, last: history}
	}
	walk.head = history.HeadVersion
	defer func() { self.keep(key, walk) }()
	for walkedCount := 0; walk.taken == nil && !walk.isEnd; {
		if len(walk.rest) == 0 {
			if !walk.last.More() {
				// a walk an alarm ended has no way on, so the next read starts again
				walk.isEnd = walk.last.Whole
				return walk, nil
			}
			if maxCount <= walkedCount {
				return walk, nil
			}
			ask.Fresh, ask.After = false, walk.last
			below, err := vault.History(ctx, &ask)
			if err != nil {
				return nil, err
			}
			if below.BelowUnknown && len(below.Versions) == 0 {
				// evs would not say now, so the next read asks again
				return walk, nil
			}
			walk.last, walk.rest = below, below.Versions
			continue
		}
		passedOver, folded, isEnd := walk.nextPassedOver(judge)
		if len(folded) != 0 {
			fold, err := judge.fold(ctx, walk.folded, folded)
			if err != nil {
				// their bytes didn't come, so the next read takes them again
				return nil, err
			}
			walk.folded = fold
		}
		for _, version := range passedOver {
			walk.passOver(version, judge)
		}
		walk.rest, walk.isEnd = walk.rest[len(passedOver):], isEnd
		if isEnd {
			walk.since = judge.since
		}
		walkedCount += len(passedOver)
		if !isEnd && len(walk.rest) != 0 && judge.isCounted(walk.rest[0]) {
			walk.taken, walk.rest = walk.rest[0], walk.rest[1:]
		}
	}
	return walk, nil
}

func (self *vaultFileJudge) isCounted(version *EvsHistoryVersion) bool {
	return !version.Ignored && self.counts(version.SignerSidecarId)
}

// The next versions of rest that don't count, those of them to fold in one call, and whether nothing below counts.
func (self *vaultFileWalk) nextPassedOver(judge *vaultFileJudge) ([]*EvsHistoryVersion, []*EvsHistoryVersion, bool) {
	folded := []*EvsHistoryVersion{}
	for i, version := range self.rest {
		if judge.isCounted(version) || len(folded) == vaultFileFoldMaxCount {
			return self.rest[:i], folded, false
		}
		if !version.Ignored && judge.isFolded(version.SignerSidecarId) {
			folded = append(folded, version)
		}
		if version.AuthVersion != 0 && version.AuthVersion < judge.since {
			return self.rest[:i+1], folded, true
		}
	}
	return self.rest, folded, false
}

// Takes note of a version that doesn't count.
func (self *vaultFileWalk) passOver(version *EvsHistoryVersion, judge *vaultFileJudge) {
	self.passedOver = append(self.passedOver, version.Version)
	if !version.Ignored && !slices.ContainsFunc(self.writers, func(writer *EvsHistoryVersion) bool { return writer.SignerSidecarId == version.SignerSidecarId }) {
		self.writers, self.isFolded = append(self.writers, version), append(self.isFolded, judge.isFolded(version.SignerSidecarId))
	}
}

func (self *vaultFileJudge) isFolded(sidecarId Id) bool {
	return self.folds != nil && self.folds(sidecarId)
}

// Whether each writer passed over is still judged as it was.
func (self *vaultFileWalk) stands(judge *vaultFileJudge) bool {
	for i, writer := range self.writers {
		if judge.counts(writer.SignerSidecarId) || judge.isFolded(writer.SignerSidecarId) != self.isFolded[i] {
			return false
		}
	}
	return true
}

// Whether the walk ended at its bound: a version that counts may stand below what it reached.
func (self *vaultFileWalk) isUnfinished() bool {
	return self.taken == nil && !self.isEnd
}

// A copy of the walk held of key's file, nil where there is none that goes for newest under judge: another version is
// the newest, or a writer passed over counts now.
func (self *vaultFileWalks) held(key vaultFileKey, newest *EvsHistoryVersion, judge *vaultFileJudge) *vaultFileWalk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.walks[key]
	if held == nil {
		return nil
	}
	isLost := held.taken == nil && !held.isEnd && len(held.rest) == 0 && !held.last.More()
	// a device admitted before the walk's end counts now, a suspended one for one, and may have written below it
	isLost = isLost || held.isEnd && judge.since < held.since
	if isLost || held.newest.Version != newest.Version || held.newest.PushId != newest.PushId || !held.stands(judge) {
		delete(self.walks, key)
		return nil
	}
	walk := *held
	walk.passedOver, walk.writers, walk.isFolded = slices.Clip(walk.passedOver), slices.Clip(walk.writers), slices.Clip(walk.isFolded)
	if taken := walk.taken; taken != nil && !judge.counts(taken.SignerSidecarId) {
		// its writer was removed since: the walk goes on from it
		walk.taken, walk.rest = nil, append([]*EvsHistoryVersion{taken}, walk.rest...)
	}
	return &walk
}

// Keeps walk of key's file, unless another read of the same version came further.
func (self *vaultFileWalks) keep(key vaultFileKey, walk *vaultFileWalk) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.walks[key]
	if held != nil && held.newest.PushId == walk.newest.PushId && len(walk.passedOver) < len(held.passedOver) {
		return
	}
	if held == nil && vaultFileWalkMaxCount <= len(self.walks) {
		for other := range self.walks {
			delete(self.walks, other)
			break
		}
	}
	self.walks[key] = walk
}
