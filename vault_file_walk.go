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
// What a read walked is kept in memory, by file: a read of a file nobody changed asks evs for its newest version alone,
// and a read over newer versions walks those and goes on with the kept walk where that one began, so a writer that
// doesn't count and goes on writing holds no read back.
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
	// most vaultFileFoldMaxCount at a time; join adds an older fold to a newer one. All nil where none do
	folds func(sidecarId Id) bool
	fold  func(ctx context.Context, held any, versions []*EvsHistoryVersion) (any, error)
	join  func(newer any, older any) any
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
	// the walk kept from an older newest version, which this one hasn't reached yet, nil for none and once it is answered
	under *vaultFileWalk
	// the kept walk didn't go for this read's judge, so this one replaces it, however short
	isAgain bool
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
	walk := &vaultFileWalk{newest: history.Versions[0], rest: history.Versions, last: history, under: self.held(key)}
	walk.takeOver(judge)
	walk.head = history.HeadVersion
	defer func() {
		if !walk.isUnfinished() {
			walk.under = nil
		}
		self.keep(key, walk)
	}()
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
			walk.takeOver(judge)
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
		} else {
			walk.takeOver(judge)
		}
		walkedCount += len(passedOver)
		if walk.taken == nil && !walk.isEnd && len(walk.rest) != 0 && judge.isCounted(walk.rest[0]) {
			walk.taken, walk.rest = walk.rest[0], walk.rest[1:]
		}
	}
	return walk, nil
}

// Goes on with the walk kept below this one, where the next version to judge is the one that walk began at: what it
// passed over, and where it stands, are this walk's then. One that doesn't go for judge any more is let go, and its
// versions are walked again: a writer it passed over counts now, or its end isn't one.
func (self *vaultFileWalk) takeOver(judge *vaultFileJudge) {
	under := self.under
	if len(self.rest) == 0 || !self.isAtUnder(self.rest[0]) {
		return
	}
	self.under = nil
	isLost := under.taken == nil && !under.isEnd && len(under.rest) == 0 && !under.last.More()
	// a device admitted before the walk's end counts now, a suspended one for one, and may have written below it
	isLost = isLost || under.isEnd && judge.since < under.since
	if isLost || !under.stands(judge) {
		self.isAgain = true
		return
	}
	self.passedOver = slices.Concat(self.passedOver, under.passedOver)
	for i, writer := range under.writers {
		self.addWriter(writer, under.isFolded[i])
	}
	if self.folded == nil {
		self.folded = under.folded
	} else if under.folded != nil {
		self.folded = judge.join(self.folded, under.folded)
	}
	self.rest, self.last, self.taken, self.isEnd, self.since, self.under = under.rest, under.last, under.taken, under.isEnd, under.since, under.under
	if taken := self.taken; taken != nil && !judge.counts(taken.SignerSidecarId) {
		// its writer was removed since: the walk goes on from it
		self.taken, self.rest = nil, slices.Concat([]*EvsHistoryVersion{taken}, self.rest)
	}
}

// Whether the walk kept below this one began at version.
func (self *vaultFileWalk) isAtUnder(version *EvsHistoryVersion) bool {
	return self.under != nil && version.Version == self.under.newest.Version && version.PushId == self.under.newest.PushId
}

// Whether a version counts: not ignored, and signed by a device that counts.
func (self *vaultFileJudge) isCounted(version *EvsHistoryVersion) bool {
	return !version.Ignored && self.counts(version.SignerSidecarId)
}

// Whether what a writer's passed over versions say still adds in.
func (self *vaultFileJudge) isFolded(sidecarId Id) bool {
	return self.folds != nil && self.folds(sidecarId)
}

// The next versions of rest that don't count, down to where the walk below this one began, those of them to fold in one
// call, and whether nothing below counts.
func (self *vaultFileWalk) nextPassedOver(judge *vaultFileJudge) ([]*EvsHistoryVersion, []*EvsHistoryVersion, bool) {
	folded := []*EvsHistoryVersion{}
	for i, version := range self.rest {
		if judge.isCounted(version) || len(folded) == vaultFileFoldMaxCount || self.isAtUnder(version) {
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
	if !version.Ignored {
		self.addWriter(version, judge.isFolded(version.SignerSidecarId))
	}
}

// Notes a version as its writer's newest where none of that writer's is noted.
func (self *vaultFileWalk) addWriter(version *EvsHistoryVersion, isFolded bool) {
	if !slices.ContainsFunc(self.writers, func(writer *EvsHistoryVersion) bool { return writer.SignerSidecarId == version.SignerSidecarId }) {
		self.writers, self.isFolded = append(self.writers, version), append(self.isFolded, isFolded)
	}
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

// The walk kept of key's file, nil for none.
func (self *vaultFileWalks) held(key vaultFileKey) *vaultFileWalk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.walks[key]
}

// Keeps walk of key's file, unless another read of the same version came further.
func (self *vaultFileWalks) keep(key vaultFileKey, walk *vaultFileWalk) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.walks[key]
	if held != nil && !walk.isAgain && held.newest.PushId == walk.newest.PushId && len(walk.passedOver) < len(held.passedOver) {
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
