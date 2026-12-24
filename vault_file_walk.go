//go:build !ios_extension && !sidecar_http

// The versions of one file of a member's vault, walked past those that don't count: a removed device's, an enclave's or a
// tagged sidecar's (DESIGN §16.7; owner decision 1125). A removed device may have written any number of them, since each
// run adds a version of the notes, so nothing ends the walk but these:
//
//	counts   a version whose writer counts now
//	start    the path's first version, below which none stands
//	pin      a version signed at an authorization pin before every device that counts now was admitted: no later pin
//	         stands below it on the ref (§11.8's fence), so none of those devices wrote there
//	bound    maxCount versions a read. The walk is then not at its end, which is no answer about the file, and the next
//	         read goes on from there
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
}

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
		version := walk.rest[0]
		walk.rest = walk.rest[1:]
		walkedCount += 1
		if !version.Ignored && judge.counts(version.SignerSidecarId) {
			walk.taken = version
			break
		}
		walk.passOver(version)
		walk.endBelow(version, judge)
	}
	return walk, nil
}

// Ends the walk below version where no device that counts was admitted when it was signed.
func (self *vaultFileWalk) endBelow(version *EvsHistoryVersion, judge *vaultFileJudge) {
	if version.AuthVersion != 0 && version.AuthVersion < judge.since {
		self.isEnd, self.since = true, judge.since
	}
}

// Takes note of a version that doesn't count.
func (self *vaultFileWalk) passOver(version *EvsHistoryVersion) {
	self.passedOver = append(self.passedOver, version.Version)
	if !version.Ignored && !slices.ContainsFunc(self.writers, func(writer *EvsHistoryVersion) bool { return writer.SignerSidecarId == version.SignerSidecarId }) {
		self.writers = append(self.writers, version)
	}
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
	if isLost || held.newest.Version != newest.Version || held.newest.PushId != newest.PushId ||
		slices.ContainsFunc(held.writers, func(writer *EvsHistoryVersion) bool { return judge.counts(writer.SignerSidecarId) }) {
		delete(self.walks, key)
		return nil
	}
	walk := *held
	walk.passedOver, walk.writers = slices.Clip(walk.passedOver), slices.Clip(walk.writers)
	if taken := walk.taken; taken != nil && !judge.counts(taken.SignerSidecarId) {
		// its writer was removed since: the walk goes on below it
		walk.passOver(taken)
		walk.taken = nil
		walk.endBelow(taken, judge)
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
