//go:build !ios_extension && !sidecar_http

// A path's versions past a fork, however many there are, for a move that writes each of them again
// (storage_migrate_replay.go): the path's history is walked a page at a time down to the fork, and of each version
// only its number and whether it removed the path stay, numbers that follow one another as one run. So a writer that
// wrote a path over a million times leaves one run, and costs the move the versions it asked it to carry.

package sidecar

import (
	"context"
	"iter"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Versions of one path that follow one another by number, or a removal.
type storageMigrateRun struct {
	newest    uint64
	count     uint64
	isRemoval bool
}

// One path's versions past a ref version.
type storageMigrateVersions struct {
	// newest first
	runs  []storageMigrateRun
	count int
	// versions a reader ignores, whose content evs no longer serves, or that made a directory of the path: none of the
	// runs hold them
	passedOverCount int
	// how many of the runs' versions are newer than the oldest one passed over
	passedOverAt int
	// the version standing at the fork, 0 for none
	atFork uint64
	// the walk came to the fork or to the path's first version, so none is missing
	isWhole bool
}

// Walks path's versions committed past since. ErrEvsPathAbsent where the path never stood.
func storageMigrateVersionsPast(ctx context.Context, repo *EvsRepo, refName []byte, path string, since uint64) (*storageMigrateVersions, error) {
	past := &storageMigrateVersions{}
	for args := (&EvsReadArgs{RefName: refName, Path: path}); ; {
		history, err := repo.History(ctx, args)
		if err != nil {
			return nil, err
		}
		for _, version := range history.Versions {
			if version.CommitVersion <= since {
				if !version.Removed {
					past.atFork = version.Version
				}
				past.isWhole = true
				return past, nil
			}
			if version.kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY || version.Ignored || version.State == "collected" || version.State == EvsVersionStateDropped || version.State == EvsVersionStateLost {
				past.passedOverCount += 1
				past.passedOverAt = past.count
				continue
			}
			past.add(version.Version, version.Removed)
		}
		if !history.More() {
			past.isWhole = history.Whole
			return past, nil
		}
		args.After = history
	}
}

// Whether its first count versions past the fork are all there, with none passed over among or before them.
func (self *storageMigrateVersions) startsWhole(count int) bool {
	return self.isWhole && (self.passedOverCount == 0 || count <= self.count-self.passedOverAt)
}

// Notes the next older version.
func (self *storageMigrateVersions) add(version uint64, isRemoval bool) {
	self.count += 1
	if len(self.runs) != 0 && !isRemoval {
		if run := &self.runs[len(self.runs)-1]; !run.isRemoval && version+run.count == run.newest {
			run.count += 1
			return
		}
	}
	self.runs = append(self.runs, storageMigrateRun{newest: version, count: 1, isRemoval: isRemoval})
}

// Each version by its number and whether it removed the path, oldest first.
func (self *storageMigrateVersions) oldestFirst() iter.Seq2[uint64, bool] {
	return func(yield func(version uint64, isRemoval bool) bool) {
		for _, run := range slices.Backward(self.runs) {
			for older := run.count; 0 < older; older -= 1 {
				if !yield(run.newest-older+1, run.isRemoval) {
					return
				}
			}
		}
	}
}

// The newest version, which must be one of the runs'.
func (self *storageMigrateVersions) newest() (version uint64, isRemoval bool) {
	return self.runs[0].newest, self.runs[0].isRemoval
}

// Who signed the path's first version, with every life walked, a page at a time, and whether none was missing.
func storageMergeFirstSigner(ctx context.Context, repo *EvsRepo, path string) (signerId Id, isWhole bool, err error) {
	for args := (&EvsReadArgs{Path: path}); ; {
		history, err := repo.History(ctx, args)
		if err != nil {
			return Id{}, false, err
		}
		if count := len(history.Versions); 0 < count {
			signerId = history.Versions[count-1].SignerSidecarId
		}
		if !history.More() {
			return signerId, history.Whole, nil
		}
		args.After = history
	}
}
