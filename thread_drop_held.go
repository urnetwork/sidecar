//go:build !ios_extension && !sidecar_http

// What an archive leaves with its repository (DESIGN-COMPUTE §36.13). A Drop archives all that the work needs, down to the
// repository's first commit, so that Restore needs nothing of the repository. Most repositories hold more than one archive
// takes. There the archive holds what no other ref of the repository does, the commits found nowhere else and the
// changes, and names each object where it meets what the others hold. Restore looks for those first, and writes nothing
// where one is gone.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
)

// Stands for an object that the repository's other refs hold.
var errThreadDropHeld = errors.New("the repository holds this object")

// More work than one archive takes, or a file larger than one holds, which Drop never removes.
type threadDropTooLarge struct {
	limit int64
	file  int64
}

// err, or where it says that the work or one file of it is past its limit, the refusal that a person reads.
func threadDropRefused(err error, settings *ThreadSettings) error {
	if errors.Is(err, ErrGitWorkspaceFull) || errors.Is(err, ErrGitFileTooLarge) {
		return &threadDropTooLarge{limit: settings.ArchiveByteCount, file: settings.Scan.Git.FileByteCount}
	}
	return err
}

// The limits, and what the person can do instead.
func (self *threadDropTooLarge) Error() string {
	return fmt.Sprintf("this is more work than an archive takes, %d MB at most and %d MB a file: remove it with Git, and this thread closes",
		self.limit/(1024*1024), self.file/(1024*1024))
}

// The error that a full git workspace gives.
func (self *threadDropTooLarge) Unwrap() error { return ErrGitWorkspaceFull }

// Reads what the work needs into the archive, within limit bytes of its encoded form. others are the commits the
// repository's other refs name.
func (self *threadDropSnapshot) gather(ctx context.Context, repo *GitRepository, scan *threadScan, others []EvsGitOid, limit int64) error {
	// contents grow by a third as the archive writes them
	limit = limit / 3 * 2
	err := self.collect(ctx, repo, limit)
	if !errors.Is(err, ErrGitWorkspaceFull) {
		return err
	}
	if len(others) != 0 {
		if err = self.collectBeside(ctx, repo, scan, others, limit); !errors.Is(err, ErrGitWorkspaceFull) {
			return err
		}
	}
	if self.Loss.Branch != "" && (self.What == ThreadWhatWorktree || self.What == ThreadWhatUncommitted) {
		// the branch outlives its worktree and its changes
		return self.collectBeside(ctx, repo, scan, append(slices.Clone(others), self.Refs["refs/archive/branch"]), limit)
	}
	return err
}

// Reads what others do not hold, and names in Held each object where the two meet.
func (self *threadDropSnapshot) collectBeside(ctx context.Context, repo *GitRepository, scan *threadScan, others []EvsGitOid, limit int64) error {
	tips := []EvsGitOid{}
	for name, oid := range self.Refs {
		if name != "refs/archive/staged" && name != "refs/archive/working" {
			// those two are this archive's own, on the branch's commit
			tips = append(tips, oid)
		}
	}
	unique, _, err := scan.revList(tips, others)
	if err != nil {
		return err
	}
	own := map[EvsGitOid]bool{}
	for _, oid := range unique {
		own[oid] = true
	}
	// each object of the commits where the two meet
	standing := map[EvsGitOid]bool{}
	stand := func(oid EvsGitOid) error {
		if own[oid] || standing[oid] {
			return nil
		}
		standing[oid] = true
		commit, err := scan.commit(oid)
		if err != nil {
			return err
		}
		for trees := []EvsGitOid{commit.tree}; 0 < len(trees); {
			tree := trees[len(trees)-1]
			trees = trees[:len(trees)-1]
			if standing[tree] {
				continue
			}
			standing[tree] = true
			entries, err := repo.objects.ReadTree(ctx, tree)
			if err != nil {
				return err
			}
			for _, entry := range entries {
				if entry.CanonMode == EvsGitModeDirectory {
					trees = append(trees, entry.Oid)
				} else {
					standing[entry.Oid] = true
				}
			}
		}
		return nil
	}
	for _, tip := range tips {
		if err := stand(tip); err != nil {
			return err
		}
	}
	for _, oid := range unique {
		commit, err := scan.commit(oid)
		if err != nil {
			return err
		}
		for _, parent := range commit.parents {
			if err := stand(parent); err != nil {
				return err
			}
		}
	}
	self.Objects = map[string]threadDropObject{}
	held := map[EvsGitOid]bool{}
	if err := self.walkObjects(func(oid EvsGitOid) (threadDropObject, error) {
		if standing[oid] {
			held[oid] = true
			return threadDropObject{}, errThreadDropHeld
		}
		return self.take(ctx, repo, oid, &limit)
	}); err != nil {
		return err
	}
	self.Held = make([]EvsGitOid, 0, len(held))
	for oid := range held {
		self.Held = append(self.Held, oid)
	}
	slices.SortFunc(self.Held, func(a, b EvsGitOid) int { return bytes.Compare(a[:], b[:]) })
	return nil
}

// Refuses a restoration where the repository no longer has what the archive left with it.
func (self *threadDropSnapshot) stillHeld(ctx context.Context, settings *ThreadScanSettings) error {
	if len(self.Held) == 0 {
		return nil
	}
	view, err := openThreadGitFileSystem(self.Loss.Repository, settings)
	if err != nil {
		return err
	}
	defer view.Close()
	objects := newGitObjectStore(view, settings.Git)
	for _, oid := range self.Held {
		_, _, content, err := objects.OpenGitObject(ctx, oid)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			return threadRestoreTakenBy("%s no longer has the commits this work was made on. Fetch them, then restore this", self.Loss.Repository)
		}
		if err != nil {
			return err
		}
		content.Close()
	}
	return nil
}

// The contents of a saved file, from the archive or from the repository that holds them.
func (self *threadDropSnapshot) blob(ctx context.Context, objects *GitObjectStore, oid EvsGitOid) ([]byte, error) {
	obj, ok := self.Objects[oid.String()]
	if !ok {
		if len(self.Held) == 0 {
			return nil, ErrThreadVaultUnavailable
		}
		kind, data, err := objects.ReadGitObject(ctx, oid)
		if err != nil {
			return nil, err
		}
		obj = threadDropObject{Kind: kind, Data: data}
	}
	if obj.Kind != evsGitBlobKind {
		return nil, ErrThreadVaultUnavailable
	}
	return obj.Data, nil
}
