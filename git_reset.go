//go:build !ios_extension && !sidecar_http

// git reset and restore (DESIGN-COMPUTE §13.5's restore and reset rows; R-GIT-3; GIT-M13-05), as stock git does them:
//
//	reset      the branch HEAD names (or a detached HEAD) moved to a revision, HEAD where none is given: --soft
//	           alone; --mixed, the default, the index too, an entry the revision holds alike keeping its stat values,
//	           then `Unstaged changes after reset:` and each path's status letter where any remain; --hard the index
//	           and the worktree, files the index tracked that the revision lacks removed and untracked files left,
//	           then `HEAD is now at abbrev subject`. --hard says first that it loses only work not yet pushed, since
//	           a worktree is a temporary workspace and what is pushed stays in EVS (§13.5)
//	restore    each path's file written back from the index, one that holds its entry already left as it is; with
//	           --staged each path's index entry taken from HEAD, the worktree left; a path neither holds is refused as
//	           git refuses it
//	checkout   checkout -- <path> is restore <path>; checkout <path>, a name no branch takes, is too, and says as git
//	           does how many files it wrote back
//
// A merge waiting on its commit (GIT-M13-06) ends with any reset but --soft, which git refuses then: its files go, and
// --hard removes the kept versions of its binary conflicts that still hold what it wrote. A path outside the sparse
// prefix is the index's alone and never written. A GitRepository is one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// How far reset goes.
type GitResetMode int

const (
	GitResetMixed GitResetMode = iota
	GitResetSoft
	GitResetHard
)

// A soft reset while a merge waits on its commit, which git refuses.
var ErrGitResetSoftMerging = errors.New("git: Cannot do a soft reset in the middle of a merge.")

// What --hard says before it runs: it loses only work not yet pushed.
const GitResetHardWarning = "warning: reset --hard discards every change not committed and pushed: this worktree is a temporary workspace, so only work not yet pushed to EVS is lost"

// What reset did.
type GitResetResult struct {
	Oid     EvsGitOid
	Subject string
	// --mixed's paths that still differ in the worktree, as `M\tpath` lines name them.
	Unstaged []*GitStatusFile
}

// Resets to rev (HEAD where empty) as mode says: see the file header.
func (self *GitRepository) Reset(ctx context.Context, mode GitResetMode, rev string) (*GitResetResult, error) {
	if rev == "" {
		rev = GitHeadRef
	}
	merging := gitMergeInProgress(self.fileSystem)
	if merging && mode == GitResetSoft {
		return nil, ErrGitResetSoftMerging
	}
	target, err := self.ResolveRev(ctx, rev)
	if err != nil {
		return nil, err
	}
	view, err := self.objects.ReadCommit(ctx, target)
	if err != nil {
		return nil, err
	}
	result := &GitResetResult{Oid: target}
	if view.Commit != nil {
		result.Subject = gitSubject(view.Commit.Message)
	}
	head, err := self.refs.Head()
	if err != nil {
		return nil, err
	}
	tip, err := self.refs.ResolveHead()
	if err != nil {
		return nil, err
	}
	if mode != GitResetSoft {
		lock, err := self.worktree.LockIndex()
		if err != nil {
			return nil, err
		}
		defer lock.Abandon()
		held, err := self.worktree.ReadIndex()
		if err != nil {
			return nil, err
		}
		var next *GitIndex
		if mode == GitResetHard {
			checkout, err := self.worktree.Checkout(ctx, &GitCheckoutArgs{Tree: view.TreeOid, SparsePrefix: self.state.Sparse}, held)
			if err != nil {
				return nil, err
			}
			next = checkout.Index
		} else if next, err = self.indexOfTree(ctx, view.TreeOid, held); err != nil {
			return nil, err
		}
		if err := lock.Commit(next); err != nil {
			return nil, err
		}
	}
	if head.Symbolic != "" {
		if err := self.refs.Update(head.Symbolic, target, tip); err != nil {
			return nil, err
		}
	} else if err := self.refs.SetHead(&GitHead{Oid: &target}); err != nil {
		return nil, err
	}
	if merging {
		if mode == GitResetHard {
			state, err := self.readMergeState()
			if err != nil {
				return nil, err
			}
			self.removeKept(state)
		}
		if err := self.clearMergeState(); err != nil {
			return nil, err
		}
	}
	if mode == GitResetMixed {
		index, err := self.worktree.ReadIndex()
		if err != nil {
			return nil, err
		}
		worktreeSides, err := self.diffWorktreeSides(ctx, index)
		if err != nil {
			return nil, err
		}
		for _, pair := range gitDiffPairs(self.diffIndexSides(index), worktreeSides, nil, 0) {
			result.Unstaged = append(result.Unstaged, &GitStatusFile{Path: pair.sortPath(), Worktree: string(pair.Status)})
		}
	}
	return result, nil
}

// The index a tree makes, each entry held alike keeping its stat values and its unwritten mark, every other marked
// unwritten where the sparse prefix leaves it out, else with no stat, so status hashes it.
func (self *GitRepository) indexOfTree(ctx context.Context, tree EvsGitOid, held *GitIndex) (*GitIndex, error) {
	files, err := self.worktree.treeFiles(ctx, tree)
	if err != nil {
		return nil, err
	}
	next := &GitIndex{Entries: []*GitIndexEntry{}}
	for _, file := range files {
		if entry := held.Entry(file.path, 0); entry != nil && entry.Oid == file.oid && entry.Mode == file.mode {
			next.Entries = append(next.Entries, entry)
			continue
		}
		next.Entries = append(next.Entries, &GitIndexEntry{Path: file.path, Mode: file.mode, Oid: file.oid, Unwritten: self.outsideSparse(file.path)})
	}
	return next, nil
}

// The lines reset prints after it runs.
func (self *GitResetResult) Lines(mode GitResetMode, store *GitObjectStore, settings *GitSettings) []string {
	switch mode {
	case GitResetHard:
		oid := self.Oid
		return []string{"HEAD is now at " + gitDiffAbbrev(store, &oid, settings) + " " + self.Subject}
	case GitResetMixed:
		if len(self.Unstaged) == 0 {
			return []string{}
		}
		lines := []string{"Unstaged changes after reset:"}
		for _, file := range self.Unstaged {
			lines = append(lines, file.Worktree+"\t"+gitQuotePath(file.Path))
		}
		return lines
	}
	return []string{}
}

// Restores paths: their files from the index, or with staged their index entries from HEAD (see the file header).
// Answers how many files it wrote back, as checkout counts them: a file that holds its index entry already is left as
// it is and not counted.
func (self *GitRepository) Restore(ctx context.Context, paths []string, staged bool) (int, error) {
	lock, err := self.worktree.LockIndex()
	if err != nil {
		return 0, err
	}
	defer lock.Abandon()
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return 0, err
	}
	headSides := map[string]*gitDiffSide{}
	if tip, err := self.refs.ResolveHead(); err != nil {
		return 0, err
	} else if tip != nil {
		tree, err := self.treeOfCommit(ctx, *tip)
		if err != nil {
			return 0, err
		}
		if headSides, err = self.diffTreeSides(ctx, tree); err != nil {
			return 0, err
		}
	}
	indexTime, err := self.indexTime()
	if err != nil {
		return 0, err
	}
	written := 0
	for _, spec := range paths {
		cleaned, err := gitCleanPathspec(spec)
		if err != nil {
			return 0, err
		}
		under := func(path string) bool {
			return cleaned == "" || path == cleaned || strings.HasPrefix(path, cleaned+"/")
		}
		matched := false
		if staged {
			for path, side := range headSides {
				if !under(path) {
					continue
				}
				matched = true
				held := index.Entry(path, 0)
				if held != nil && held.Oid == side.oid && held.Mode == side.mode {
					continue
				}
				if err := index.Set(&GitIndexEntry{Path: path, Mode: side.mode, Oid: side.oid, Unwritten: self.outsideSparse(path)}); err != nil {
					return 0, err
				}
			}
			for _, entry := range append([]*GitIndexEntry{}, index.Entries...) {
				if under(entry.Path) && headSides[entry.Path] == nil {
					matched = true
					index.Remove(entry.Path)
				}
			}
		} else {
			for at, entry := range index.Entries {
				if !under(entry.Path) || entry.Stage != 0 {
					continue
				}
				matched = true
				if entry.Unwritten || entry.Mode == EvsGitModeGitlink {
					continue
				}
				state, err := self.worktree.EntryState(ctx, entry, indexTime)
				if err != nil {
					return 0, err
				}
				if state == GitEntryUnchanged {
					continue
				}
				rewritten := (*GitIndexEntry)(nil)
				file := gitTreeFile{path: entry.Path, mode: entry.Mode, oid: entry.Oid}
				if entry.Mode == EvsGitModeSymlink {
					_, content, err := self.objects.ReadGitObject(ctx, entry.Oid)
					if err != nil {
						return 0, err
					}
					if rewritten, err = self.worktree.writeLink(file, string(content), self.worktree.habits.Symlinks); err != nil {
						return 0, err
					}
				} else {
					if err := self.objects.FetchPromised(ctx, []EvsGitOid{entry.Oid}); err != nil {
						return 0, err
					}
					if rewritten, err = self.worktree.writeFile(ctx, file); err != nil {
						return 0, err
					}
				}
				index.Entries[at] = rewritten
				written += 1
			}
		}
		if !matched {
			return 0, fmt.Errorf("%w: %s", ErrGitPathspecUnmatched, gitQuotedName(spec))
		}
	}
	if err := lock.Commit(index); err != nil {
		return 0, err
	}
	return written, nil
}
