//go:build !ios_extension && !sidecar_http

// git branch, switch and checkout (DESIGN-COMPUTE §13.5's branch, switch, checkout and restore row; R-GIT-3;
// GIT-M13-05), as stock git does them:
//
//	branch    no name lists the local branches, `* ` before HEAD's, a detached HEAD first as `(HEAD detached at
//	          abbrev)`; a name creates one at HEAD or the start given, refused where one stands; -d deletes one that
//	          HEAD (or its upstream) holds whole, -D any but HEAD's, answering `Deleted branch x (was abbrev).`
//	switch    to a branch, made first from origin/<name> where only the remote-tracking ref stands (its upstream
//	          set, as git's guess sets it), or with -c a new one at HEAD or the start given; checkout <branch> is the
//	          same
//	carry     a two-way switch, as git's: a path HEAD's tree and the target's hold alike keeps what the index and
//	          the worktree hold, local changes included, and so does one whose index entry already holds the target's
//	          side or whose deletion is staged where the target lacks it; a path whose index entry holds HEAD's side
//	          takes the target's, refused where its file differs from the index; one staged otherwise than both
//	          sides, or deleted where the target holds it, is refused; a new path is refused where an untracked file
//	          stands in its way, and a staged deletion where an untracked file stands at it. Each refusal names its
//	          paths in git's blocks (`Your local changes to the following files would be overwritten by checkout`,
//	          `The following untracked working tree files would be overwritten by checkout` or `... removed by
//	          checkout`), and nothing is written; a path outside the sparse prefix is the index's alone, never written
//	paths     checkout -- <path> writes the index's entry of each path back to the worktree, as restore does
//
// A two-way switch over a folding collision writes the target's file where its folded name is free and leaves it
// unwritten otherwise; GitWorktree.Checkout's full collision handling is not run here (incomplete). A GitRepository is
// one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

var (
	// A branch that stands already where one is to be made.
	ErrGitBranchExists = errors.New("git: a branch of that name already exists")
	// A branch that does not stand.
	ErrGitBranchMissing = errors.New("git: invalid reference")
	// -d of a branch HEAD does not hold whole.
	ErrGitBranchNotMerged = errors.New("git: the branch is not fully merged")
	// -d of HEAD's own branch.
	ErrGitBranchCurrent = errors.New("git: cannot delete the branch HEAD is on")
	// A switch while a merge waits on its commit, which git's switch refuses.
	ErrGitSwitchMerging = errors.New("git: cannot switch branch while merging")
)

// The refusal of a branch that stands already, in git's words.
func gitBranchTaken(name string) error {
	return refusalSaying(ErrGitBranchExists, "a branch named "+gitQuotedName(name)+" already exists")
}

// One branch as branch lists it.
type GitBranchEntry struct {
	Name    string
	Oid     EvsGitOid
	Current bool
}

// Every local branch, in name order.
func (self *GitRepository) BranchList() ([]*GitBranchEntry, error) {
	head, err := self.refs.Head()
	if err != nil {
		return nil, err
	}
	refs, err := self.refs.List(GitBranchPrefix)
	if err != nil {
		return nil, err
	}
	branches := []*GitBranchEntry{}
	for _, ref := range refs {
		branches = append(branches, &GitBranchEntry{Name: strings.TrimPrefix(ref.Name, GitBranchPrefix), Oid: ref.Oid, Current: ref.Name == head.Symbolic})
	}
	slices.SortFunc(branches, func(a *GitBranchEntry, b *GitBranchEntry) int { return strings.Compare(a.Name, b.Name) })
	return branches, nil
}

// branch's list lines.
func (self *GitRepository) BranchLines() ([]string, error) {
	head, err := self.refs.Head()
	if err != nil {
		return nil, err
	}
	branches, err := self.BranchList()
	if err != nil {
		return nil, err
	}
	lines := []string{}
	if head.Oid != nil {
		lines = append(lines, "* (HEAD detached at "+gitDiffAbbrev(self.objects, head.Oid, self.settings)+")")
	}
	for _, branch := range branches {
		prefix := "  "
		if branch.Current {
			prefix = "* "
		}
		lines = append(lines, prefix+branch.Name)
	}
	return lines, nil
}

// Makes a branch at start (HEAD where empty).
func (self *GitRepository) BranchCreate(ctx context.Context, name string, start string) error {
	if err := GitCheckRefName(GitBranchPrefix + name); err != nil {
		return err
	}
	if held, err := self.refs.Read(GitBranchPrefix + name); err != nil {
		return err
	} else if held != nil {
		return gitBranchTaken(name)
	}
	if start == "" {
		start = GitHeadRef
	}
	oid, err := self.ResolveRev(ctx, start)
	if err != nil {
		return err
	}
	return self.refs.Update(GitBranchPrefix+name, oid, nil)
}

// Deletes a branch, -D's force set: answers what it pointed at.
func (self *GitRepository) BranchDelete(ctx context.Context, name string, force bool) (EvsGitOid, error) {
	head, err := self.refs.Head()
	if err != nil {
		return EvsGitOid{}, err
	}
	if head.Symbolic == GitBranchPrefix+name {
		return EvsGitOid{}, fmt.Errorf("%w: '%s'", ErrGitBranchCurrent, name)
	}
	if err := self.checkBranchElsewhere(name); err != nil {
		return EvsGitOid{}, err
	}
	oid, err := self.refs.Read(GitBranchPrefix + name)
	if err != nil {
		return EvsGitOid{}, err
	}
	if oid == nil {
		return EvsGitOid{}, fmt.Errorf("%w: branch '%s' not found", ErrGitBranchMissing, name)
	}
	if !force {
		holders := []EvsGitOid{}
		if tip, err := self.refs.ResolveHead(); err != nil {
			return EvsGitOid{}, err
		} else if tip != nil {
			holders = append(holders, *tip)
		}
		for _, upstream := range self.state.Branches {
			if upstream.Name != name {
				continue
			}
			if remote, found := strings.CutPrefix(upstream.Merge, GitBranchPrefix); found {
				if tracked, err := self.refs.Read(GitRemotePrefix + remote); err == nil && tracked != nil {
					holders = append(holders, *tracked)
				}
			}
		}
		merged, err := newGitPushSource(self.objects).reachedBy(ctx, *oid, holders)
		if err != nil {
			return EvsGitOid{}, err
		}
		if !merged {
			return EvsGitOid{}, fmt.Errorf("%w: '%s'", ErrGitBranchNotMerged, name)
		}
	}
	if err := self.refs.Delete(GitBranchPrefix+name, oid); err != nil {
		return EvsGitOid{}, err
	}
	if err := self.SetUpstream(name, ""); err != nil {
		return EvsGitOid{}, err
	}
	return *oid, nil
}

// The paths a two-way switch refuses, as git names them.
type GitCheckoutConflictError struct {
	// Tracked paths staged otherwise than both sides, or deleted where the target holds one, which the switch would
	// overwrite; tracked files whose worktree content differs from what the index holds, which it would lose;
	// untracked files it would overwrite; and untracked files at a path whose deletion is staged and that the target
	// lacks, which it would remove. Each group is its own block, in this order, as git prints its rejections.
	Overwritten []string
	Changed     []string
	Untracked   []string
	Removed     []string
}

// The refusal's blocks as git prints them, each with its advice, then `Aborting`.
func (self *GitCheckoutConflictError) Error() string {
	lines := []string{}
	block := func(paths []string, head string, advice string) {
		if len(paths) == 0 {
			return
		}
		lines = append(lines, head)
		for _, path := range paths {
			lines = append(lines, "\t"+path)
		}
		lines = append(lines, advice)
	}
	local := "error: Your local changes to the following files would be overwritten by checkout:"
	commit := "Please commit your changes or stash them before you switch branches."
	block(self.Overwritten, local, commit)
	block(self.Changed, local, commit)
	move := "Please move or remove them before you switch branches."
	block(self.Untracked, "error: The following untracked working tree files would be overwritten by checkout:", move)
	block(self.Removed, "error: The following untracked working tree files would be removed by checkout:", move)
	return strings.Join(append(lines, "Aborting"), "\n")
}

// What a switch did, as git reports it.
type GitSwitchResult struct {
	Branch string
	// The branch was made by the switch, and from which remote-tracking ref, "" for none.
	Created  bool
	Tracking string
	// The paths whose local changes it carried, as `M\tpath` lines name them.
	Carried []*GitStatusFile
}

// Switches to branch (see the file header), making it first with create (-c) at start (HEAD where empty).
func (self *GitRepository) Switch(ctx context.Context, branch string, create bool, start string) (*GitSwitchResult, error) {
	if err := GitCheckRefName(GitBranchPrefix + branch); err != nil {
		return nil, err
	}
	if gitMergeInProgress(self.fileSystem) {
		// a merge waits on its commit: switching away would leave MERGE_HEAD naming another branch's merge
		return nil, ErrGitSwitchMerging
	}
	result := &GitSwitchResult{Branch: branch}
	held, err := self.refs.Read(GitBranchPrefix + branch)
	if err != nil {
		return nil, err
	}
	var target EvsGitOid
	switch {
	case create:
		if held != nil {
			return nil, gitBranchTaken(branch)
		}
		if start == "" {
			start = GitHeadRef
		}
		if target, err = self.ResolveRev(ctx, start); err != nil {
			return nil, err
		}
		result.Created = true
	case held != nil:
		target = *held
	default:
		tracked, err := self.refs.Read(GitRemotePrefix + branch)
		if err != nil {
			return nil, err
		}
		if tracked == nil {
			return nil, fmt.Errorf("%w: %s", ErrGitBranchMissing, branch)
		}
		target, result.Created, result.Tracking = *tracked, true, GitRemoteName+"/"+branch
	}
	if err := self.checkBranchElsewhere(branch); err != nil {
		return nil, err
	}
	if err := self.checkoutTwoWay(ctx, &target, result); err != nil {
		return nil, err
	}
	if result.Created {
		if err := self.refs.Update(GitBranchPrefix+branch, target, nil); err != nil {
			return nil, err
		}
		if result.Tracking != "" {
			if err := self.SetUpstream(branch, GitBranchPrefix+branch); err != nil {
				return nil, err
			}
		}
	}
	if err := self.refs.SetHead(&GitHead{Symbolic: GitBranchPrefix + branch}); err != nil {
		return nil, err
	}
	return result, nil
}

// The two-way switch of the worktree and index from HEAD's tree to target's: see the file header's carry row.
func (self *GitRepository) checkoutTwoWay(ctx context.Context, target *EvsGitOid, result *GitSwitchResult) error {
	lock, err := self.worktree.LockIndex()
	if err != nil {
		return err
	}
	defer lock.Abandon()
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return err
	}
	if index.Conflicted() {
		return ErrGitCommitUnmerged
	}
	head, err := self.refs.ResolveHead()
	if err != nil {
		return err
	}
	var fromTree *EvsGitOid
	if head != nil {
		if fromTree, err = self.treeOfCommit(ctx, *head); err != nil {
			return err
		}
	}
	toTree, err := self.treeOfCommit(ctx, *target)
	if err != nil {
		return err
	}
	fromSides, err := self.diffTreeSides(ctx, fromTree)
	if err != nil {
		return err
	}
	toSides, err := self.diffTreeSides(ctx, toTree)
	if err != nil {
		return err
	}
	indexTime, err := self.indexTime()
	if err != nil {
		return err
	}
	changing := gitDiffPairs(fromSides, toSides, nil, 0)
	conflict := &GitCheckoutConflictError{}
	// a path whose index entry already holds the target's side, or whose deletion is staged where the target lacks
	// it, keeps its entry and its file as they are, local changes and all, as git's two-way merge keeps them
	kept := map[string]bool{}
	sameSide := func(entry *GitIndexEntry, side *gitDiffSide) bool {
		return (entry == nil) == (side == nil) && (entry == nil || (entry.Oid == side.oid && entry.Mode == side.mode))
	}
	untrackedStands := func(path string) (bool, error) {
		if self.outsideSparse(path) {
			return false, nil
		}
		if _, err := self.fileSystem.Lstat(path); err == nil {
			return true, nil
		} else if !gitNothingStands(err) {
			return false, err
		}
		return false, nil
	}
	for _, pair := range changing {
		path := pair.sortPath()
		entry, from, to := index.Entry(path, 0), fromSides[path], toSides[path]
		switch {
		case entry != nil && sameSide(entry, to):
			kept[path] = true
		case entry != nil && sameSide(entry, from):
			// the target's side replaces HEAD's, or its absence removes it: the file must hold what the index holds
			if entry.Unwritten {
				continue
			}
			state, err := self.worktree.EntryState(ctx, entry, indexTime)
			if err != nil {
				return err
			}
			if state != GitEntryUnchanged {
				conflict.Changed = append(conflict.Changed, path)
			}
		case entry != nil, to != nil && from != nil:
			// staged otherwise than both sides, or a staged deletion the target's side would undo
			conflict.Overwritten = append(conflict.Overwritten, path)
		case to != nil:
			// a new path: no untracked file may stand in its way
			stands, err := untrackedStands(path)
			if err != nil {
				return err
			}
			if stands {
				conflict.Untracked = append(conflict.Untracked, path)
			}
		default:
			// a staged deletion the target agrees with: an untracked file left at the path would be lost
			kept[path] = true
			stands, err := untrackedStands(path)
			if err != nil {
				return err
			}
			if stands {
				conflict.Removed = append(conflict.Removed, path)
			}
		}
	}
	if 0 < len(conflict.Overwritten) || 0 < len(conflict.Changed) || 0 < len(conflict.Untracked) || 0 < len(conflict.Removed) {
		return conflict
	}
	// what the switch writes: every changing path the index does not keep
	moving := []*GitDiffFile{}
	for _, pair := range changing {
		if !kept[pair.sortPath()] {
			moving = append(moving, pair)
		}
	}
	changing = moving
	// the target's blobs fetched at once where they are promised, before the worktree's first byte
	needed := []EvsGitOid{}
	for _, pair := range changing {
		if next := toSides[pair.sortPath()]; next != nil && next.mode != EvsGitModeGitlink && !self.outsideSparse(pair.sortPath()) {
			needed = append(needed, next.oid)
		}
	}
	if err := self.objects.FetchPromised(ctx, needed); err != nil {
		return err
	}
	testHookBarrier("git.worktree_write", "")
	// every changing path's old file goes first, so a directory a file takes the place of is gone before it is written
	for _, pair := range changing {
		path := pair.sortPath()
		if entry := index.Entry(path, 0); entry != nil {
			if !entry.Unwritten {
				if err := self.worktree.removeHeld(entry); err != nil {
					return err
				}
			}
			index.Remove(path)
		}
	}
	for _, pair := range changing {
		path := pair.sortPath()
		next := toSides[path]
		if next == nil {
			continue
		}
		file := gitTreeFile{path: path, mode: next.mode, oid: next.oid}
		if self.outsideSparse(path) {
			if err := index.Set(&GitIndexEntry{Path: path, Mode: next.mode, Oid: next.oid, Unwritten: true}); err != nil {
				return err
			}
			continue
		}
		var entry *GitIndexEntry
		if next.mode == EvsGitModeSymlink {
			_, content, err := self.objects.ReadGitObject(ctx, next.oid)
			if err != nil {
				return err
			}
			entry, err = self.worktree.writeLink(file, string(content), self.worktree.habits.Symlinks)
			if err != nil {
				return err
			}
		} else if entry, err = self.worktree.writeFile(ctx, file); err != nil {
			return err
		}
		if err := index.Set(entry); err != nil {
			return err
		}
	}
	if err := lock.Commit(index); err != nil {
		return err
	}
	// the local changes it carried, the target's tree against the worktree, as git names them after a switch
	worktreeSides, err := self.diffWorktreeSides(ctx, index)
	if err != nil {
		return err
	}
	for _, pair := range gitDiffPairs(toSides, worktreeSides, nil, 0) {
		result.Carried = append(result.Carried, &GitStatusFile{Path: pair.sortPath(), Worktree: string(pair.Status)})
	}
	return nil
}

// Whether a path lies outside the sparse prefix, which the worktree does not hold.
func (self *GitRepository) outsideSparse(path string) bool {
	return self.state.Sparse != "" && !strings.HasPrefix(path, self.state.Sparse)
}

// The lines a switch prints: each carried change, then git's `Switched to` line and the upstream's.
func (self *GitSwitchResult) Lines() ([]string, []string) {
	stdout, stderr := []string{}, []string{}
	for _, carried := range self.Carried {
		stdout = append(stdout, carried.Worktree+"\t"+gitQuotePath(carried.Path))
	}
	switch {
	case self.Tracking != "":
		stdout = append(stdout, fmt.Sprintf("branch '%s' set up to track '%s'.", self.Branch, self.Tracking))
		stderr = append(stderr, fmt.Sprintf("Switched to a new branch '%s'", self.Branch))
	case self.Created:
		stderr = append(stderr, fmt.Sprintf("Switched to a new branch '%s'", self.Branch))
	default:
		stderr = append(stderr, fmt.Sprintf("Switched to branch '%s'", self.Branch))
	}
	return stdout, stderr
}
