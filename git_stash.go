//go:build !ios_extension && !sidecar_http

// git stash (DESIGN-COMPUTE §13.5's stash row, §19.7; R-GIT-3; GIT-M14-01): push, pop, list and drop, stored as stock
// git stores a stash, so stock git reads one back:
//
//	shape   two commits on HEAD: the index's tree as `index on <branch>: <abbrev> <subject>`, HEAD its parent, and the
//	        worktree's tree of tracked files as `WIP on <branch>: <abbrev> <subject>`, HEAD and the index commit its
//	        parents; refs/stash names the worktree commit, and .git/logs/refs/stash, its reflog, one line per stash,
//	        the newest last: `<old> <new> <name> <<email>> <time> <zone>\t<message>`, as git's reflogs read
//	push    the stash made, then the worktree and index put back to HEAD's tree, untracked files left as they are;
//	        nothing to save answers `No local changes to save`; an unmerged index refuses, as git refuses
//	list    `stash@{n}: <message>`, the newest first, from the reflog
//	pop     the newest stash merged into the worktree three ways from its base, the HEAD it was made on, through the
//	        merge's tree merge (git_merge.go), so a pop across a fetch and merge keeps its base: HEAD moved since is
//	        ours (`Updated upstream`), the stash theirs (`Stashed changes`); the index is HEAD's again after, but for
//	        paths the stash added, which stay added, as git's pop leaves them; then status's long form and the drop.
//	        Refused before anything is written: a staged change, or a local change or untracked file the merge would
//	        overwrite; a conflict keeps the stash (`The stash entry is kept in case you need it again.`)
//	drop    the newest stash's reflog line gone, refs/stash moved to the one before it or removed with its reflog where
//	        none is left: `Dropped refs/stash@{0} (<oid>)`
//
// Stash commits are this sidecar's client's (owner decision 81), as every commit of the bundled git is. Only the newest
// stash is popped or dropped: stash@{n} names no other (incomplete). A GitRepository is one command's: not safe for
// concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// The stash's ref and its reflog.
const (
	gitStashRef        = "refs/stash"
	gitStashReflogName = ".git/logs/refs/stash"
)

// The labels a pop's merge gives its sides, as git's stash gives them.
const (
	gitStashOursLabel   = "Updated upstream"
	gitStashTheirsLabel = "Stashed changes"
	gitStashBaseLabel   = "Stash base"
)

var (
	// A stash command with nothing stashed.
	ErrGitStashNone = errors.New("git: No stash entries found.")
	// A reflog line that does not read as git's.
	ErrGitReflogCorrupt = errors.New("git: the stash's reflog does not read")
)

// One stash, as its reflog line holds it.
type GitStashEntry struct {
	// The worktree commit, which refs/stash names for the newest.
	Oid     EvsGitOid
	Message string
	line    string
}

// What a stash command did.
type GitStashResult struct {
	// push: the stash made, nil where there was nothing to save.
	Saved *GitStashEntry
	// list: the stashes, the newest first.
	Entries []*GitStashEntry
	// pop and drop: the stash dropped, nil where pop's conflict kept it.
	Dropped *GitStashEntry
	// pop: what its merge did, and the status after it.
	Merge  *GitMergeResult
	Status *GitStatus
}

// The stashes the reflog holds, oldest first.
func (self *GitRepository) stashEntries() ([]*GitStashEntry, error) {
	content, err := gitReadFile(self.fileSystem, gitStashReflogName, self.settings.ReflogByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return []*GitStashEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	entries := []*GitStashEntry{}
	for _, line := range strings.Split(strings.TrimSuffix(string(content), "\n"), "\n") {
		if line == "" {
			continue
		}
		head, message, found := strings.Cut(line, "\t")
		fields := strings.SplitN(head, " ", 3)
		if !found || len(fields) != 3 {
			return nil, ErrGitReflogCorrupt
		}
		oid, _, err := gitParseRefContents([]byte(fields[1]))
		if err != nil || oid == nil {
			return nil, ErrGitReflogCorrupt
		}
		entries = append(entries, &GitStashEntry{Oid: *oid, Message: message, line: line})
	}
	return entries, nil
}

// Writes the reflog's lines, removing it where none is left.
func (self *GitRepository) writeStashReflog(entries []*GitStashEntry) error {
	if len(entries) == 0 {
		if err := self.fileSystem.Remove(gitStashReflogName); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := self.fileSystem.MkdirAll(".git/logs/refs", 0o755); err != nil {
		return err
	}
	content := strings.Builder{}
	for _, entry := range entries {
		content.WriteString(entry.line + "\n")
	}
	return gitWriteFileAtomic(self.fileSystem, gitUrTempDirectory, gitStashReflogName, []byte(content.String()), 0o644, false)
}

// The `<branch>: <abbrev> <subject>` a stash's messages close with, as git words them.
func (self *GitRepository) stashLabel(ctx context.Context, tip EvsGitOid) (string, error) {
	head, err := self.refs.Head()
	if err != nil {
		return "", err
	}
	branch := "(no branch)"
	if name, found := strings.CutPrefix(head.Symbolic, GitBranchPrefix); found {
		branch = name
	}
	view, err := self.objects.ReadCommit(ctx, tip)
	if err != nil {
		return "", err
	}
	subject := ""
	if view.Commit != nil {
		subject = gitSubject(view.Commit.Message)
	}
	return fmt.Sprintf("%s: %s %s", branch, gitDiffAbbrev(self.objects, &tip, self.settings), subject), nil
}

// Stashes the index and the worktree's tracked changes: see the file header's shape and push rows.
func (self *GitRepository) StashPush(ctx context.Context, committer *GitCommitter) (*GitStashResult, error) {
	if committer == nil || committer.ClientId == (Id{}) {
		return nil, ErrGitCommitNoCommitter
	}
	tip, err := self.refs.ResolveHead()
	if err != nil {
		return nil, err
	}
	if tip == nil {
		return nil, fmt.Errorf("%w: You do not have the initial commit yet", ErrGitRevUnknown)
	}
	lock, err := self.worktree.LockIndex()
	if err != nil {
		return nil, err
	}
	defer lock.Abandon()
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return nil, err
	}
	if index.Conflicted() {
		return nil, ErrGitCommitUnmerged
	}
	headTree, err := self.treeOfCommit(ctx, *tip)
	if err != nil {
		return nil, err
	}
	indexTree, err := self.writeIndexTree(index)
	if err != nil {
		return nil, err
	}
	tracked, err := self.stageTracked(ctx, index)
	if err != nil {
		return nil, err
	}
	worktreeTree, err := self.writeIndexTree(tracked)
	if err != nil {
		return nil, err
	}
	if indexTree == *headTree && worktreeTree == *headTree {
		return &GitStashResult{}, nil
	}
	label, err := self.stashLabel(ctx, *tip)
	if err != nil {
		return nil, err
	}
	indexCommit, err := self.writeMergeCommit(indexTree, []EvsGitOid{*tip}, "index on "+label, committer)
	if err != nil {
		return nil, err
	}
	message := "WIP on " + label
	stash, err := self.writeMergeCommit(worktreeTree, []EvsGitOid{*tip, indexCommit}, message, committer)
	if err != nil {
		return nil, err
	}
	entries, err := self.stashEntries()
	if err != nil {
		return nil, err
	}
	old := EvsGitOid{}
	if 0 < len(entries) {
		old = entries[len(entries)-1].Oid
	}
	now := clockOrReal(self.settings.Clock).Now().Unix()
	ident, err := committer.ident(now)
	if err != nil {
		return nil, err
	}
	entry := &GitStashEntry{Oid: stash, Message: message}
	entry.line = old.String() + " " + stash.String() + " " + string(ident) + "\t" + message
	// the worktree and index back to HEAD's tree, as git's push leaves them; a file stash holds no change of is not
	// rewritten
	checkout, err := self.worktree.Checkout(ctx, &GitCheckoutArgs{Tree: *headTree, SparsePrefix: self.state.Sparse}, index)
	if err != nil {
		return nil, err
	}
	if err := lock.Commit(checkout.Index); err != nil {
		return nil, err
	}
	if err := self.writeStashReflog(append(entries, entry)); err != nil {
		return nil, err
	}
	if err := self.refs.Set(gitStashRef, stash); err != nil {
		return nil, err
	}
	return &GitStashResult{Saved: entry}, nil
}

// The stashes, the newest first.
func (self *GitRepository) StashList() (*GitStashResult, error) {
	entries, err := self.stashEntries()
	if err != nil {
		return nil, err
	}
	result := &GitStashResult{Entries: []*GitStashEntry{}}
	for at := len(entries) - 1; 0 <= at; at -= 1 {
		result.Entries = append(result.Entries, entries[at])
	}
	return result, nil
}

// Drops the newest stash: see the file header's drop row.
func (self *GitRepository) StashDrop() (*GitStashResult, error) {
	entries, err := self.stashEntries()
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, ErrGitStashNone
	}
	dropped := entries[len(entries)-1]
	rest := entries[:len(entries)-1]
	if err := self.writeStashReflog(rest); err != nil {
		return nil, err
	}
	if len(rest) == 0 {
		if err := self.refs.Delete(gitStashRef, nil); err != nil {
			return nil, err
		}
	} else if err := self.refs.Set(gitStashRef, rest[len(rest)-1].Oid); err != nil {
		return nil, err
	}
	return &GitStashResult{Dropped: dropped}, nil
}

// Applies the newest stash and drops it where it applied cleanly: see the file header's pop row.
func (self *GitRepository) StashPop(ctx context.Context) (*GitStashResult, error) {
	entries, err := self.stashEntries()
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, ErrGitStashNone
	}
	stash := entries[len(entries)-1]
	view, err := self.objects.ReadCommit(ctx, stash.Oid)
	if err != nil {
		return nil, err
	}
	if len(view.ParentOids) < 2 {
		return nil, fmt.Errorf("%w: refs/stash names no stash commit", ErrGitReflogCorrupt)
	}
	tip, err := self.refs.ResolveHead()
	if err != nil {
		return nil, err
	}
	if tip == nil {
		return nil, fmt.Errorf("%w: HEAD names a branch with no commit yet", ErrGitRevUnknown)
	}
	lock, err := self.worktree.LockIndex()
	if err != nil {
		return nil, err
	}
	defer lock.Abandon()
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return nil, err
	}
	if index.Conflicted() {
		return nil, ErrGitMergeUnmerged
	}
	headTree, err := self.treeOfCommit(ctx, *tip)
	if err != nil {
		return nil, err
	}
	baseTree, err := self.treeOfCommit(ctx, view.ParentOids[0])
	if err != nil {
		return nil, err
	}
	sides := [3]map[string]*gitDiffSide{}
	for at, tree := range []*EvsGitOid{baseTree, headTree, &view.TreeOid} {
		if sides[at], err = self.diffTreeSides(ctx, tree); err != nil {
			return nil, err
		}
	}
	if staged := gitDiffPairs(sides[1], self.diffIndexSides(index), nil, 0); 0 < len(staged) {
		blocked := &GitMergeBlockedError{}
		for _, pair := range staged {
			blocked.Staged = append(blocked.Staged, pair.sortPath())
		}
		return nil, blocked
	}
	merger := &gitTreeMerger{
		repository: self, oursLabel: gitStashOursLabel, theirsLabel: gitStashTheirsLabel, baseLabel: gitStashBaseLabel,
		messages: map[string][]string{},
	}
	outcomes, err := merger.mergeSides(ctx, sides[0], sides[1], sides[2])
	if err != nil {
		return nil, err
	}
	next, _, err := self.applyMerge(ctx, index, sides[1], outcomes, false)
	if err != nil {
		return nil, err
	}
	result := &GitStashResult{Merge: &GitMergeResult{Head: tip, Merged: stash.Oid, Warnings: merger.warnings}}
	conflicted := false
	for _, path := range slices.Sorted(maps.Keys(merger.messages)) {
		result.Merge.Lines = append(result.Merge.Lines, merger.messages[path]...)
	}
	for path, outcome := range outcomes {
		if outcome.conflict {
			conflicted = true
			result.Merge.Conflicts = append(result.Merge.Conflicts, &GitMergeConflict{Path: path, Kind: outcome.kind})
		}
	}
	if !conflicted {
		// the index is HEAD's again, but for the paths the stash added, which stay added
		restored := &GitIndex{Entries: []*GitIndexEntry{}}
		for _, entry := range next.Entries {
			head, base := sides[1][entry.Path], sides[0][entry.Path]
			switch {
			case head != nil:
				if head.oid == entry.Oid && head.mode == entry.Mode {
					restored.Entries = append(restored.Entries, entry)
				} else {
					restored.Entries = append(restored.Entries, &GitIndexEntry{Path: entry.Path, Mode: head.mode, Oid: head.oid, Unwritten: entry.Unwritten})
				}
			case base == nil:
				restored.Entries = append(restored.Entries, entry)
			}
		}
		// a path HEAD holds that the merge removed stays in the index, its removal unstaged
		for path, head := range sides[1] {
			if next.Entry(path, 0) == nil && len(next.Stages(path)) == 0 {
				if err := restored.Set(&GitIndexEntry{Path: path, Mode: head.mode, Oid: head.oid}); err != nil {
					return nil, err
				}
			}
		}
		next = restored
	}
	if err := lock.Commit(next); err != nil {
		return nil, err
	}
	if !conflicted {
		dropped, err := self.StashDrop()
		if err != nil {
			return nil, err
		}
		result.Dropped = dropped.Dropped
	}
	if result.Status, err = self.Status(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

// stash [push] | stash pop | stash list | stash drop: each as git prints it.
func gitRunStash(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	words, err := gitRunPaths(rest, func(arg string) (bool, error) { return false, nil })
	if err != nil {
		return err
	}
	verb := "push"
	if 0 < len(words) {
		verb = words[0]
	}
	if 1 < len(words) {
		out.fail(129, fmt.Errorf("stash %s takes nothing more: ur git pops and drops the newest stash alone", verb))
		return nil
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	switch verb {
	case "push":
		result, err := repository.StashPush(ctx, args.Committer)
		if err != nil {
			return err
		}
		if result.Saved == nil {
			out.out("No local changes to save")
			return nil
		}
		out.out("Saved working directory and index state " + result.Saved.Message)
	case "list":
		result, err := repository.StashList()
		if err != nil {
			return err
		}
		for at, entry := range result.Entries {
			out.out("stash@{" + strconv.Itoa(at) + "}: " + entry.Message)
		}
	case "drop":
		result, err := repository.StashDrop()
		if err != nil {
			return gitRunStashNone(err, out)
		}
		out.out(fmt.Sprintf("Dropped refs/stash@{0} (%s)", result.Dropped.Oid))
	case "pop":
		result, err := repository.StashPop(ctx)
		blocked := (*GitMergeBlockedError)(nil)
		switch {
		case errors.As(err, &blocked):
			lines := blocked.Lines()
			// a pop is no strategy's merge
			if 0 < len(lines) && strings.HasPrefix(lines[len(lines)-1], "Merge with strategy") {
				lines = lines[:len(lines)-1]
			}
			out.err(lines...)
			out.err("The stash entry is kept in case you need it again.")
			out.exitCode = 1
			return nil
		case err != nil:
			return gitRunStashNone(err, out)
		}
		out.err(result.Merge.Warnings...)
		out.out(result.Merge.Lines...)
		out.out(result.Status.LongLines(repository.objects, settings)...)
		if result.Dropped == nil {
			out.out("The stash entry is kept in case you need it again.")
			out.exitCode = 1
			return nil
		}
		out.out(fmt.Sprintf("Dropped refs/stash@{0} (%s)", result.Dropped.Oid))
	default:
		return &gitUnknownOptionError{option: verb}
	}
	return nil
}

// A stash command's refusal with nothing stashed, as git words it.
func gitRunStashNone(err error, out *gitRunOutput) error {
	if errors.Is(err, ErrGitStashNone) {
		out.err("No stash entries found.")
		out.exitCode = 1
		return nil
	}
	return err
}
