//go:build !ios_extension && !sidecar_http

// git merge (DESIGN-COMPUTE §13.5's merge row, §13.4's pull row, §19.7's three-way merge; R-GIT-3; GIT-M13-06): a commit
// merged into HEAD as stock git's default strategy (ort) merges it, where §13.5 does not say otherwise:
//
//	up to date  a commit HEAD reaches already: `Already up to date.`, nothing written
//	fast-fwd    a commit that reaches HEAD: the worktree and index moved to its tree and the branch to it, no commit
//	three-way   else from the merge base, a criss-cross's bases folded first into a virtual base, oldest first, each
//	            fold a merge of its own whose text conflicts stay in the virtual base's text with markers 2 longer a
//	            level, and whose other conflicts take the base's side; no base at all is refused, as git refuses
//	            unrelated histories
//	paths       each side's renames found against the base within GitSettings.RenameMergeLimit (GitRenames); a path
//	            followed through them: one side's change taken, both sides' alike taken once, both changed merged by
//	            content (gitMergeText) and by mode; conflicts recorded in the index as git records them (stages 1 to 3)
//	            and named as git names them: content, add/add, modify/delete, rename/delete and rename/rename; a binary
//	            conflict keeps ours at the path and both versions beside it as <path>.ours and <path>.theirs (§13.5's
//	            rule, held to the design, not to git); a symbolic link or gitlink both sides changed keeps ours
//	refusals    before anything is written: a merge in progress, an index that differs from HEAD's tree, a tracked
//	            file with local changes the merge would overwrite, an untracked file it would overwrite, and a path that
//	            is a file on one side and a directory on the other, which ur git does not merge (incomplete)
//	conflicts   MERGE_HEAD, MERGE_MSG (git's message and its `# Conflicts:` lines), MERGE_MODE and ORIG_HEAD written as
//	            git writes them, so commit concludes the merge with HEAD and MERGE_HEAD as parents, ours first; and
//	            .git/ur/merge, naming the kept versions --abort removes
//	clean       a merge commit of HEAD and the commit, ours first, committed by this sidecar's client (owner decision
//	            81), its message git's (`Merge branch 'x'`, ` into <branch>` off main and master), then `Merge made by
//	            the 'ort' strategy.` and the diffstat; a merge never pushes by itself (§13.12)
//	--abort     every path the merge touched given back HEAD's file and entry, the kept versions removed where they
//	            hold what the merge wrote, and the merge's files removed: the worktree and index as before the merge,
//	            each rewritten file's stat values its own
//	answers     each path's lines in path order, then git's closing line; a refusal as git words it
//
// Not built: directory rename detection, git's ~<branch> placement of a path that is a file on one side and a directory
// on the other (refused here), its renames of a path whose sides are different kinds (here ours stays in the worktree and
// the index holds both), and a rename meeting an add on the other side, which merges here as an add/add (incomplete).
// The walk of history reads every commit both sides reach, as the push's does. A GitRepository is one command's: not safe
// for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
)

// The files a merge in progress keeps, as git keeps them, and this git's own.
const (
	gitMergeHeadName  = ".git/MERGE_HEAD"
	gitMergeMsgName   = ".git/MERGE_MSG"
	gitMergeModeName  = ".git/MERGE_MODE"
	gitOrigHeadName   = ".git/ORIG_HEAD"
	gitMergeStateName = ".git/ur/merge"
)

// The labels git gives a merge's sides.
const (
	gitMergeOursLabel       = "HEAD"
	gitMergeVirtualOurs     = "Temporary merge branch 1"
	gitMergeVirtualTheirs   = "Temporary merge branch 2"
	gitMergeVirtualBase     = "merged common ancestors"
	gitMergeNoBase          = "empty tree"
	gitMergeStrategyClosing = "Merge made by the 'ort' strategy."
	gitMergeConflictClosing = "Automatic merge failed; fix conflicts and then commit the result."
)

// The kinds of conflict, as the details name them.
const (
	GitMergeConflictContent       = "content"
	GitMergeConflictAddAdd        = "add/add"
	GitMergeConflictModifyDelete  = "modify/delete"
	GitMergeConflictRenameDelete  = "rename/delete"
	GitMergeConflictRenameRename  = "rename/rename"
	GitMergeConflictBinary        = "binary"
	GitMergeConflictDistinctTypes = "distinct types"
)

var (
	// A merge asked while the index holds conflicts.
	ErrGitMergeUnmerged = errors.New("git: Merging is not possible because you have unmerged files")
	// A merge asked while another waits on its commit.
	ErrGitMergeInProgress = errors.New("git: You have not concluded your merge (MERGE_HEAD exists).\nPlease, commit your changes before you merge")
	// --abort with no merge in progress.
	ErrGitMergeNone = errors.New("git: There is no merge to abort (MERGE_HEAD missing)")
	// A merge of two histories with no common commit.
	ErrGitMergeUnrelated = errors.New("git: refusing to merge unrelated histories")
	// A merge ur git does not run: a path that is a file on one side and a directory on the other.
	ErrGitMergeUnsupported = errors.New("git: ur git does not merge this")
	// A merge whose sides have more bases than GitSettings.MergeBaseCount.
	ErrGitMergeTooManyBases = errors.New("git: the merge has more merge bases than ur git folds")
	// A merge with nothing named and no upstream to take.
	ErrGitMergeNoUpstream = errors.New("git: No remote for the current branch")
)

// The paths a merge refuses to overwrite, as git names them, refused before anything is written.
type GitMergeBlockedError struct {
	// The index differs from HEAD's tree at these paths.
	Staged []string
	// Tracked files whose local changes the merge would overwrite.
	Changed []string
	// Untracked files the merge would overwrite.
	Untracked []string
	// A fast-forward's refusal, which names no strategy.
	FastForward bool
}

// The refusal's lines as git prints them.
func (self *GitMergeBlockedError) Error() string {
	return strings.Join(self.Lines(), "\n")
}

// The refusal's lines as git prints them, each block with its advice.
func (self *GitMergeBlockedError) Lines() []string {
	lines := []string{}
	if 0 < len(self.Staged) {
		lines = append(lines, "error: Your local changes to the following files would be overwritten by merge:", "  "+strings.Join(self.Staged, " "))
	} else {
		if 0 < len(self.Changed) {
			lines = append(lines, "error: Your local changes to the following files would be overwritten by merge:")
			for _, name := range self.Changed {
				lines = append(lines, "\t"+name)
			}
			lines = append(lines, "Please commit your changes or stash them before you merge.")
		}
		if 0 < len(self.Untracked) {
			lines = append(lines, "error: The following untracked working tree files would be overwritten by merge:")
			for _, name := range self.Untracked {
				lines = append(lines, "\t"+name)
			}
			lines = append(lines, "Please move or remove them before you merge.")
		}
		lines = append(lines, "Aborting")
	}
	if !self.FastForward {
		lines = append(lines, "Merge with strategy ort failed.")
	}
	return lines
}

// What a merge is asked.
type GitMergeArgs struct {
	// The commit merged into HEAD, as named: a branch, a remote-tracking ref, a tag or an oid; "" for the current
	// branch's upstream, as git's merge with nothing named takes it.
	Rev string
	// The name its side's markers carry and the message names: Rev as named where empty.
	Name string
	// The merge commit's message; "" for git's own.
	Message   string
	Committer *GitCommitter
}

// One conflict a merge left.
type GitMergeConflict struct {
	Path string
	Kind string
}

// What a merge did.
type GitMergeResult struct {
	// HEAD before it, nil for a branch with no commit yet, and the commit merged.
	Head   *EvsGitOid
	Merged EvsGitOid
	// Nothing to merge, or HEAD moved to the commit.
	UpToDate    bool
	FastForward bool
	// The merge commit, nil for none: nothing to merge, a fast-forward, or a merge waiting on its conflicts.
	Commit *EvsGitOid
	// Each path's lines, in path order.
	Lines []string
	// The rename limit's warnings, as git prints them.
	Warnings  []string
	Conflicts []*GitMergeConflict
	// What it changed against HEAD where it finished: a clean merge or a fast-forward.
	Diff    *GitDiff
	details []*GitMergeConflictDetails
}

// The details GitResult carries for merge and pull (DESIGN-COMPUTE §13.6): what the merge changed against HEAD, and each
// conflict.
type GitMergeDetails struct {
	Files     []*GitDiffDetailsFile      `json:"files,omitempty"`
	Conflicts []*GitMergeConflictDetails `json:"conflicts,omitempty"`
}

// One conflict as the UI shows it.
type GitMergeConflictDetails struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	// The path in the base, ours and theirs, each where it is not Path.
	BasePath   string `json:"base_path,omitempty"`
	OursPath   string `json:"ours_path,omitempty"`
	TheirsPath string `json:"theirs_path,omitempty"`
	// A text conflict's regions.
	Regions []*GitMergeConflictRegion `json:"regions,omitempty"`
	// A binary conflict's kept versions.
	KeptOurs   string `json:"kept_ours,omitempty"`
	KeptTheirs string `json:"kept_theirs,omitempty"`
}

// The merge's details.
func (self *GitMergeResult) Details() *GitMergeDetails {
	details := &GitMergeDetails{Conflicts: self.details}
	if self.Diff != nil {
		details.Files = self.Diff.Details().Files
	}
	return details
}

// The merge's lines on stdout as git prints them, after its own `Updating` line for a fast-forward.
func (self *GitMergeResult) StdoutLines(store *GitObjectStore, settings *GitSettings) []string {
	switch {
	case self.UpToDate:
		return []string{"Already up to date."}
	case self.FastForward:
		lines := []string{fmt.Sprintf("Updating %s..%s", gitDiffAbbrev(store, self.Head, settings), gitDiffAbbrev(store, &self.Merged, settings)), "Fast-forward"}
		return append(lines, self.statLines(settings)...)
	}
	lines := slices.Clone(self.Lines)
	if 0 < len(self.Conflicts) {
		return append(lines, gitMergeConflictClosing)
	}
	lines = append(lines, gitMergeStrategyClosing)
	return append(lines, self.statLines(settings)...)
}

// The diffstat and summary git prints after a merge that finished.
func (self *GitMergeResult) statLines(settings *GitSettings) []string {
	if self.Diff == nil || len(self.Diff.Files) == 0 {
		return []string{}
	}
	return append(GitDiffStat(self.Diff.Files, settings), GitDiffSummary(self.Diff.Files)...)
}

// The kept version of a binary conflict, as .git/ur/merge names it.
type gitMergeKept struct {
	Path string `json:"path"`
	Oid  string `json:"oid"`
}

// .git/ur/merge: the merge in progress as this git keeps it beside git's own files.
type gitMergeState struct {
	Version int            `json:"version"`
	Head    string         `json:"head"`
	Merged  string         `json:"merged"`
	Kept    []gitMergeKept `json:"kept,omitempty"`
}

// The state file's one version.
const gitMergeStateVersion = 1

// Whether a merge waits on its commit in the worktree on fileSystem: MERGE_HEAD stands.
func gitMergeInProgress(fileSystem GitFileSystem) bool {
	_, err := fileSystem.Lstat(gitMergeHeadName)
	return err == nil
}

// The commit MERGE_HEAD names, nil where no merge is in progress.
func (self *GitRepository) mergeHead() (*EvsGitOid, error) {
	content, err := gitReadFile(self.fileSystem, gitMergeHeadName, self.settings.RefByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// git writes one line per commit merged; ur git merges one
	first, _, _ := strings.Cut(string(content), "\n")
	oid, _, err := gitParseRefContents([]byte(first))
	if err != nil || oid == nil {
		return nil, fmt.Errorf("%w: MERGE_HEAD does not read", ErrGitRefCorrupt)
	}
	return oid, nil
}

// MERGE_MSG's message, "" where none stands.
func (self *GitRepository) mergeMessage() (string, error) {
	content, err := gitReadFile(self.fileSystem, gitMergeMsgName, self.settings.ObjectByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return string(content), err
}

// Removes the merge's files: MERGE_HEAD, MERGE_MSG, MERGE_MODE and .git/ur/merge, as git does once a merge is
// committed, reset or aborted; ORIG_HEAD stays, as git leaves it.
func (self *GitRepository) clearMergeState() error {
	for _, name := range []string{gitMergeHeadName, gitMergeMsgName, gitMergeModeName, gitMergeStateName} {
		if err := self.fileSystem.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// The kept versions .git/ur/merge names, nil for none.
func (self *GitRepository) readMergeState() (*gitMergeState, error) {
	content, err := gitReadFile(self.fileSystem, gitMergeStateName, self.settings.StateFileByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	state := &gitMergeState{}
	if err := json.Unmarshal(content, state); err != nil || state.Version != gitMergeStateVersion {
		return nil, fmt.Errorf("%w: .git/ur/merge does not read", ErrGitRefCorrupt)
	}
	return state, nil
}

// Removes each kept version that still holds what the merge wrote, as reset and --abort leave the worktree.
func (self *GitRepository) removeKept(state *gitMergeState) {
	if state == nil {
		return
	}
	for _, kept := range state.Kept {
		info, err := self.fileSystem.Lstat(kept.Path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		oid, err := self.worktree.HashFile(kept.Path, info)
		if err != nil || oid.String() != kept.Oid {
			continue
		}
		self.fileSystem.Remove(kept.Path)
	}
}

// git's default message for merging rev, named name, into the branch HEAD names: by what rev names, a branch, a
// remote-tracking branch, a tag or a commit, with ` into <branch>` unless the branch is main or master.
func (self *GitRepository) mergeDefaultMessage(rev string, name string, branch string) string {
	message := fmt.Sprintf("Merge commit '%s'", name)
	switch {
	case rev == name && GitCheckRefName(GitBranchPrefix+rev) == nil && self.refExists(GitBranchPrefix+rev):
		message = fmt.Sprintf("Merge branch '%s'", name)
	case rev == name && strings.HasPrefix(rev, GitRemoteName+"/") && self.refExists("refs/remotes/"+rev):
		message = fmt.Sprintf("Merge remote-tracking branch '%s'", name)
	case rev == name && GitCheckRefName(GitTagPrefix+rev) == nil && self.refExists(GitTagPrefix+rev):
		message = fmt.Sprintf("Merge tag '%s'", name)
	}
	return gitMergeInto(message, branch)
}

// message with ` into <branch>` unless branch is main or master, as git's merge messages suppress those, or none.
func gitMergeInto(message string, branch string) string {
	if branch == "" || branch == "main" || branch == "master" {
		return message
	}
	return message + " into " + branch
}

// Whether a ref stands.
func (self *GitRepository) refExists(name string) bool {
	if GitCheckRefName(name) != nil {
		return false
	}
	oid, err := self.refs.Read(name)
	return err == nil && oid != nil
}

// Merges a commit into HEAD: see the file header.
func (self *GitRepository) Merge(ctx context.Context, args *GitMergeArgs) (*GitMergeResult, error) {
	if args.Committer == nil || args.Committer.ClientId == (Id{}) {
		return nil, ErrGitCommitNoCommitter
	}
	if gitMergeInProgress(self.fileSystem) {
		index, err := self.worktree.ReadIndex()
		if err != nil {
			return nil, err
		}
		if index.Conflicted() {
			return nil, ErrGitMergeUnmerged
		}
		return nil, ErrGitMergeInProgress
	}
	head, err := self.refs.Head()
	if err != nil {
		return nil, err
	}
	branch, _ := strings.CutPrefix(head.Symbolic, GitBranchPrefix)
	rev := args.Rev
	if rev == "" {
		upstream := ""
		for _, held := range self.state.Branches {
			if held.Name == branch {
				upstream, _ = strings.CutPrefix(held.Merge, GitBranchPrefix)
			}
		}
		if branch == "" || upstream == "" {
			return nil, ErrGitMergeNoUpstream
		}
		rev = GitRemoteName + "/" + upstream
	}
	name := args.Name
	if name == "" {
		name = rev
	}
	merged, err := self.ResolveRev(ctx, rev)
	if err != nil {
		return nil, err
	}
	tip, err := self.refs.ResolveHead()
	if err != nil {
		return nil, err
	}
	result := &GitMergeResult{Head: tip, Merged: merged}
	graph := newGitMergeGraph(self.objects)
	if tip != nil {
		reached, err := graph.reaches(ctx, *tip, merged)
		if err != nil {
			return nil, err
		}
		if reached {
			result.UpToDate = true
			return result, nil
		}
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
	var headTree *EvsGitOid
	if tip != nil {
		node, err := graph.node(ctx, *tip)
		if err != nil {
			return nil, err
		}
		headTree = &node.tree
	}
	headSides, err := self.diffTreeSides(ctx, headTree)
	if err != nil {
		return nil, err
	}
	// the index must hold HEAD's tree: a staged change is refused, as ort refuses it
	if staged := gitDiffPairs(headSides, self.diffIndexSides(index), nil, 0); 0 < len(staged) {
		blocked := &GitMergeBlockedError{}
		for _, pair := range staged {
			blocked.Staged = append(blocked.Staged, pair.sortPath())
		}
		return nil, blocked
	}
	mergedNode, err := graph.node(ctx, merged)
	if err != nil {
		return nil, err
	}
	theirsSides, err := self.diffTreeSides(ctx, &mergedNode.tree)
	if err != nil {
		return nil, err
	}
	fastForward := tip == nil
	if tip != nil {
		if fastForward, err = graph.reaches(ctx, merged, *tip); err != nil {
			return nil, err
		}
	}
	merger := &gitTreeMerger{repository: self, oursLabel: gitMergeOursLabel, theirsLabel: name, messages: map[string][]string{}}
	var outcomes map[string]*gitMergePath
	if fastForward {
		// HEAD's tree as the base: every path takes the commit's side
		if outcomes, err = merger.mergeSides(ctx, headSides, headSides, theirsSides); err != nil {
			return nil, err
		}
	} else {
		baseTree, baseLabel, err := self.mergeBaseTree(ctx, graph, *tip, merged, 0)
		if err != nil {
			return nil, err
		}
		merger.baseLabel = baseLabel
		baseSides, err := self.diffTreeSides(ctx, &baseTree)
		if err != nil {
			return nil, err
		}
		if outcomes, err = merger.mergeSides(ctx, baseSides, headSides, theirsSides); err != nil {
			return nil, err
		}
	}
	next, kept, err := self.applyMerge(ctx, index, headSides, outcomes, fastForward)
	if err != nil {
		return nil, err
	}
	result.Warnings = merger.warnings
	result.FastForward = fastForward
	paths := []string{}
	for path := range merger.messages {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	for _, path := range paths {
		result.Lines = append(result.Lines, merger.messages[path]...)
	}
	for _, path := range slices.Sorted(maps.Keys(outcomes)) {
		outcome := outcomes[path]
		if !outcome.conflict {
			continue
		}
		result.Conflicts = append(result.Conflicts, &GitMergeConflict{Path: path, Kind: outcome.kind})
		if outcome.details != nil {
			result.details = append(result.details, outcome.details)
		}
	}
	if tip != nil {
		if err := gitWriteFileAtomic(self.fileSystem, gitUrTempDirectory, gitOrigHeadName, []byte(tip.String()+"\n"), 0o644, false); err != nil {
			return nil, err
		}
	}
	if 0 < len(result.Conflicts) {
		message := args.Message
		if message == "" {
			message = self.mergeDefaultMessage(rev, name, branch)
		}
		message = strings.TrimRight(message, "\n") + "\n\n# Conflicts:\n"
		for _, conflict := range result.Conflicts {
			message += "#\t" + conflict.Path + "\n"
		}
		state := &gitMergeState{Version: gitMergeStateVersion, Head: gitOidHex(tip), Merged: merged.String(), Kept: kept}
		encoded, err := json.Marshal(state)
		if err != nil {
			return nil, err
		}
		for _, file := range []struct {
			name    string
			content []byte
		}{
			{name: gitMergeStateName, content: encoded}, {name: gitMergeMsgName, content: []byte(message)},
			{name: gitMergeModeName, content: []byte{}}, {name: gitMergeHeadName, content: []byte(merged.String() + "\n")},
		} {
			if err := gitWriteFileAtomic(self.fileSystem, gitUrTempDirectory, file.name, file.content, 0o644, false); err != nil {
				return nil, err
			}
		}
		if err := lock.Commit(next); err != nil {
			return nil, err
		}
		return result, nil
	}
	newTip := merged
	if !fastForward {
		tree, err := self.writeIndexTree(next)
		if err != nil {
			return nil, err
		}
		message := args.Message
		if message == "" {
			message = self.mergeDefaultMessage(rev, name, branch)
		}
		commit, err := self.writeMergeCommit(tree, []EvsGitOid{*tip, merged}, message, args.Committer)
		if err != nil {
			return nil, err
		}
		newTip, result.Commit = commit, &commit
	}
	if head.Symbolic != "" {
		if err := self.refs.Update(head.Symbolic, newTip, tip); err != nil {
			return nil, err
		}
	} else if err := self.refs.SetHead(&GitHead{Oid: &newTip}); err != nil {
		return nil, err
	}
	if err := lock.Commit(next); err != nil {
		return nil, err
	}
	newTree, err := self.treeOfCommit(ctx, newTip)
	if err != nil {
		return nil, err
	}
	if result.Diff, err = self.DiffTrees(ctx, headTree, newTree, nil, -1, self.settings.RenameDiffLimit); err != nil {
		return nil, err
	}
	return result, nil
}

// Writes a merge commit of tree over parents, ours first, committed by committer as Commit commits (owner decision 81).
func (self *GitRepository) writeMergeCommit(tree EvsGitOid, parents []EvsGitOid, message string, committer *GitCommitter) (EvsGitOid, error) {
	now := clockOrReal(self.settings.Clock).Now().Unix()
	committerIdent, err := committer.ident(now)
	if err != nil {
		return EvsGitOid{}, fmt.Errorf("%w: an agent name git takes as no committer name", ErrGitCommitNoCommitter)
	}
	author := committerIdent
	if self.userName != "" && self.userEmail != "" {
		if author, err = (&EvsGitIdent{Name: []byte(self.userName), Email: []byte(self.userEmail), TimeSeconds: now, TimeZone: "+0000"}).Encode(); err != nil {
			return EvsGitOid{}, err
		}
	}
	cleaned := gitCleanMessage([]string{message})
	if cleaned == "" {
		return EvsGitOid{}, ErrGitCommitEmptyMessage
	}
	return self.objects.WriteCommit(&EvsGitCommit{TreeOid: tree, ParentOids: parents, Author: author, Committer: committerIdent, Message: []byte(cleaned)})
}

// The base a merge of ours and theirs takes, and the label its markers carry: their one base's tree, the empty tree
// for none (only within a fold; a merge with no base is refused), or their bases folded oldest first into a virtual
// base.
func (self *GitRepository) mergeBaseTree(ctx context.Context, graph *gitMergeGraph, ours EvsGitOid, theirs EvsGitOid, depth int) (EvsGitOid, string, error) {
	bases, err := gitMergeBase(ctx, graph, ours, theirs)
	if err != nil {
		return EvsGitOid{}, "", err
	}
	switch {
	case len(bases) == 0 && depth == 0:
		return EvsGitOid{}, "", ErrGitMergeUnrelated
	case len(bases) == 0:
		return EvsGitEmptyTreeOid, gitMergeNoBase, nil
	case len(bases) == 1:
		node, err := graph.node(ctx, bases[0])
		if err != nil {
			return EvsGitOid{}, "", err
		}
		if node.virtual {
			return node.tree, gitMergeVirtualBase, nil
		}
		return node.tree, gitDiffAbbrev(self.objects, &bases[0], self.settings), nil
	case self.settings.MergeBaseCount < len(bases):
		return EvsGitOid{}, "", fmt.Errorf("%w: %d bases, past %d", ErrGitMergeTooManyBases, len(bases), self.settings.MergeBaseCount)
	}
	// git lists the bases newest first, and its merge folds them in the reverse order
	slices.Reverse(bases)
	folded := bases[0]
	for _, next := range bases[1:] {
		innerTree, innerLabel, err := self.mergeBaseTree(ctx, graph, folded, next, depth+1)
		if err != nil {
			return EvsGitOid{}, "", err
		}
		foldedNode, err := graph.node(ctx, folded)
		if err != nil {
			return EvsGitOid{}, "", err
		}
		nextNode, err := graph.node(ctx, next)
		if err != nil {
			return EvsGitOid{}, "", err
		}
		sides := [3]map[string]*gitDiffSide{}
		for i, tree := range []EvsGitOid{innerTree, foldedNode.tree, nextNode.tree} {
			if sides[i], err = self.diffTreeSides(ctx, &tree); err != nil {
				return EvsGitOid{}, "", err
			}
		}
		inner := &gitTreeMerger{
			repository: self, depth: depth + 1, oursLabel: gitMergeVirtualOurs, theirsLabel: gitMergeVirtualTheirs,
			baseLabel: innerLabel, messages: map[string][]string{},
		}
		outcomes, err := inner.mergeSides(ctx, sides[0], sides[1], sides[2])
		if err != nil {
			return EvsGitOid{}, "", err
		}
		index := &GitIndex{}
		for _, path := range slices.Sorted(maps.Keys(outcomes)) {
			if merged := outcomes[path].merged; merged != nil {
				index.Entries = append(index.Entries, &GitIndexEntry{Path: path, Mode: merged.mode, Oid: merged.oid})
			}
		}
		tree, err := self.writeIndexTree(index)
		if err != nil {
			return EvsGitOid{}, "", err
		}
		folded = graph.virtual(tree, []EvsGitOid{folded, next})
	}
	node, err := graph.node(ctx, folded)
	if err != nil {
		return EvsGitOid{}, "", err
	}
	return node.tree, gitMergeVirtualBase, nil
}

// One path's outcome in a tree merge.
type gitMergePath struct {
	// The merged entry of a clean path, nil where the path is gone.
	merged   *gitDiffSide
	conflict bool
	// A conflict's kind, one of the GitMergeConflict... names.
	kind string
	// A conflict's stages, base, ours and theirs at this path, each nil where its side has none here.
	stages [3]*gitDiffSide
	// What the worktree holds at a path in conflict: a side's entry or the merged text's blob, nil for nothing.
	worktree *gitDiffSide
	// A binary conflict's kept versions, ours and theirs, written beside the path.
	kept    [2]*gitDiffSide
	details *GitMergeConflictDetails
}

// One merge of three trees' sides, the merge's own or one fold of a virtual base.
type gitTreeMerger struct {
	repository *GitRepository
	// 0 for the merge itself, the fold's level in a virtual base
	depth       int
	oursLabel   string
	theirsLabel string
	baseLabel   string
	// each path's lines, in the order they were said
	messages map[string][]string
	warnings []string
	outcomes map[string]*gitMergePath
}

// Says a line of path's, at the merge itself alone: a fold's are not shown, as git shows none.
func (self *gitTreeMerger) say(path string, line string) {
	if self.depth == 0 {
		self.messages[path] = append(self.messages[path], line)
	}
}

// Whether two sides are both absent or the same mode and blob.
func gitMergeSame(a *gitDiffSide, b *gitDiffSide) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.mode == b.mode && a.oid == b.oid
}

// A path followed through each side's renames: its path in the base, ours and theirs, "" where a side has none.
type gitMergeIdentity struct {
	base   string
	ours   string
	theirs string
}

// Each base path's new path on one side where that side renamed it.
func (self *gitTreeMerger) renames(ctx context.Context, base map[string]*gitDiffSide, side map[string]*gitDiffSide) (map[string]string, map[string]bool, error) {
	pairs := gitDiffPairs(base, side, nil, 0)
	load := func(ctx context.Context, oid EvsGitOid) ([]byte, error) {
		return self.repository.diffBlob(ctx, oid)
	}
	renamed, warnings, err := GitRenames(ctx, pairs, load, self.repository.settings.RenameMergeLimit, self.repository.settings)
	if err != nil {
		return nil, nil, err
	}
	if self.depth == 0 {
		for _, warning := range warnings {
			if !slices.Contains(self.warnings, warning) {
				self.warnings = append(self.warnings, warning)
			}
		}
	}
	moves, targets := map[string]string{}, map[string]bool{}
	for _, file := range renamed {
		if file.Status == GitDiffRenamed {
			moves[file.OldPath] = file.NewPath
			targets[file.NewPath] = true
		}
	}
	return moves, targets, nil
}

// Merges three trees' sides by path: see the file header's paths row. Answers each path's outcome; a path every side
// holds alike has none.
func (self *gitTreeMerger) mergeSides(ctx context.Context, base map[string]*gitDiffSide, ours map[string]*gitDiffSide, theirs map[string]*gitDiffSide) (map[string]*gitMergePath, error) {
	self.outcomes = map[string]*gitMergePath{}
	oursMoves, oursTargets, err := self.renames(ctx, base, ours)
	if err != nil {
		return nil, err
	}
	theirsMoves, theirsTargets, err := self.renames(ctx, base, theirs)
	if err != nil {
		return nil, err
	}
	identities := []gitMergeIdentity{}
	for _, path := range slices.Sorted(maps.Keys(base)) {
		identity := gitMergeIdentity{base: path}
		if moved, ok := oursMoves[path]; ok {
			identity.ours = moved
		} else if ours[path] != nil {
			identity.ours = path
		}
		if moved, ok := theirsMoves[path]; ok {
			identity.theirs = moved
		} else if theirs[path] != nil {
			identity.theirs = path
		}
		identities = append(identities, identity)
	}
	added := map[string]*gitMergeIdentity{}
	for _, path := range slices.Sorted(maps.Keys(ours)) {
		if base[path] == nil && !oursTargets[path] {
			identity := &gitMergeIdentity{ours: path}
			if theirs[path] != nil && base[path] == nil && !theirsTargets[path] {
				identity.theirs = path
			}
			added[path] = identity
		}
	}
	for _, path := range slices.Sorted(maps.Keys(theirs)) {
		if base[path] == nil && !theirsTargets[path] && added[path] == nil {
			added[path] = &gitMergeIdentity{theirs: path}
		}
	}
	for _, path := range slices.Sorted(maps.Keys(added)) {
		identities = append(identities, *added[path])
	}
	for _, identity := range identities {
		if err := self.resolve(ctx, identity, base[identity.base], ours[identity.ours], theirs[identity.theirs]); err != nil {
			return nil, err
		}
	}
	return self.outcomes, nil
}

// Sets path's outcome; one the merge already set there, another identity's, meets it as an add/add.
func (self *gitTreeMerger) place(ctx context.Context, path string, outcome *gitMergePath) error {
	held := self.outcomes[path]
	if held == nil {
		self.outcomes[path] = outcome
		return nil
	}
	// two identities land on one path (a rename meeting an add or another rename): each side's version there meets
	// the other's as an add/add
	oursSide, theirsSide := held.merged, outcome.merged
	if held.conflict {
		oursSide = held.stages[1]
	}
	if outcome.conflict {
		theirsSide = outcome.stages[2]
	}
	delete(self.outcomes, path)
	return self.addAdd(ctx, path, oursSide, theirsSide)
}

// A clean outcome at path.
func (self *gitTreeMerger) clean(ctx context.Context, path string, merged *gitDiffSide) error {
	return self.place(ctx, path, &gitMergePath{merged: merged})
}

// Resolves one identity: see the file header's paths row.
func (self *gitTreeMerger) resolve(ctx context.Context, identity gitMergeIdentity, base *gitDiffSide, ours *gitDiffSide, theirs *gitDiffSide) error {
	switch {
	case ours == nil && theirs == nil:
		return nil
	case base == nil && ours != nil && theirs == nil:
		return self.clean(ctx, identity.ours, ours)
	case base == nil && ours == nil:
		return self.clean(ctx, identity.theirs, theirs)
	case base == nil:
		if gitMergeSame(ours, theirs) {
			return self.clean(ctx, identity.ours, ours)
		}
		return self.addAdd(ctx, identity.ours, ours, theirs)
	case ours == nil:
		return self.deletedOneSide(ctx, identity, base, theirs, false)
	case theirs == nil:
		return self.deletedOneSide(ctx, identity, base, ours, true)
	}
	switch {
	case identity.ours == identity.theirs:
		return self.mergeContent(ctx, identity.ours, identity, base, ours, theirs)
	case identity.ours == identity.base:
		return self.mergeContent(ctx, identity.theirs, identity, base, ours, theirs)
	case identity.theirs == identity.base:
		return self.mergeContent(ctx, identity.ours, identity, base, ours, theirs)
	}
	return self.renameRename(ctx, identity, base, ours, theirs)
}

// One side deleted the base's path and the other kept it (kept is ours where oursKept): a deletion where the keeping
// side left it as it was and did not rename it, else a modify/delete or rename/delete conflict.
func (self *gitTreeMerger) deletedOneSide(ctx context.Context, identity gitMergeIdentity, base *gitDiffSide, kept *gitDiffSide, oursKept bool) error {
	keptPath, keptLabel, deletedLabel, stage := identity.theirs, self.theirsLabel, self.oursLabel, 2
	if oursKept {
		keptPath, keptLabel, deletedLabel, stage = identity.ours, self.oursLabel, self.theirsLabel, 1
	}
	renamed := keptPath != identity.base
	if !renamed && gitMergeSame(base, kept) {
		// the deletion wins: the path goes
		return self.clean(ctx, identity.base, nil)
	}
	if 0 < self.depth {
		// a fold takes the base's side of a conflict
		return self.clean(ctx, identity.base, base)
	}
	outcome := &gitMergePath{conflict: true, kind: GitMergeConflictModifyDelete, worktree: kept}
	outcome.stages[0], outcome.stages[stage] = base, kept
	if renamed {
		outcome.kind = GitMergeConflictRenameDelete
		self.say(keptPath, fmt.Sprintf("CONFLICT (rename/delete): %s renamed to %s in %s, but deleted in %s.", identity.base, keptPath, keptLabel, deletedLabel))
		outcome.details = &GitMergeConflictDetails{Path: keptPath, Kind: GitMergeConflictRenameDelete, BasePath: identity.base}
	} else {
		self.say(keptPath, fmt.Sprintf("CONFLICT (modify/delete): %s deleted in %s and modified in %s.  Version %s of %s left in tree.", keptPath, deletedLabel, keptLabel, keptLabel, keptPath))
		outcome.details = &GitMergeConflictDetails{Path: keptPath, Kind: GitMergeConflictModifyDelete}
	}
	return self.place(ctx, keptPath, outcome)
}

// Both sides renamed the base's path, each to its own: the base's entry stays as stage 1 at its path, ours' as stage 2
// at ours' and theirs' as stage 3 at theirs', each new path holding the merged content.
func (self *gitTreeMerger) renameRename(ctx context.Context, identity gitMergeIdentity, base *gitDiffSide, ours *gitDiffSide, theirs *gitDiffSide) error {
	if 0 < self.depth {
		return self.clean(ctx, identity.base, base)
	}
	self.say(identity.base, fmt.Sprintf("CONFLICT (rename/rename): %s renamed to %s in %s and to %s in %s.", identity.base, identity.ours, self.oursLabel, identity.theirs, self.theirsLabel))
	content, err := self.contentOf(ctx, identity.ours, identity, base, ours, theirs)
	if err != nil {
		return err
	}
	written := content.merged
	if written == nil {
		written = content.worktree
	}
	details := &GitMergeConflictDetails{Path: identity.base, Kind: GitMergeConflictRenameRename, OursPath: identity.ours, TheirsPath: identity.theirs}
	baseOutcome := &gitMergePath{conflict: true, kind: GitMergeConflictRenameRename, details: details}
	baseOutcome.stages[0] = base
	oursOutcome := &gitMergePath{conflict: true, kind: GitMergeConflictRenameRename, worktree: written}
	oursOutcome.stages[1] = ours
	theirsOutcome := &gitMergePath{conflict: true, kind: GitMergeConflictRenameRename, worktree: written}
	theirsOutcome.stages[2] = theirs
	for _, place := range []struct {
		path    string
		outcome *gitMergePath
	}{{path: identity.base, outcome: baseOutcome}, {path: identity.ours, outcome: oursOutcome}, {path: identity.theirs, outcome: theirsOutcome}} {
		if err := self.place(ctx, place.path, place.outcome); err != nil {
			return err
		}
	}
	return nil
}

// Both sides added path, differently: their contents merged over an empty base, a conflict named add/add.
func (self *gitTreeMerger) addAdd(ctx context.Context, path string, ours *gitDiffSide, theirs *gitDiffSide) error {
	if ours == nil || theirs == nil || gitMergeSame(ours, theirs) {
		side := ours
		if side == nil {
			side = theirs
		}
		self.outcomes[path] = &gitMergePath{merged: side}
		return nil
	}
	identity := gitMergeIdentity{ours: path, theirs: path}
	content, err := self.contentOf(ctx, path, identity, nil, ours, theirs)
	if err != nil {
		return err
	}
	if content.conflict && content.details != nil && content.details.Kind == GitMergeConflictContent {
		content.kind, content.details.Kind = GitMergeConflictAddAdd, GitMergeConflictAddAdd
		self.relabel(path, "CONFLICT (content): Merge conflict in "+path, "CONFLICT (add/add): Merge conflict in "+path)
	}
	self.outcomes[path] = content
	return nil
}

// Replaces one of path's lines.
func (self *gitTreeMerger) relabel(path string, from string, to string) {
	for i, line := range self.messages[path] {
		if line == from {
			self.messages[path][i] = to
		}
	}
}

// Both sides kept the identity, at path: their content merged.
func (self *gitTreeMerger) mergeContent(ctx context.Context, path string, identity gitMergeIdentity, base *gitDiffSide, ours *gitDiffSide, theirs *gitDiffSide) error {
	outcome, err := self.contentOf(ctx, path, identity, base, ours, theirs)
	if err != nil {
		return err
	}
	return self.place(ctx, path, outcome)
}

// The merge of one identity's three sides at path, by mode and by content: see the file header's paths row.
func (self *gitTreeMerger) contentOf(ctx context.Context, path string, identity gitMergeIdentity, base *gitDiffSide, ours *gitDiffSide, theirs *gitDiffSide) (*gitMergePath, error) {
	switch {
	case gitMergeSame(ours, theirs):
		return &gitMergePath{merged: ours}, nil
	case base != nil && gitMergeSame(ours, base):
		return &gitMergePath{merged: theirs}, nil
	case base != nil && gitMergeSame(theirs, base):
		return &gitMergePath{merged: ours}, nil
	}
	conflicted := func(kind string, worktree *gitDiffSide) *gitMergePath {
		outcome := &gitMergePath{conflict: true, kind: kind, worktree: worktree, details: &GitMergeConflictDetails{Path: path, Kind: kind}}
		outcome.stages = [3]*gitDiffSide{base, ours, theirs}
		return outcome
	}
	// the mode: one side's change taken; two different changes conflict
	mode := ours.mode
	modeConflict := false
	switch {
	case ours.mode == theirs.mode:
	case base != nil && ours.mode == base.mode:
		mode = theirs.mode
	case base != nil && theirs.mode == base.mode:
	default:
		modeConflict = true
	}
	if modeConflict || gitFileKind(ours.mode) != gitFileKind(theirs.mode) {
		if 0 < self.depth {
			return self.foldSide(base, ours), nil
		}
		self.say(path, fmt.Sprintf("CONFLICT (distinct types): %s had different types on each side; ur git keeps %s's in the worktree, and the index holds both.", path, self.oursLabel))
		return conflicted(GitMergeConflictDistinctTypes, ours), nil
	}
	// the content: one side's change taken, else merged
	switch {
	case ours.oid == theirs.oid:
		return &gitMergePath{merged: &gitDiffSide{mode: mode, oid: ours.oid}}, nil
	case base != nil && ours.oid == base.oid:
		return &gitMergePath{merged: &gitDiffSide{mode: mode, oid: theirs.oid}}, nil
	case base != nil && theirs.oid == base.oid:
		return &gitMergePath{merged: &gitDiffSide{mode: mode, oid: ours.oid}}, nil
	}
	if gitFileKind(mode) != EvsGitModeFile {
		// a link or gitlink both sides changed: ours stays
		if 0 < self.depth {
			return self.foldSide(base, ours), nil
		}
		kind := "content"
		if mode == EvsGitModeGitlink {
			kind = "submodule"
		}
		self.say(path, fmt.Sprintf("CONFLICT (%s): Merge conflict in %s", kind, path))
		return conflicted(GitMergeConflictContent, &gitDiffSide{mode: mode, oid: ours.oid}), nil
	}
	contents := [3][]byte{}
	for i, side := range []*gitDiffSide{base, ours, theirs} {
		if side == nil {
			contents[i] = []byte{}
			continue
		}
		content, err := self.repository.diffBlob(ctx, side.oid)
		if err != nil {
			return nil, err
		}
		contents[i] = content
	}
	settings := self.repository.settings
	if gitDiffBinary(contents[0], settings) || gitDiffBinary(contents[1], settings) || gitDiffBinary(contents[2], settings) {
		if 0 < self.depth {
			return self.foldSide(base, ours), nil
		}
		oursKept, theirsKept := path+".ours", path+".theirs"
		self.say(path, fmt.Sprintf("warning: Cannot merge binary files: %s (%s vs. %s); both versions are kept as %s and %s", path, self.oursLabel, self.theirsLabel, oursKept, theirsKept))
		self.say(path, "Auto-merging "+path)
		self.say(path, "CONFLICT (content): Merge conflict in "+path)
		outcome := conflicted(GitMergeConflictBinary, &gitDiffSide{mode: mode, oid: ours.oid})
		outcome.kept = [2]*gitDiffSide{{mode: EvsGitModeFile, oid: ours.oid}, {mode: EvsGitModeFile, oid: theirs.oid}}
		outcome.details.KeptOurs, outcome.details.KeptTheirs = oursKept, theirsKept
		return outcome, nil
	}
	self.say(path, "Auto-merging "+path)
	labels := [3]string{self.baseLabel, self.oursLabel, self.theirsLabel}
	if identity.ours != identity.theirs || (base != nil && identity.base != identity.ours) {
		// a rename on either side: each label names its side's path, as git's do
		labels = [3]string{self.baseLabel + ":" + identity.base, self.oursLabel + ":" + identity.ours, self.theirsLabel + ":" + identity.theirs}
		if base == nil {
			labels[0] = self.baseLabel
		}
	}
	merged := gitMergeText(&gitMergeTextArgs{
		Base: contents[0], Ours: contents[1], Theirs: contents[2], BaseLabel: labels[0], OursLabel: labels[1], TheirsLabel: labels[2],
		MarkerLength: settings.MergeMarkerLength + self.depth*settings.MergeMarkerLengthStep, Settings: settings,
	})
	oid, err := self.repository.objects.WriteGitObject(evsGitBlobKind, merged.Content)
	if err != nil {
		return nil, err
	}
	side := &gitDiffSide{mode: mode, oid: oid}
	if len(merged.Regions) == 0 || 0 < self.depth {
		// a fold keeps its conflicts in the virtual base's text, as git's does
		return &gitMergePath{merged: side}, nil
	}
	self.say(path, "CONFLICT (content): Merge conflict in "+path)
	outcome := conflicted(GitMergeConflictContent, side)
	outcome.details.Regions = merged.Regions
	if identity.base != path && identity.base != "" {
		outcome.details.BasePath = identity.base
	}
	if identity.ours != path && identity.ours != "" {
		outcome.details.OursPath = identity.ours
	}
	if identity.theirs != path && identity.theirs != "" {
		outcome.details.TheirsPath = identity.theirs
	}
	return outcome, nil
}

// What a fold takes for a conflict: the base's side, else ours.
func (self *gitTreeMerger) foldSide(base *gitDiffSide, ours *gitDiffSide) *gitMergePath {
	if base != nil {
		return &gitMergePath{merged: base}
	}
	return &gitMergePath{merged: ours}
}

// One worktree change a merge makes: write side at path, or remove what stands there for a nil side.
type gitMergeWrite struct {
	path string
	side *gitDiffSide
	// a kept version, which the index does not track
	kept bool
}

// Applies the outcomes to the worktree and the index: the refusals first, nothing written until they pass, then each
// removal, each file and each link, as a checkout writes them. Answers the new index and the kept versions written.
func (self *GitRepository) applyMerge(ctx context.Context, index *GitIndex, headSides map[string]*gitDiffSide, outcomes map[string]*gitMergePath, fastForward bool) (*GitIndex, []gitMergeKept, error) {
	// every path HEAD holds has an outcome where it stays; one with none was moved or deleted by the merge, and goes
	held := map[string]*gitMergePath{}
	for path, outcome := range outcomes {
		held[path] = outcome
	}
	for path := range headSides {
		if held[path] == nil {
			held[path] = &gitMergePath{}
		}
	}
	paths := slices.Sorted(maps.Keys(held))
	// a path that is a file and also a directory of another: not merged here (see the file header)
	final := map[string]bool{}
	for path, outcome := range held {
		if outcome.merged != nil || outcome.conflict {
			final[path] = true
		}
	}
	for path := range final {
		for directory := path; strings.Contains(directory, "/"); {
			directory = directory[:strings.LastIndexByte(directory, '/')]
			if final[directory] {
				return nil, nil, fmt.Errorf("%w: %s is a file on one side and a directory on the other; merge it by hand", ErrGitMergeUnsupported, directory)
			}
		}
	}
	next := &GitIndex{Entries: slices.Clone(index.Entries)}
	writes := []*gitMergeWrite{}
	kept := []gitMergeKept{}
	for _, path := range paths {
		outcome, head := held[path], headSides[path]
		next.Remove(path)
		if !outcome.conflict {
			if gitMergeSame(outcome.merged, head) {
				if entry := index.Entry(path, 0); entry != nil {
					if err := next.Set(entry); err != nil {
						return nil, nil, err
					}
				}
				continue
			}
			if outcome.merged == nil {
				writes = append(writes, &gitMergeWrite{path: path})
				continue
			}
			// outside the sparse prefix, or the unwritten side of a folding collision, whose name the file system gives
			// another path's file: the index's alone, never written
			if entry := index.Entry(path, 0); self.outsideSparse(path) || (entry != nil && entry.Unwritten) {
				if err := next.Set(&GitIndexEntry{Path: path, Mode: outcome.merged.mode, Oid: outcome.merged.oid, Unwritten: true}); err != nil {
					return nil, nil, err
				}
				continue
			}
			writes = append(writes, &gitMergeWrite{path: path, side: outcome.merged})
			continue
		}
		for stage, side := range outcome.stages {
			if side == nil {
				continue
			}
			if err := next.Set(&GitIndexEntry{Path: path, Mode: side.mode, Oid: side.oid, Stage: stage + 1}); err != nil {
				return nil, nil, err
			}
		}
		entry := index.Entry(path, 0)
		if entry != nil && entry.Unwritten && !self.outsideSparse(path) {
			// a conflict the agent must see, at a name the file system gives another path's file
			return nil, nil, fmt.Errorf("%w: %s is in conflict, and this file system folds its name onto another path's", ErrGitMergeUnsupported, path)
		}
		// a conflict outside the sparse prefix is written all the same, as git writes one, for the agent to resolve
		if !gitMergeSame(outcome.worktree, head) || (entry != nil && entry.Unwritten) {
			writes = append(writes, &gitMergeWrite{path: path, side: outcome.worktree})
		}
		for i, side := range outcome.kept {
			if side == nil {
				continue
			}
			name := path + []string{".ours", ".theirs"}[i]
			if final[name] {
				return nil, nil, fmt.Errorf("%w: the kept version %s of a binary conflict would take a path the merge holds", ErrGitMergeUnsupported, name)
			}
			writes = append(writes, &gitMergeWrite{path: name, side: side, kept: true})
			kept = append(kept, gitMergeKept{Path: name, Oid: side.oid.String()})
		}
	}
	// the refusals: nothing is written until every path passes
	blocked := &GitMergeBlockedError{FastForward: fastForward}
	indexTime, err := self.indexTime()
	if err != nil {
		return nil, nil, err
	}
	for _, write := range writes {
		entry := index.Entry(write.path, 0)
		if entry != nil && !write.kept {
			if entry.Unwritten || entry.Mode == EvsGitModeGitlink {
				continue
			}
			state, err := self.worktree.EntryState(ctx, entry, indexTime)
			if err != nil {
				return nil, nil, err
			}
			if state != GitEntryUnchanged && state != GitEntryDeleted {
				blocked.Changed = append(blocked.Changed, write.path)
			}
			continue
		}
		if write.side == nil {
			continue
		}
		stands, err := self.pathStands(write.path)
		if err != nil {
			return nil, nil, err
		}
		if stands {
			blocked.Untracked = append(blocked.Untracked, write.path)
			continue
		}
		// a leading directory an untracked file takes the place of
		for directory := path.Dir(write.path); directory != "."; directory = path.Dir(directory) {
			info, err := self.fileSystem.Lstat(directory)
			if err == nil && !info.IsDir() && index.Entry(directory, 0) == nil && !slices.ContainsFunc(writes, func(other *gitMergeWrite) bool { return other.path == directory && other.side == nil }) {
				blocked.Untracked = append(blocked.Untracked, directory)
				break
			}
		}
	}
	if 0 < len(blocked.Changed) || 0 < len(blocked.Untracked) {
		slices.Sort(blocked.Untracked)
		blocked.Untracked = slices.Compact(blocked.Untracked)
		return nil, nil, blocked
	}
	// the blobs the worktree takes, fetched at once where they are promised, before its first byte
	needed := []EvsGitOid{}
	for _, write := range writes {
		if write.side != nil && write.side.mode != EvsGitModeGitlink {
			needed = append(needed, write.side.oid)
		}
	}
	if err := self.objects.FetchPromised(ctx, needed); err != nil {
		return nil, nil, err
	}
	testHookBarrier("git.worktree_write", "")
	for _, write := range writes {
		if write.side != nil {
			continue
		}
		if entry := index.Entry(write.path, 0); entry != nil && !entry.Unwritten {
			if err := self.worktree.removeHeld(entry); err != nil {
				return nil, nil, err
			}
		}
	}
	// files first, links last, once every directory they might name stands
	for _, links := range []bool{false, true} {
		for _, write := range writes {
			if write.side == nil || (write.side.mode == EvsGitModeSymlink) != links {
				continue
			}
			file := gitTreeFile{path: write.path, mode: write.side.mode, oid: write.side.oid}
			var entry *GitIndexEntry
			if write.side.mode == EvsGitModeSymlink {
				_, content, err := self.objects.ReadGitObject(ctx, write.side.oid)
				if err != nil {
					return nil, nil, err
				}
				if entry, err = self.worktree.writeLink(file, string(content), self.worktree.habits.Symlinks); err != nil {
					return nil, nil, err
				}
			} else if entry, err = self.worktree.writeFile(ctx, file); err != nil {
				return nil, nil, err
			}
			if write.kept || 0 < len(next.Stages(write.path)) {
				// a kept version is untracked, and a conflicted path's file is the worktree's alone
				continue
			}
			if err := next.Set(entry); err != nil {
				return nil, nil, err
			}
		}
	}
	return next, kept, nil
}

// Whether anything stands at name in the worktree; false where a leading directory is a file, so nothing can.
func (self *GitRepository) pathStands(name string) (bool, error) {
	_, err := self.fileSystem.Lstat(name)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	for directory := path.Dir(name); directory != "."; directory = path.Dir(directory) {
		if info, statErr := self.fileSystem.Lstat(directory); statErr == nil && !info.IsDir() {
			return false, nil
		}
	}
	return false, err
}

// Aborts the merge in progress: see the file header's --abort row.
func (self *GitRepository) MergeAbort(ctx context.Context) error {
	if !gitMergeInProgress(self.fileSystem) {
		return ErrGitMergeNone
	}
	state, err := self.readMergeState()
	if err != nil {
		return err
	}
	lock, err := self.worktree.LockIndex()
	if err != nil {
		return err
	}
	defer lock.Abandon()
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return err
	}
	tip, err := self.refs.ResolveHead()
	if err != nil {
		return err
	}
	var headTree *EvsGitOid
	if tip != nil {
		if headTree, err = self.treeOfCommit(ctx, *tip); err != nil {
			return err
		}
	}
	headSides, err := self.diffTreeSides(ctx, headTree)
	if err != nil {
		return err
	}
	paths := map[string]bool{}
	for _, entry := range index.Entries {
		paths[entry.Path] = true
	}
	for path := range headSides {
		paths[path] = true
	}
	next := &GitIndex{Entries: []*GitIndexEntry{}}
	restores := []*GitIndexEntry{}
	removals := []*GitIndexEntry{}
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		stages, head := index.Stages(path), headSides[path]
		if len(stages) == 1 && stages[0].Stage == 0 && gitMergeSame(&gitDiffSide{mode: stages[0].Mode, oid: stages[0].Oid}, head) {
			next.Entries = append(next.Entries, stages[0])
			continue
		}
		if len(stages) == 1 && stages[0].Stage == 0 && stages[0].Unwritten {
			// the index's alone, never written: nothing in the worktree to take back, and its name may be another
			// path's file on this file system
			if head != nil {
				next.Entries = append(next.Entries, &GitIndexEntry{Path: path, Mode: head.mode, Oid: head.oid, Unwritten: true})
			}
			continue
		}
		// what the merge wrote at the path goes: a conflict's file, or a clean side's
		if 0 < len(stages) {
			removals = append(removals, &GitIndexEntry{Path: path, Mode: stages[len(stages)-1].Mode})
		}
		if head != nil {
			restores = append(restores, &GitIndexEntry{Path: path, Mode: head.mode, Oid: head.oid, Unwritten: self.outsideSparse(path)})
		}
	}
	if err := self.objects.FetchPromised(ctx, func() []EvsGitOid {
		needed := []EvsGitOid{}
		for _, entry := range restores {
			if !entry.Unwritten && entry.Mode != EvsGitModeGitlink {
				needed = append(needed, entry.Oid)
			}
		}
		return needed
	}()); err != nil {
		return err
	}
	testHookBarrier("git.worktree_write", "")
	for _, entry := range removals {
		if err := self.worktree.removeHeld(entry); err != nil {
			return err
		}
	}
	for _, entry := range restores {
		if entry.Unwritten {
			next.Entries = append(next.Entries, entry)
			continue
		}
		file := gitTreeFile{path: entry.Path, mode: entry.Mode, oid: entry.Oid}
		var written *GitIndexEntry
		if entry.Mode == EvsGitModeSymlink {
			_, content, err := self.objects.ReadGitObject(ctx, entry.Oid)
			if err != nil {
				return err
			}
			if written, err = self.worktree.writeLink(file, string(content), self.worktree.habits.Symlinks); err != nil {
				return err
			}
		} else if written, err = self.worktree.writeFile(ctx, file); err != nil {
			return err
		}
		next.Entries = append(next.Entries, written)
	}
	slices.SortFunc(next.Entries, gitIndexEntryCompare)
	self.removeKept(state)
	if err := lock.Commit(next); err != nil {
		return err
	}
	return self.clearMergeState()
}

// merge [<commit>] or merge --abort: GIT-M13-06's merge, its lines as git prints them.
func gitRunMerge(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	abort := false
	names, err := gitRunPaths(rest, func(arg string) (bool, error) {
		if arg == "--abort" {
			abort = true
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return err
	}
	if 1 < len(names) || (abort && 0 < len(names)) {
		out.fail(128, errors.New("ur git merges one commit at a time"))
		return nil
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	if abort {
		return repository.MergeAbort(ctx)
	}
	rev := ""
	if len(names) == 1 {
		rev = names[0]
	}
	result, err := repository.Merge(ctx, &GitMergeArgs{Rev: rev, Committer: args.Committer})
	return gitRunMergeAnswer(repository, settings, result, err, out)
}

// A merge's answer as git prints it: its lines and exit status, its details, or its refusal.
func gitRunMergeAnswer(repository *GitRepository, settings *GitSettings, result *GitMergeResult, err error, out *gitRunOutput) error {
	blocked := (*GitMergeBlockedError)(nil)
	switch {
	case errors.As(err, &blocked):
		out.err(blocked.Lines()...)
		out.exitCode = 2
		return nil
	case errors.Is(err, ErrGitMergeUnmerged):
		out.err("error: Merging is not possible because you have unmerged files.",
			"hint: Fix them up in the work tree, and then use 'git add/rm <file>'",
			"hint: as appropriate to mark resolution and make a commit.",
			"fatal: Exiting because of an unresolved conflict.")
		out.exitCode = 128
		return nil
	case err != nil:
		return err
	}
	out.err(result.Warnings...)
	out.out(result.StdoutLines(repository.objects, settings)...)
	out.details = result.Details()
	if 0 < len(result.Conflicts) {
		out.exitCode = 1
	}
	return nil
}
