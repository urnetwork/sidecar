//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A merge or a conflict-resolution commit may combine several branches.
// Run the local outcome checks as a job against the actual merged blobs,
// even if another edit reaches the live worktree before the job starts.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
)

// Pin the automatic push to the remote copied from the parent.
type harnessBranchRemote struct{}

// Avoid reading a repository at every ordinary commit. Only a checkout with
// an outstanding published child can require a post-merge check.
func (self *harnessAgent) publishedChildren(dir string) map[harnessChildBranch]string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	candidates := map[harnessChildBranch]string{}
	for branch, tip := range self.childTips {
		if branch.directory == dir {
			candidates[branch] = tip
		}
	}
	return candidates
}

// Recognize ancestry, not the command's spelling. This covers a fast-forward,
// a local name for a fetched tip and a commit resolving a merge conflict.
func (self *harnessAgent) checkChildMerge(ctx context.Context, callId string, dir string, files GitFileSystem, settings *GitSettings, details *GitMergeDetails) {
	candidates := self.publishedChildren(dir)
	if len(candidates) == 0 {
		return
	}
	head, err := newGitRefs(files, settings).ResolveHead()
	if err != nil || head == nil {
		return
	}
	data, err := gitReadFile(files, gitStateName, settings.StateFileByteCount)
	state := &gitRepositoryState{}
	if err != nil || json.Unmarshal(data, state) != nil {
		return
	}
	remote, err := ParseGitRemoteUrl(state.Remote)
	if err != nil {
		return
	}
	store := newGitObjectStore(files, settings)
	graph := newGitMergeGraph(store)
	merged := []harnessChildBranch{}
	for branch, tip := range candidates {
		if branch.remote != remote.String() {
			continue
		}
		oid, err := evsGitOidDecodeHex([]byte(tip))
		if err != nil {
			continue
		}
		if reached, err := graph.reaches(ctx, *head, oid); err != nil || !reached {
			continue
		}
		self.stateLock.Lock()
		if self.childTips[branch] == tip {
			delete(self.childTips, branch)
			merged = append(merged, branch)
		}
		self.stateLock.Unlock()
	}
	if len(merged) == 0 {
		return
	}
	call := &HarnessPiToolCall{Id: callId, Name: "merge_check", Arguments: json.RawMessage("{}")}
	self.runJobCall(ctx, call, true, func(ctx context.Context, job *harnessJob) *harnessCallResult {
		result := &harnessCallResult{toolCall: call, keep: true, builtIn: true}
		if err := job.begin(ctx); err != nil {
			result.isError = true
			result.text = err.Error()
			return result
		}
		count, err := self.checkMergedFiles(ctx, dir, *head, settings, details)
		result.untrusted = self.run.Tainted()
		switch {
		case err != nil:
			result.isError = true
			result.text = fmt.Sprintf("Merge check failed at %s: %v", head.String(), err)
		case count == 0:
			result.text = fmt.Sprintf("Merge %s has no changed files with a local outcome check.", head.String())
		default:
			result.text = fmt.Sprintf("Merge %s passed the local checks on %d changed files.", head.String(), count)
		}
		self.closeMergedChildren(merged)
		return result
	})
}

// A merge carries its precise diff. For a later conflict resolution, compare
// the committed result with its first parent. Neither path reads live files.
func (self *harnessAgent) checkMergedFiles(ctx context.Context, dir string, head EvsGitOid, settings *GitSettings, details *GitMergeDetails) (int, error) {
	source, closeSource, err := self.openChildMergeSource(dir)
	if err != nil {
		return 0, err
	}
	defer closeSource()
	store := newGitObjectStore(source, settings)
	if details == nil {
		commit, err := store.ReadCommit(ctx, head)
		if err != nil {
			return 0, err
		}
		if len(commit.ParentOids) == 0 {
			return 0, nil
		}
		// Read only the two trees. Opening the repository normally rewrites
		// its config and attaches a promisor while another call can be running.
		repo := &GitRepository{
			fileSystem: source, settings: settings, objects: store,
			refs: newGitRefs(source, settings), state: &gitRepositoryState{},
			worktree: newGitWorktree(source, settings, store, &GitWorktreeHabits{}),
		}
		diff, err := repo.Diff(ctx, &GitDiffArgs{From: commit.ParentOids[0].String(), To: head.String(), Context: 0})
		if err != nil {
			return 0, err
		}
		details = &GitMergeDetails{Files: diff.Details().Files}
	}
	checked := 0
	for _, file := range details.Files {
		if err := ctx.Err(); err != nil {
			return checked, err
		}
		if file.NewOid == "" || file.NewPath == "" || file.Binary || file.NewMode == "160000" || file.NewMode == "120000" {
			continue
		}
		oid, err := evsGitOidDecodeHex([]byte(file.NewOid))
		if err != nil {
			return checked, err
		}
		kind, content, err := store.ReadGitObject(ctx, oid)
		if err != nil {
			return checked, err
		}
		if kind != evsGitBlobKind {
			return checked, ErrGitObjectCorrupt
		}
		if known, err := harnessParseFile(path.Join(dir, file.NewPath), content); err != nil {
			return checked, err
		} else if known {
			checked += 1
		}
	}
	return checked, nil
}

// A writer's copy is kept until its work is in the parent's branch, then
// removed so that its host has the storage again (§35.15). A child that is
// working, or holds anything not yet pushed and merged, keeps its copy.
func (self *harnessAgent) closeMergedChildren(merged []harnessChildBranch) {
	self.stateLock.Lock()
	ids := slices.Collect(maps.Keys(self.childIds))
	outstanding := maps.Clone(self.childTips)
	self.stateLock.Unlock()
	for _, id := range ids {
		child, open := self.harness.agentOf(id)
		if !open || !slices.ContainsFunc(child.branches, func(branch harnessChildBranch) bool { return slices.Contains(merged, branch) }) {
			continue
		}
		if slices.ContainsFunc(child.branches, func(branch harnessChildBranch) bool { _, waits := outstanding[branch]; return waits }) {
			continue
		}
		child.stateLock.Lock()
		settled := !child.running && child.paused == nil && len(child.lastBranches) == len(child.branches) &&
			!slices.ContainsFunc(child.lastBranches, func(report harnessChildReport) bool { return report.Status != "pushed" })
		child.stateLock.Unlock()
		if settled {
			child.Close()
		}
	}
}
