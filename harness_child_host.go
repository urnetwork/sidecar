//go:build !ios_extension && !sidecar_http && !js

// A child's branch of a repository on an outside git host (DESIGN-THIRD-PASS.md entry 6, §57; CO-191) goes back to its
// parent on this device: a push to that host is the person's to approve, one by one, so nothing sends a child's own
// branch there. The parent finds it as a branch of its worktree, and merges it as it merges any other.

package sidecar

import (
	"context"
	"path/filepath"
)

// Copies the branch's commits into the parent's worktree under the branch's own name.
func (self *harnessAgent) returnBranch(ctx context.Context, branch harnessChildBranch) error {
	parent := self.parent
	if parent == nil {
		return ErrGitBranchMissing
	}
	held, err := parent.workspaceRef.acquire()
	if err != nil {
		return err
	}
	defer held.release()
	source, closeSource, err := self.openChildMergeSource(branch.directory)
	if err != nil {
		return err
	}
	defer closeSource()
	settings := DefaultGitSettings()
	view, err := openGitView(source, settings, self.harness.gitStoreDirectory)
	if err != nil {
		return err
	}
	defer view.Close()
	head, err := view.refs.Read(GitBranchPrefix + branch.name)
	if err != nil {
		return err
	}
	if head == nil {
		return ErrGitBranchMissing
	}
	target, closeTarget, err := newGitWorkspaceFileSystem(held.workspace, branch.directory)
	if err != nil {
		return err
	}
	defer closeTarget()
	// the host's words are in it: the parent's next command there taints the parent's run too
	if err := gitMarkUntrusted(target); err != nil {
		return err
	}
	repository, err := OpenGitRepository(ctx, &GitOpenArgs{FileSystem: target, Settings: settings})
	if err != nil {
		return err
	}
	defer repository.Close()
	if repository.Remote() != branch.remote {
		return ErrGitNotConnected
	}
	storeDirectory, host := self.harness.gitStoreDirectory(branch.remote), held.workspace.HostPath()
	if storeDirectory == "" || host == "" {
		return ErrGitHostNoStore
	}
	if err := repository.borrowFrom(storeDirectory, filepath.Join(host, gitOsName(branch.directory)), true, func(context.Context) error { return nil }); err != nil {
		return err
	}
	if err := harnessCopyGitGraph(ctx, view, repository, *head); err != nil {
		return err
	}
	name := GitBranchPrefix + branch.name
	old, err := repository.refs.Read(name)
	if err != nil {
		return err
	}
	if !gitOidEqual(old, head) {
		if err := repository.refs.Update(name, *head, old); err != nil {
			return err
		}
	}
	parent.stateLock.Lock()
	defer parent.stateLock.Unlock()
	if parent.childTips == nil {
		parent.childTips = map[harnessChildBranch]string{}
	}
	parent.childTips[branch] = head.String()
	return nil
}
