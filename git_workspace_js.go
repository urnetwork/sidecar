//go:build js && !ios_extension && !sidecar_http && sidecar_page

// The local Harness on the page owns its in-memory workspace for the
// life of its run. Git holds no OS handle and creates no host path.
package sidecar

import "path"

// Use the exact workspace already owned by the calling agent.
func newGitWorkspaceFileSystem(workspace *harnessWorkspace, name string) (GitFileSystem, func() error, error) {
	tree, err := newGitMemoryWorkspace(workspace, name)
	if err != nil {
		return nil, nil, err
	}
	return tree, func() error { return nil }, nil
}

// Only the internal worktree picker reads the metadata directory directly.
func gitWorkspaceHasMetadata(workspace *harnessWorkspace, held string) bool {
	entry, err := workspace.entry(path.Join(held, ".git"), "stat")
	return err == nil && entry.directory
}

// The page's workspace has no directory, so its worktrees are not linked.
func openGitWorkspaceWorktree(workspace *harnessWorkspace, name string) (*gitOpenedWorktree, *GitWorktreeDirectories, error) {
	fileSystem, closeFileSystem, err := newGitWorkspaceFileSystem(workspace, name)
	if err != nil {
		return nil, nil, err
	}
	return &gitOpenedWorktree{GitFileSystem: fileSystem, close: closeFileSystem}, nil, nil
}
