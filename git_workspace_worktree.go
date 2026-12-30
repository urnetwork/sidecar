//go:build !ios_extension && !sidecar_http && !js

// The worktrees an agent's workspace holds (DESIGN-COMPUTE §7.5, §13.5's worktree row): each a directory of the
// workspace, a linked one's repository too, so a link that leads anywhere else opens nothing.

package sidecar

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
)

// A worktree or a repository outside the agent's workspace.
var errGitWorkspaceOutside = errors.New("git: a worktree outside the workspace")

// A worktree in a folder of /evs, where each folder is a repository of the network.
var errGitWorktreeInCopy = errors.New("git: a second worktree of a folder under /evs is made in " + harnessShellFolder + ": git worktree add " + harnessShellFolder + "/<folder>")

// Opens the worktree at name in workspace, a linked one with its repository, and says where worktree add, list and
// remove may reach.
func openGitWorkspaceWorktree(workspace *harnessWorkspace, name string) (*gitOpenedWorktree, *GitWorktreeDirectories, error) {
	host := workspace.HostPath()
	directoryOf := func(held string) string { return filepath.Join(host, harnessWorkspaceHostName(held)) }
	nameOf := func(directory string) (string, error) {
		relative, err := filepath.Rel(host, directory)
		if err != nil || !filepath.IsLocal(relative) {
			return "", errGitWorkspaceOutside
		}
		return harnessWorktreePath(filepath.ToSlash(relative))
	}
	open := func(directory string) (GitFileSystem, func() error, error) {
		held, err := nameOf(directory)
		if err != nil {
			return nil, nil, err
		}
		return newGitWorkspaceFileSystem(workspace, held)
	}
	own := directoryOf(name)
	opened, err := openGitWorktree(own, open)
	if err != nil {
		return nil, nil, err
	}
	return opened, &GitWorktreeDirectories{
		Main: opened.mainDirectory, Own: own,
		Resolve: func(argument string) (string, error) {
			if held, ok := harnessShellPath(workspace, argument); ok {
				held, err := harnessWorkspacePath(held)
				if err != nil {
					return "", err
				}
				return directoryOf(held), nil
			}
			if path.IsAbs(argument) || filepath.IsAbs(argument) {
				return "", errGitWorkspaceOutside
			}
			if harnessInCopies(name) {
				return "", errGitWorktreeInCopy
			}
			held, err := harnessWorkspacePath(path.Join(name, argument))
			if err != nil {
				return "", err
			}
			return directoryOf(held), nil
		},
		Show: func(directory string) string {
			held, err := nameOf(directory)
			if err != nil {
				return "(outside the workspace)"
			}
			return held
		},
		Open: func(directory string, create bool) (GitFileSystem, func() error, error) {
			held, err := nameOf(directory)
			if err != nil {
				return nil, nil, err
			}
			if !create {
				if _, err := workspace.root.Lstat(harnessWorkspaceHostName(held)); err != nil {
					return nil, nil, fmt.Errorf("%w: '%s'", fs.ErrNotExist, held)
				}
			}
			return open(directory)
		},
		Remove: func(directory string) error {
			held, err := nameOf(directory)
			if err != nil {
				return err
			}
			if held == "." {
				return nil
			}
			if err := workspace.root.Remove(harnessWorkspaceHostName(held)); err != nil {
				return err
			}
			return workspace.refreshNames(map[string]bool{held: true})
		},
	}, nil
}
