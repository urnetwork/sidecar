//go:build !ios_extension && !sidecar_http && !js

// A worktree in a local agent's workspace (DESIGN-COMPUTE §7.5's workspace and caps, §13.7's limits; GIT-M13-01): the
// worktree's file system is a directory of the workspace, every byte it writes, .git's among them, taken from the
// workspace's running total before it lands, as the file tools' writes beside it are (harness_workspace_usage.go), so
// opening one walks nothing and the two together stay within the cap.
//
// Each path the worktree changes is noted as it changes, and the workspace's names read those paths alone when the
// command ends (DESIGN-THIRD-PASS 53.5), or the whole tree where a read of it is due.
//
// Safe for concurrent use as the workspace and the file system are.

package sidecar

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

// The file system of a worktree at name in workspace, a path the workspace's rules take (no .git, no ..), its writes
// counted against the workspace's cap; close releases it and publishes the names it changed.
func newGitWorkspaceFileSystem(workspace *harnessWorkspace, name string) (GitFileSystem, func() error, error) {
	if err := workspace.usable(); err != nil {
		return nil, nil, err
	}
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return nil, nil, err
	}
	if err := workspace.root.MkdirAll(harnessWorkspaceHostName(held), 0o700); err != nil {
		return nil, nil, harnessWorkspaceError(err)
	}
	tree, closeTree, err := NewGitOsFileSystem(filepath.Join(workspace.HostPath(), harnessWorkspaceHostName(held)), &gitWorkspaceBudget{workspace: workspace})
	if err != nil {
		return nil, nil, err
	}
	fileSystem := &gitWorkspaceFileSystem{GitFileSystem: tree, workspace: workspace, dir: held, changed: map[string]bool{}}
	if held != "." {
		// made just now where it did not stand
		fileSystem.changed[held] = false
	}
	return fileSystem, func() error { return errors.Join(closeTree(), workspace.refreshNames(fileSystem.takeChanged())) }, nil
}

// The desktop picker recognizes a repository using its metadata entry,
// preserving the root's existing link and path semantics.
func gitWorkspaceHasMetadata(workspace *harnessWorkspace, held string) bool {
	_, err := workspace.root.Lstat(harnessWorkspaceHostName(path.Join(held, ".git")))
	return err == nil
}

// The workspace's running total as a worktree's budget.
type gitWorkspaceBudget struct {
	workspace *harnessWorkspace
}

// See GitByteBudget.
func (self *gitWorkspaceBudget) Reserve(byteCount int64) error {
	if used, ok := self.workspace.usage.take(byteCount, self.workspace.capByteCount); !ok {
		return fmt.Errorf("%w: %d bytes held, %d asked, %d allowed", ErrGitWorkspaceFull, used, byteCount, self.workspace.capByteCount)
	}
	return nil
}

// See GitByteBudget.
func (self *gitWorkspaceBudget) Release(byteCount int64) {
	self.workspace.usage.move(-byteCount)
}

// A worktree's file system whose every change runs as one of the workspace's (harnessWorkspace.changeFiles) and is
// noted for its names.
type gitWorkspaceFileSystem struct {
	GitFileSystem
	workspace *harnessWorkspace
	// The worktree's directory in the workspace, "." for the workspace itself.
	dir string

	stateLock sync.Mutex
	// The workspace's paths changed since they were last taken, each with whether everything beneath it changed too;
	// a .git stands for whatever was written beneath it.
	changed map[string]bool
}

// Notes a change of the worktree's path name.
func (self *gitWorkspaceFileSystem) note(name string, beneath bool) {
	name = path.Join(self.dir, name)
	if name == ".git" || strings.HasPrefix(name, ".git/") {
		name = ".git"
	} else if directory, _, found := strings.Cut(name, "/.git/"); found {
		name = directory + "/.git"
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.changed[name] = self.changed[name] || beneath
}

// The noted changes, which the next note starts anew.
func (self *gitWorkspaceFileSystem) takeChanged() map[string]bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	changed := maps.Clone(self.changed)
	clear(self.changed)
	return changed
}

// See GitFileSystem.
func (self *gitWorkspaceFileSystem) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	self.note(name, false)
	file := &gitWorkspaceFile{workspace: self.workspace, done: self.workspace.usage.writes(path.Join(self.dir, name))}
	err := self.workspace.changeFiles(func() error {
		var err error
		file.GitFile, err = self.GitFileSystem.Create(name, perm, exclusive)
		return err
	})
	if err != nil {
		file.done()
		return nil, err
	}
	return file, nil
}

// See gitFileCloner.
func (self *gitWorkspaceFileSystem) cloneFile(source *os.File, name string, perm fs.FileMode, byteCount int64) (bool, error) {
	cloner, ok := self.GitFileSystem.(gitFileCloner)
	if !ok {
		return false, nil
	}
	self.note(name, false)
	cloned := false
	err := self.workspace.changeFiles(func() error {
		var err error
		cloned, err = cloner.cloneFile(source, name, perm, byteCount)
		return err
	})
	return cloned, err
}

// See GitFileSystem.
func (self *gitWorkspaceFileSystem) Rename(oldName string, newName string) error {
	self.note(oldName, true)
	self.note(newName, true)
	return self.workspace.changeFiles(func() error {
		return self.workspace.holdLinks(func() error { return self.GitFileSystem.Rename(oldName, newName) })
	})
}

// See GitFileSystem.
func (self *gitWorkspaceFileSystem) Remove(name string) error {
	self.note(name, false)
	return self.workspace.changeFiles(func() error { return self.GitFileSystem.Remove(name) })
}

// See GitFileSystem.
func (self *gitWorkspaceFileSystem) MkdirAll(name string, perm fs.FileMode) error {
	for at := path.Clean(name); at != "." && at != "/"; at = path.Dir(at) {
		self.note(at, false)
	}
	return self.GitFileSystem.MkdirAll(name, perm)
}

// See GitFileSystem.
func (self *gitWorkspaceFileSystem) Symlink(target string, name string) error {
	self.note(name, false)
	return self.workspace.holdLinks(func() error { return self.GitFileSystem.Symlink(target, name) })
}

// See GitFileSystem.
func (self *gitWorkspaceFileSystem) Chmod(name string, mode fs.FileMode) error {
	self.note(name, false)
	return self.GitFileSystem.Chmod(name, mode)
}

// A file of the worktree being written.
type gitWorkspaceFile struct {
	GitFile
	workspace *harnessWorkspace
	done      func()
}

// Closes the file, whose size the listing then has.
func (self *gitWorkspaceFile) Close() error {
	defer self.done()
	return self.GitFile.Close()
}

// Writes p as one change of the workspace: nothing of it where the cap refuses it.
func (self *gitWorkspaceFile) Write(p []byte) (int, error) {
	count := 0
	err := self.workspace.changeFiles(func() error {
		var err error
		count, err = self.GitFile.Write(p)
		return err
	})
	return count, err
}
