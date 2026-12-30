//go:build !ios_extension && !sidecar_http

// The page Worker's bundled Git uses the same in-memory files and cap as
// the agent's editor (§13.7). Its own index, object and staging files are
// charged too. The editor's path rules continue to withhold .git.
package sidecar

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// The root was admitted by the ordinary workspace path rules. Only Git's
// internal paths can name the private metadata directory beneath it.
type gitMemoryWorkspace struct {
	workspace *harnessMemoryWorkspace
	root      string
}

// Bind a browser worktree without opening a directory on the host.
func newGitMemoryWorkspace(workspace *harnessMemoryWorkspace, name string) (*gitMemoryWorkspace, error) {
	root, err := harnessWorkspacePath(name)
	if err != nil {
		return nil, err
	}
	tree := &gitMemoryWorkspace{workspace: workspace, root: root}
	if err := tree.MkdirAll(".", 0o700); err != nil {
		return nil, err
	}
	return tree, nil
}

// All internal paths are slash-separated, relative and unambiguous. An
// attempt to leave the worktree must fail before joining the two paths.
func (self *gitMemoryWorkspace) held(name string) (string, error) {
	if !fs.ValidPath(name) || strings.ContainsAny(name, "\\:\x00") {
		return "", ErrHarnessWorkspacePath
	}
	first := true
	for component := range strings.SplitSeq(name, "/") {
		if gitDotGitName(component) && (component != ".git" || !first) {
			return "", ErrHarnessWorkspacePath
		}
		first = false
	}
	return path.Join(self.root, name), nil
}

// The same immutable entry as a file read on this workspace.
func (self *gitMemoryWorkspace) Lstat(name string) (fs.FileInfo, error) {
	held, err := self.held(name)
	if err != nil {
		return nil, err
	}
	entry, err := self.workspace.entry(held, "stat")
	if err != nil {
		return nil, err
	}
	return harnessMemoryInfo(held, entry), nil
}

// Reads retain a snapshot even if a worktree operation replaces a file.
func (self *gitMemoryWorkspace) Open(name string) (io.ReadCloser, error) {
	held, err := self.held(name)
	if err != nil {
		return nil, err
	}
	entry, err := self.workspace.entry(held, "open")
	if err != nil {
		return nil, err
	}
	if entry.directory {
		return nil, fs.ErrInvalid
	}
	return io.NopCloser(bytes.NewReader(entry.data)), nil
}

// Read children through the workspace's sorted directory projection.
func (self *gitMemoryWorkspace) ReadDir(name string) ([]fs.DirEntry, error) {
	held, err := self.held(name)
	if err != nil {
		return nil, err
	}
	return self.workspace.readDir(held)
}

// All directories, including their paths, must fit before one is added.
func (self *gitMemoryWorkspace) MkdirAll(name string, perm fs.FileMode) error {
	held, err := self.held(name)
	if err != nil {
		return err
	}
	workspace := self.workspace
	workspace.stateLock.Lock()
	defer workspace.stateLock.Unlock()
	if workspace.removed {
		return ErrHarnessWorkspaceRemoved
	}
	var missing []string
	var added int64
	for dir := held; dir != "."; dir = path.Dir(dir) {
		if entry := workspace.entries[dir]; entry != nil {
			if !entry.directory {
				return fs.ErrInvalid
			}
			break
		}
		added += int64(len(dir))
		if added > workspace.capByteCount-workspace.heldByteCount {
			return ErrGitWorkspaceFull
		}
		missing = append(missing, dir)
	}
	for _, dir := range missing {
		workspace.entries[dir] = &harnessMemoryEntry{directory: true}
		if path.Base(dir) == ".git" {
			workspace.names.memoryGitRoot(path.Dir(dir), true)
		}
	}
	workspace.heldByteCount += added
	return nil
}

// A writer is tied to the exact entry it created. Removal or replacement
// cannot redirect an outstanding write onto another file.
type gitMemoryWriter struct {
	workspace *harnessMemoryWorkspace
	held      string
	entry     *harnessMemoryEntry
}

// Opens a new file or truncates an existing one. Exclusive creation of an
// index or reference lock is atomic with the path charge.
func (self *gitMemoryWorkspace) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	held, err := self.held(name)
	if err != nil {
		return nil, err
	}
	workspace := self.workspace
	workspace.stateLock.Lock()
	defer workspace.stateLock.Unlock()
	if workspace.removed {
		return nil, ErrHarnessWorkspaceRemoved
	}
	parent := workspace.entries[path.Dir(held)]
	if parent == nil {
		return nil, fs.ErrNotExist
	}
	if !parent.directory || held == self.root {
		return nil, fs.ErrInvalid
	}
	added := int64(len(held))
	if prior := workspace.entries[held]; prior != nil {
		if exclusive {
			return nil, fs.ErrExist
		}
		if prior.directory {
			return nil, fs.ErrInvalid
		}
		added -= harnessMemoryEntryByteCount(held, prior)
	}
	if added > workspace.capByteCount-workspace.heldByteCount {
		return nil, ErrGitWorkspaceFull
	}
	entry := &harnessMemoryEntry{}
	workspace.entries[held] = entry
	workspace.heldByteCount += added
	workspace.changeCount++
	return &gitMemoryWriter{workspace: workspace, held: held, entry: entry}, nil
}

// Append only beyond any earlier reader's immutable prefix. Compare
// against the current shared cap on each write.
func (self *gitMemoryWriter) Write(data []byte) (int, error) {
	workspace := self.workspace
	workspace.stateLock.Lock()
	defer workspace.stateLock.Unlock()
	if workspace.removed {
		return 0, ErrHarnessWorkspaceRemoved
	}
	if self.entry == nil || self.entry != workspace.entries[self.held] {
		return 0, fs.ErrClosed
	}
	if int64(len(data)) > workspace.capByteCount-workspace.heldByteCount {
		return 0, ErrGitWorkspaceFull
	}
	self.entry = &harnessMemoryEntry{data: append(self.entry.data, data...)}
	workspace.entries[self.held] = self.entry
	workspace.heldByteCount += int64(len(data))
	workspace.changeCount++
	return len(data), nil
}

// A successful memory write is already visible in the workspace.
func (self *gitMemoryWriter) Sync() error {
	self.workspace.stateLock.Lock()
	defer self.workspace.stateLock.Unlock()
	if self.workspace.removed {
		return ErrHarnessWorkspaceRemoved
	}
	if self.entry == nil || self.entry != self.workspace.entries[self.held] {
		return fs.ErrClosed
	}
	return nil
}

// Disallow further writes from this handle.
func (self *gitMemoryWriter) Close() error {
	self.workspace.stateLock.Lock()
	defer self.workspace.stateLock.Unlock()
	if !self.workspace.removed && self.entry != nil && self.workspace.entries[self.held] == self.entry && workspaceNameIndexed(self.held) {
		self.workspace.names.put(self.held, self.entry.data, self.workspace.clock.Now())
	}
	self.entry = nil
	return nil
}

// Nonempty directories are never removed or replaced.
func (self *gitMemoryWorkspace) populated(held string) bool {
	for entry := range self.workspace.entries {
		if strings.HasPrefix(entry, held+"/") {
			return true
		}
	}
	return false
}

// Replace a file or move a directory subtree. Calculate every path's
// charge first, leaving both source and destination intact on refusal.
func (self *gitMemoryWorkspace) Rename(oldName, newName string) error {
	return self.rename(oldName, newName, nil)
}

// The command sees the actual old entries only after the complete
// replacement has passed the cap and path checks.
func (self *gitMemoryWorkspace) rename(oldName, newName string, activity *gitFileActivity) error {
	oldPath, err := self.held(oldName)
	if err != nil {
		return err
	}
	newPath, err := self.held(newName)
	if err != nil {
		return err
	}
	if oldPath == self.root || newPath == self.root || strings.HasPrefix(newPath, oldPath+"/") {
		return fs.ErrInvalid
	}
	workspace := self.workspace
	workspace.stateLock.Lock()
	defer workspace.stateLock.Unlock()
	if workspace.removed {
		return ErrHarnessWorkspaceRemoved
	}
	source := workspace.entries[oldPath]
	parent := workspace.entries[path.Dir(newPath)]
	if source == nil || parent == nil {
		return fs.ErrNotExist
	}
	if !parent.directory {
		return fs.ErrInvalid
	}
	if oldPath == newPath {
		return nil
	}
	added := int64(0)
	if target := workspace.entries[newPath]; target != nil {
		if target.directory != source.directory || target.directory && self.populated(newPath) {
			return fs.ErrInvalid
		}
		added -= harnessMemoryEntryByteCount(newPath, target)
	}
	moved := []string{oldPath}
	if source.directory {
		for held := range workspace.entries {
			if strings.HasPrefix(held, oldPath+"/") {
				moved = append(moved, held)
			}
		}
	}
	added += int64(len(moved)) * int64(len(newPath)-len(oldPath))
	if added > workspace.capByteCount-workspace.heldByteCount {
		return ErrGitWorkspaceFull
	}
	slices.Sort(moved)
	self.moved(moved, oldPath, newPath, activity)
	for _, held := range moved {
		workspace.entries[newPath+held[len(oldPath):]] = workspace.entries[held]
		delete(workspace.entries, held)
	}
	workspace.heldByteCount += added
	workspace.changeCount++
	return nil
}

// Release the data and path bytes together.
func (self *gitMemoryWorkspace) Remove(name string) error {
	return self.remove(name, nil)
}

// An empty directory and a regular file can be removed. The previous
// entry stays available to the observer until success is certain.
func (self *gitMemoryWorkspace) remove(name string, activity *gitFileActivity) error {
	held, err := self.held(name)
	if err != nil {
		return err
	}
	workspace := self.workspace
	workspace.stateLock.Lock()
	defer workspace.stateLock.Unlock()
	if workspace.removed {
		return ErrHarnessWorkspaceRemoved
	}
	entry := workspace.entries[held]
	if entry == nil {
		return fs.ErrNotExist
	}
	if held == self.root || entry.directory && self.populated(held) {
		return fs.ErrInvalid
	}
	self.moved([]string{held}, held, "", activity)
	workspace.heldByteCount -= harnessMemoryEntryByteCount(held, entry)
	delete(workspace.entries, held)
	workspace.changeCount++
	return nil
}

// The page keeps no links or executable bit. Git records those modes in
// its index and represents links as ordinary files on this leg (§13.4).
func (self *gitMemoryWorkspace) Symlink(target, name string) error { return errors.ErrUnsupported }

// No entry contains a link.
func (self *gitMemoryWorkspace) Readlink(name string) (string, error) {
	return "", errors.ErrUnsupported
}

// There is no separate executable permission on a memory file.
func (self *gitMemoryWorkspace) Chmod(name string, mode fs.FileMode) error {
	return errors.ErrUnsupported
}
