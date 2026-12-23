//go:build !ios_extension && !sidecar_http

// A checkout's files copied on write (DESIGN-COMPUTE §52.2's files row): where another worktree of the repo on this
// device already holds a file the checkout writes, the new one shares its blocks, by clonefile on APFS and by FICLONE
// on btrfs and XFS with reflink, until either changes. Everywhere else a checkout writes every file.
//
//	sources   the worktrees registered with the device's store (git_store.go), those seen last first, at most
//	          StoreCloneSourceCount; each one's index says which blob it checked out at a path
//	trust     none. A person or an agent may have changed the file since, so what was cloned is read back and held to
//	          the blob's oid before it is given its name, and is written from the blob where it differs. The blob
//	          itself was opened first, admitted and tainted as for any checkout (git_admission.go), so a clone never
//	          stands in for a fetch and its taint
//	failure   a file system that cannot clone is asked once a checkout
//
// Not safe for concurrent use: one checkout's.

package sidecar

import (
	"cmp"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// A file system whose files may share blocks with another's of the host.
type gitFileCloner interface {
	// Makes name, which must not stand, a copy on write of source, byteCount bytes: false where the file system cannot,
	// with nothing made.
	cloneFile(source *os.File, name string, perm fs.FileMode, byteCount int64) (bool, error)
}

// See gitFileCloner.
func (self *gitOsFileSystem) cloneFile(source *os.File, name string, perm fs.FileMode, byteCount int64) (bool, error) {
	if self.budget != nil {
		if err := self.budget.Reserve(byteCount); err != nil {
			return false, err
		}
	}
	cloned, err := gitCloneFile(source, self.root, gitOsName(name), perm)
	if !cloned && self.budget != nil {
		self.budget.Release(byteCount)
	}
	return cloned, err
}

// One worktree a checkout may clone files of.
type gitCloneSource struct {
	fileSystem *gitOsFileSystem
	close      func() error
	pathOids   map[string]EvsGitOid
}

// The worktrees a checkout clones files of, opened at its first file.
type gitCloneSources struct {
	// The registered worktrees' directories, the likeliest first.
	directories func() []string
	settings    *GitSettings
	opened      bool
	sources     []*gitCloneSource
	// The file system refused a clone.
	refused bool
}

// The directories of the other worktrees that borrow the repository's store, those seen last first.
func (self *GitRepository) cloneDirectories() []string {
	if self.borrow == nil || self.objects.lent == nil {
		return nil
	}
	registered, err := self.objects.lent.worktrees()
	if err != nil {
		return nil
	}
	worktrees := []*gitStoreWorktree{}
	for _, worktree := range registered {
		// a linked worktree clones its main one's files too
		if worktree != nil && (filepath.Clean(worktree.Directory) != self.borrow.directory || gitLinkedNameOf(self.fileSystem) != "") {
			worktrees = append(worktrees, worktree)
		}
	}
	slices.SortFunc(worktrees, func(a *gitStoreWorktree, b *gitStoreWorktree) int {
		return cmp.Or(cmp.Compare(b.SeenMs, a.SeenMs), cmp.Compare(a.Directory, b.Directory))
	})
	directories := []string{}
	for _, worktree := range worktrees {
		directories = append(directories, worktree.Directory)
	}
	return directories
}

// Opens the sources, once.
func (self *gitCloneSources) open() {
	if self.opened {
		return
	}
	self.opened = true
	for _, directory := range self.directories() {
		if self.settings.StoreCloneSourceCount <= len(self.sources) {
			return
		}
		opened, closeFileSystem, err := NewGitOsFileSystem(directory, nil)
		if err != nil {
			continue
		}
		index, err := newGitWorktree(opened, self.settings, nil, &GitWorktreeHabits{}).ReadIndex()
		if err != nil {
			closeFileSystem()
			continue
		}
		source := &gitCloneSource{fileSystem: opened.(*gitOsFileSystem), close: closeFileSystem, pathOids: map[string]EvsGitOid{}}
		for _, entry := range index.Entries {
			if EvsGitCanonMode(entry.Mode) == EvsGitModeFile || entry.Mode == EvsGitModeExecutable {
				source.pathOids[entry.Path] = entry.Oid
			}
		}
		self.sources = append(self.sources, source)
	}
}

// Closes the sources.
func (self *gitCloneSources) Close() {
	for _, source := range self.sources {
		source.close()
	}
	self.sources, self.opened, self.refused = nil, false, false
}

// Makes temp, which must not stand, a clone of a file that is the blob oid of size bytes: false where none is, with
// nothing left at temp.
func (self *gitCloneSources) clone(fileSystem GitFileSystem, temp string, name string, perm fs.FileMode, oid EvsGitOid, size int64) (bool, error) {
	cloner, ok := fileSystem.(gitFileCloner)
	if !ok || self.refused || size < self.settings.StoreCloneByteCount {
		return false, nil
	}
	self.open()
	for _, source := range self.sources {
		if held, found := source.pathOids[name]; !found || held != oid {
			continue
		}
		// never waits on a pipe that stands in the file's place
		file, err := source.fileSystem.root.OpenFile(gitOsName(name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() != size {
			file.Close()
			continue
		}
		cloned, err := cloner.cloneFile(file, temp, perm, size)
		file.Close()
		if err != nil {
			return false, err
		}
		if !cloned {
			self.refused = true
			return false, nil
		}
		if gitFileIs(fileSystem, temp, oid, size) {
			return true, nil
		}
		if err := fileSystem.Remove(temp); err != nil {
			return false, err
		}
	}
	return false, nil
}

// Whether the file at name is the blob oid of size bytes.
func gitFileIs(fileSystem GitFileSystem, name string, oid EvsGitOid, size int64) bool {
	file, err := fileSystem.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	objectHash := newEvsGitObjectHash(evsGitBlobKind, size)
	copied, err := io.Copy(objectHash, io.LimitReader(file, size+1))
	return err == nil && copied == size && EvsGitOid(objectHash.Sum(nil)) == oid
}
