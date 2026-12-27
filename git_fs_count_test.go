//go:build !ios_extension && !sidecar_http

// A worktree's file system that counts what a command reads through it, so a cost is asserted in operations and never
// in time (the third pass's Tests section; MANY-9 to MANY-11).

package sidecar

import (
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
)

// The counts over another file system. Safe for concurrent use as that one is.
type gitCountingFileSystem struct {
	GitFileSystem

	stateLock sync.Mutex
	// The names opened to read, in order, each as often as it was opened.
	opened []string
	// The directories listed.
	listed []string
}

// See GitFileSystem.
func (self *gitCountingFileSystem) Open(name string) (io.ReadCloser, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.opened = append(self.opened, path.Clean(name))
	}()
	return self.GitFileSystem.Open(name)
}

// See GitFileSystem.
func (self *gitCountingFileSystem) ReadDir(name string) ([]fs.DirEntry, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.listed = append(self.listed, path.Clean(name))
	}()
	return self.GitFileSystem.ReadDir(name)
}

// Forgets the counts so far.
func (self *gitCountingFileSystem) reset() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.opened, self.listed = nil, nil
}

// The worktree files opened since the reset, which are the ones hashed or compared.
func (self *gitCountingFileSystem) openedFiles() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	files := []string{}
	for _, name := range self.opened {
		if name != ".git" && !strings.HasPrefix(name, ".git/") {
			files = append(files, name)
		}
	}
	return files
}

// How many times an object was opened since the reset.
func (self *gitCountingFileSystem) openedObjectCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, name := range self.opened {
		if strings.HasPrefix(name, gitObjectsDirectory+"/") {
			count += 1
		}
	}
	return count
}
