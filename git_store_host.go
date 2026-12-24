//go:build !ios_extension && !sidecar_http

// Where a repo's store stands (git_store.go), and what a store asks of it beyond a file system: a lock on an open file, a
// directory's renames made durable, a file's time set, and a registered worktree opened. A device's stands in a directory
// of this host; one inside an enclave's container is reached through its worker alone (git_container_store.go), so no path
// a container names is ever opened here.

package sidecar

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// The file system a store stands in, names relative to its bare repository.
type gitStoreHost interface {
	GitFileSystem
	// Locks an open file of the host's, shared or exclusive, without waiting: false where another holds it. Its close
	// drops the lock.
	lockFile(file GitFile, exclusive bool) (bool, error)
	// Makes a directory's renames durable where the host can, best effort: after a lost rename the objects are fetched
	// again.
	syncDirectory(name string)
	setModTime(name string, at time.Time) error
	// A registered worktree's files: fs.ErrNotExist where no repository stands there.
	openWorktree(directory string) (GitFileSystem, func() error, error)
}

// The store of a repository's repo, before it is opened.
type gitStorePlace interface {
	// Its absolute directory, as the worktree's alternates name it.
	storeDirectory() string
	// Whether one stands.
	stands() (bool, error)
	// Opens it, made where none stands.
	open(settings *GitSettings) (*GitStore, error)
}

// A file written at any place, and shortened.
type gitSpoolFile interface {
	GitFile
	io.WriterAt
	Truncate(size int64) error
}

// A store in a directory of this host.
type gitStoreOsPlace struct {
	directory string
}

// See gitStorePlace.
func (self *gitStoreOsPlace) storeDirectory() string {
	return self.directory
}

// See gitStorePlace: its HEAD says the rest of it stands.
func (self *gitStoreOsPlace) stands() (bool, error) {
	_, err := os.Stat(filepath.Join(self.directory, "HEAD"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, gitPathlessError(err)
}

// See gitStorePlace.
func (self *gitStoreOsPlace) open(settings *GitSettings) (*GitStore, error) {
	return openGitStore(self.directory, settings)
}

// A directory of this host.
type gitStoreOsHost struct {
	GitFileSystem
	directory string
}

// See gitStoreHost.
func (self *gitStoreOsHost) lockFile(file GitFile, exclusive bool) (bool, error) {
	held, ok := file.(*os.File)
	if !ok {
		return false, errors.ErrUnsupported
	}
	return gitLockFile(held, exclusive)
}

// See gitStoreHost: a directory opens to sync on Unix.
func (self *gitStoreOsHost) syncDirectory(name string) {
	file, err := os.Open(filepath.Join(self.directory, filepath.FromSlash(name)))
	if err != nil {
		return
	}
	defer file.Close()
	file.Sync()
}

// See gitStoreHost.
func (self *gitStoreOsHost) setModTime(name string, at time.Time) error {
	return os.Chtimes(filepath.Join(self.directory, filepath.FromSlash(name)), at, at)
}

// See gitStoreHost.
func (self *gitStoreOsHost) openWorktree(directory string) (GitFileSystem, func() error, error) {
	if _, err := os.Lstat(filepath.Join(directory, ".git")); err != nil {
		return nil, nil, gitPathlessError(err)
	}
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(directory, nil)
	return fileSystem, closeFileSystem, gitPathlessError(err)
}

// A fetch or a clone a full disk stopped before any of it showed, in the same words on every system and naming no path.
// What was packed by then stays in the store, reached by nothing.
type gitNothingAddedError struct {
	cause error
}

// See error.
func (self *gitNothingAddedError) Error() string {
	return ErrGitDiskFull.Error() + ": nothing was added; free some space and run the command again"
}

// ErrGitDiskFull and the system's own error.
func (self *gitNothingAddedError) Unwrap() []error {
	return []error{ErrGitDiskFull, self.cause}
}

// Whether a full disk is what err says, this system's own or a container's.
func gitDiskFull(err error) bool {
	return errors.Is(err, ErrGitDiskFull) || gitOsDiskFull(err)
}

// err, as a gitNothingAddedError where a full disk is what stopped the command.
func gitNothingAdded(err error) error {
	worded := (*gitNothingAddedError)(nil)
	if errors.As(err, &worded) || !gitDiskFull(err) {
		return err
	}
	return &gitNothingAddedError{cause: err}
}

// err with no path of this host, which an agent or a log would read (I-13).
func gitPathlessError(err error) error {
	if held := (*fs.PathError)(nil); errors.As(err, &held) {
		return fmt.Errorf("git: the device's store: %w", held.Err)
	}
	return err
}
