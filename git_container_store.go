//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The store inside an agents' container (DESIGN-COMPUTE §52.2, its enclave row; D-JJ-1): one packed store per repo at
// gitContainerStoreRoot, borrowed by every worktree the container's agents make, as a device's is by its own. Its files
// are reached by the frames of the call's worker (git_container_pipe.go), marked as the store's, so the daemon opens no
// path of its own for them and the container none of the daemon's.
//
//	trust     every run in a container is tainted before its worker starts, and the container's agents write its files as
//	          they please, so the store is a guest's like the worktree: each object is held to its oid as it is read, and
//	          its replay states are hints (git_fetch.go)
//	packing   by the daemon's writer, at the end of the command that passed a threshold: nothing else runs for a container
//	keeping   nothing is pruned, since this host cannot look at the worktrees that borrow it. The store goes with the
//	          container

package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"time"
)

// Where the container keeps its stores.
const gitContainerStoreRoot = "/var/lib/ur/git"

// The most a frame may move a file's end or its place to.
const gitPipeOffsetLimit = 1 << 50

// A repo's store in the container of a call's worker.
type gitContainerStorePlace struct {
	files *gitPipeFS
	name  string
}

// The place of a repo's store in the container the file system is of.
func (self *gitPipeFS) storePlace(repoId Id) gitStorePlace {
	return &gitContainerStorePlace{files: self, name: repoId.String()}
}

// The place of an outside repository's store there, which goes with the container as the others do.
func (self *gitPipeFS) hostStorePlaceOf(name string) gitStorePlace {
	return &gitContainerStorePlace{files: self, name: gitHostStoreName(name)}
}

// See gitStorePlace: a directory of the container, never opened here.
func (self *gitContainerStorePlace) storeDirectory() string {
	return path.Join(self.files.storeRoot, self.name+evsLocalBareRepoExtension)
}

// See gitStorePlace.
func (self *gitContainerStorePlace) stands() (bool, error) {
	err := self.files.send(&gitPipeFrame{Op: "store", Name: self.name})
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// See gitStorePlace.
func (self *gitContainerStorePlace) open(settings *GitSettings) (*GitStore, error) {
	if err := self.files.send(&gitPipeFrame{Op: "store", Name: self.name, Exclusive: true}); err != nil {
		return nil, err
	}
	// a guest wrote it, so nothing in it is read past the limits of a file; and one pipe answers one read at a time
	guest := *settings
	guest.StoreObjectByteCount, guest.PackWorkerCount = 0, 1
	return newGitStore(self.storeDirectory(), &gitContainerStoreHost{files: self.files}, func() error { return nil }, &guest)
}

// The store's files, each frame of theirs marked.
type gitContainerStoreHost struct {
	files *gitPipeFS
}

// See GitFileSystem.
func (self *gitContainerStoreHost) Lstat(name string) (fs.FileInfo, error) {
	return self.files.lstat(name, true)
}

// See GitFileSystem.
func (self *gitContainerStoreHost) Open(name string) (io.ReadCloser, error) {
	return self.files.open(&gitPipeFrame{Op: "open", Name: name, Store: true})
}

// See GitFileSystem.
func (self *gitContainerStoreHost) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	return self.files.open(&gitPipeFrame{Op: "create", Name: name, Perm: perm, Exclusive: exclusive, Store: true})
}

// See GitFileSystem.
func (self *gitContainerStoreHost) Rename(oldName string, newName string) error {
	return self.files.send(&gitPipeFrame{Op: "rename", Name: oldName, Other: newName, Store: true})
}

// See GitFileSystem.
func (self *gitContainerStoreHost) Remove(name string) error {
	return self.files.send(&gitPipeFrame{Op: "remove", Name: name, Store: true})
}

// See GitFileSystem.
func (self *gitContainerStoreHost) MkdirAll(name string, perm fs.FileMode) error {
	return self.files.send(&gitPipeFrame{Op: "mkdir", Name: name, Perm: perm, Store: true})
}

// See GitFileSystem.
func (self *gitContainerStoreHost) ReadDir(name string) ([]fs.DirEntry, error) {
	return self.files.readDir(name, true)
}

// See GitFileSystem: a store holds no links.
func (self *gitContainerStoreHost) Symlink(target string, name string) error {
	return errGitPipe
}

// See GitFileSystem and Symlink.
func (self *gitContainerStoreHost) Readlink(name string) (string, error) {
	return "", errGitPipe
}

// See GitFileSystem.
func (self *gitContainerStoreHost) Chmod(name string, mode fs.FileMode) error {
	return self.files.send(&gitPipeFrame{Op: "chmod", Name: name, Perm: mode.Perm(), Store: true})
}

// See gitStoreHost.
func (self *gitContainerStoreHost) lockFile(file GitFile, exclusive bool) (bool, error) {
	held, ok := file.(*gitPipeFile)
	if !ok {
		return false, errors.ErrUnsupported
	}
	err := self.files.send(&gitPipeFrame{Op: "lock", Handle: held.id, Exclusive: exclusive})
	if errors.Is(err, errGitPipeHeld) {
		return false, nil
	}
	return err == nil, err
}

// See gitStoreHost.
func (self *gitContainerStoreHost) syncDirectory(name string) {
	self.files.send(&gitPipeFrame{Op: "syncdir", Name: name, Store: true})
}

// See gitStoreHost.
func (self *gitContainerStoreHost) setModTime(name string, at time.Time) error {
	return self.files.send(&gitPipeFrame{Op: "settime", Name: name, Offset: at.UnixNano(), Store: true})
}

// See gitStoreHost: a directory of the container's is none of this host's, so its worktrees are never looked at here.
func (self *gitContainerStoreHost) openWorktree(directory string) (GitFileSystem, func() error, error) {
	return nil, nil, errors.ErrUnsupported
}

// See io.ReaderAt.
func (self *gitPipeFile) ReadAt(buffer []byte, offset int64) (int, error) {
	read := 0
	for read < len(buffer) {
		reply, err := self.fs.exchange(&gitPipeFrame{Op: "readat", Handle: self.id, Offset: offset + int64(read), Count: min(len(buffer)-read, gitPipeChunk)}, nil)
		if err != nil {
			return read, err
		}
		read += copy(buffer[read:], reply.Data)
	}
	return read, nil
}

// See io.WriterAt.
func (self *gitPipeFile) WriteAt(data []byte, offset int64) (int, error) {
	written := 0
	for written < len(data) {
		end := min(len(data), written+gitPipeChunk)
		if err := self.fs.send(&gitPipeFrame{Op: "writeat", Handle: self.id, Offset: offset + int64(written), Data: data[written:end]}); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

// See gitSpoolFile.
func (self *gitPipeFile) Truncate(size int64) error {
	return self.fs.send(&gitPipeFrame{Op: "truncate", Handle: self.id, Offset: size})
}

// See gitPackFile.
func (self *gitPipeFile) Stat() (fs.FileInfo, error) {
	reply, err := self.fs.exchange(&gitPipeFrame{Op: "statfile", Handle: self.id, Name: "file"}, nil)
	if err != nil {
		return nil, err
	}
	return reply.Info, nil
}
