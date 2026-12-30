//go:build !ios_extension && !sidecar_http

// The store of an outside host's repository in the page Worker's memory (DESIGN-COMPUTE.md §52.2's page row;
// DESIGN-THIRD-PASS.md §57.6): a page has no directory for a store that its agents' worktrees share, so each worktree of an
// outside repository keeps its own, inside its .git, where no file tool of the agent reads or writes.
//
//	cap      what the store holds is the workspace's, under the workspace's one cap
//	sharing  none: no other run and no other worktree reads it, and it goes with the workspace
//	locks    between the calls of one Worker, in the workspace's own state. A file's close drops its lock
//	files    a spool is read while it is written, and written at any place, which the workspace's own files are not
//	keeping  nothing is packed anew or pruned: a run is over long before that pays

package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"time"
)

// Where a worktree in memory keeps its outside repository's store: beside gitBorrowName, the file that says which store a
// worktree borrows, and so under another name than that.
const gitMemoryStoreName = gitUrDirectory + "/own-store"

// The bytes of objects a fetch into memory spools before it packs them: the spool stands beside what it was packed to.
const gitMemoryStoreSpoolByteCount = 8 * 1024 * 1024

// A worktree's file system that keeps the store of its own outside repository.
type gitHostStoreKeeper interface {
	hostStorePlace() gitStorePlace
}

// The store that a worktree keeps for its outside repository, nil where its device keeps them.
func gitOwnHostStore(fileSystem GitFileSystem) gitStorePlace {
	if keeper, ok := fileSystem.(gitHostStoreKeeper); ok {
		return keeper.hostStorePlace()
	}
	return nil
}

// The files of a workspace's stores that are open to write, and the locks on them, by held path.
type gitMemoryStores struct {
	files map[string]*gitMemoryStoreFile
	locks map[string]*gitMemoryStoreLock
}

// Who holds a lock file.
type gitMemoryStoreLock struct {
	sharedCount int
	exclusive   bool
}

// The store of a worktree in memory.
type gitMemoryStorePlace struct {
	worktree *gitMemoryWorkspace
}

// See gitHostStoreKeeper.
func (self *gitMemoryWorkspace) hostStorePlace() gitStorePlace {
	return &gitMemoryStorePlace{worktree: self}
}

// The worktree's name, absolute as a directory's, for what knows a worktree by it: its store, and the clones at work now. No
// other agent's worktree has it.
func (self *gitMemoryWorkspace) directory() string {
	return path.Join("/", self.workspace.id.String(), self.root)
}

// The store's files.
func (self *gitMemoryStorePlace) host() *gitMemoryStoreHost {
	tree := &gitMemoryWorkspace{workspace: self.worktree.workspace, root: path.Join(self.worktree.root, gitMemoryStoreName)}
	return &gitMemoryStoreHost{gitMemoryWorkspace: tree, worktree: self.worktree}
}

// See gitStorePlace.
func (self *gitMemoryStorePlace) storeDirectory() string {
	return path.Join(self.worktree.directory(), gitMemoryStoreName)
}

// See gitStorePlace: its HEAD says the rest of it stands.
func (self *gitMemoryStorePlace) stands() (bool, error) {
	_, err := self.host().Lstat("HEAD")
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// See gitStorePlace.
func (self *gitMemoryStorePlace) open(settings *GitSettings) (*GitStore, error) {
	host := self.host()
	if err := host.MkdirAll(".", 0o700); err != nil {
		return nil, err
	}
	small := *settings
	small.StoreSpoolByteCount = min(small.StoreSpoolByteCount, gitMemoryStoreSpoolByteCount)
	return newGitStore(self.storeDirectory(), host, func() error { return nil }, &small)
}

// The store's file system: the workspace's, with files that are written at any place, times and locks.
type gitMemoryStoreHost struct {
	*gitMemoryWorkspace
	worktree *gitMemoryWorkspace
}

// Notes that a directory's entries changed, by which a store sees that its packs are others now. A file's time is the
// host's own, as on a disk: the store holds it to gitStore.hostClock.
func (self *gitMemoryStoreHost) touch(names ...string) {
	for _, name := range names {
		self.setModTime(name, RealClock{}.Now())
	}
}

// See gitStoreHost. An entry is never changed in place, since a reader may hold it.
func (self *gitMemoryStoreHost) setModTime(name string, at time.Time) error {
	held, err := self.held(name)
	if err != nil {
		return err
	}
	workspace := self.workspace
	workspace.stateLock.Lock()
	defer workspace.stateLock.Unlock()
	entry := workspace.entries[held]
	if entry == nil {
		return fs.ErrNotExist
	}
	timed := *entry
	timed.modTime = at
	workspace.entries[held] = &timed
	if file := workspace.stores.files[held]; file != nil && file.entry == entry {
		file.entry = &timed
	}
	return nil
}

// See gitStoreHost: memory has nothing to make durable.
func (self *gitMemoryStoreHost) syncDirectory(name string) {}

// See gitStoreHost: the one worktree that borrows the store.
func (self *gitMemoryStoreHost) openWorktree(directory string) (GitFileSystem, func() error, error) {
	if directory != self.worktree.directory() {
		return nil, nil, fs.ErrNotExist
	}
	return self.worktree, func() error { return nil }, nil
}

// See GitFileSystem.
func (self *gitMemoryStoreHost) MkdirAll(name string, perm fs.FileMode) error {
	if err := self.gitMemoryWorkspace.MkdirAll(name, perm); err != nil {
		return err
	}
	self.touch(name)
	return nil
}

// See GitFileSystem.
func (self *gitMemoryStoreHost) Rename(oldName string, newName string) error {
	if err := self.gitMemoryWorkspace.Rename(oldName, newName); err != nil {
		return err
	}
	self.touch(path.Dir(oldName), path.Dir(newName))
	return nil
}

// See GitFileSystem.
func (self *gitMemoryStoreHost) Remove(name string) error {
	if err := self.gitMemoryWorkspace.Remove(name); err != nil {
		return err
	}
	self.touch(path.Dir(name))
	return nil
}

// See GitFileSystem: a gitSpoolFile.
func (self *gitMemoryStoreHost) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	made, err := self.gitMemoryWorkspace.Create(name, perm, exclusive)
	if err != nil {
		return nil, err
	}
	made.Close()
	self.touch(name, path.Dir(name))
	held, err := self.held(name)
	if err != nil {
		return nil, err
	}
	workspace := self.workspace
	workspace.stateLock.Lock()
	defer workspace.stateLock.Unlock()
	entry := workspace.entries[held]
	if entry == nil {
		return nil, fs.ErrNotExist
	}
	file := &gitMemoryStoreFile{workspace: workspace, held: held, entry: entry}
	if workspace.stores.files == nil {
		workspace.stores.files = map[string]*gitMemoryStoreFile{}
	}
	workspace.stores.files[held] = file
	return file, nil
}

// See GitFileSystem: a gitPackFile, which of a file still written reads what stands when it is asked.
func (self *gitMemoryStoreHost) Open(name string) (io.ReadCloser, error) {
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
	entry := workspace.entries[held]
	if entry == nil {
		return nil, fs.ErrNotExist
	}
	if entry.directory {
		return nil, fs.ErrInvalid
	}
	file := workspace.stores.files[held]
	if file == nil || file.entry != entry {
		file = &gitMemoryStoreFile{workspace: workspace, held: held, entry: entry, closed: true}
	}
	return &gitMemoryStoreReader{file: file}, nil
}

// Takes the lock without waiting. As a file's of a disk, one the file holds already is let go first.
func (self *gitMemoryStoreHost) lockFile(file GitFile, exclusive bool) (bool, error) {
	held, ok := file.(*gitMemoryStoreFile)
	if !ok {
		return false, errors.ErrUnsupported
	}
	workspace := self.workspace
	workspace.stateLock.Lock()
	defer workspace.stateLock.Unlock()
	if workspace.removed {
		return false, ErrHarnessWorkspaceRemoved
	}
	if held.closed {
		return false, fs.ErrClosed
	}
	held.unlock()
	lock := workspace.stores.locks[held.held]
	if lock == nil {
		lock = &gitMemoryStoreLock{}
	}
	if lock.exclusive || exclusive && 0 < lock.sharedCount {
		return false, nil
	}
	if exclusive {
		lock.exclusive = true
	} else {
		lock.sharedCount += 1
	}
	if workspace.stores.locks == nil {
		workspace.stores.locks = map[string]*gitMemoryStoreLock{}
	}
	workspace.stores.locks[held.held] = lock
	held.lock, held.exclusive = lock, exclusive
	return true, nil
}

// One file of a store, open to write.
type gitMemoryStoreFile struct {
	workspace *harnessMemoryWorkspace
	held      string

	// below the workspace's stateLock
	entry *harnessMemoryEntry
	// where the next Write goes
	offset int64
	closed bool
	// the lock the file holds, nil for none
	lock      *gitMemoryStoreLock
	exclusive bool
}

var _ gitSpoolFile = (*gitMemoryStoreFile)(nil)

// Lets the file's lock go, with the workspace's stateLock held.
func (self *gitMemoryStoreFile) unlock() {
	if self.lock == nil {
		return
	}
	if self.exclusive {
		self.lock.exclusive = false
	} else {
		self.lock.sharedCount -= 1
	}
	if !self.lock.exclusive && self.lock.sharedCount == 0 && self.workspace.stores.locks[self.held] == self.lock {
		delete(self.workspace.stores.locks, self.held)
	}
	self.lock = nil
}

// Nil while the file can be written, with the workspace's stateLock held.
func (self *gitMemoryStoreFile) usable() error {
	if self.workspace.removed {
		return ErrHarnessWorkspaceRemoved
	}
	if self.closed || self.workspace.entries[self.held] != self.entry {
		return fs.ErrClosed
	}
	return nil
}

// Puts data in place of what the file held, with the workspace's stateLock held.
func (self *gitMemoryStoreFile) put(data []byte) {
	workspace := self.workspace
	workspace.heldByteCount += int64(len(data)) - int64(len(self.entry.data))
	workspace.changeCount++
	self.entry = &harnessMemoryEntry{data: data, modTime: RealClock{}.Now()}
	workspace.entries[self.held] = self.entry
}

// The file's bytes as size of them, new ones zero, with the workspace's stateLock held.
func (self *gitMemoryStoreFile) sized(size int64) ([]byte, error) {
	data := self.entry.data
	if size <= int64(len(data)) {
		return data[:size], nil
	}
	if self.workspace.capByteCount-self.workspace.heldByteCount < size-int64(len(data)) {
		return nil, ErrGitWorkspaceFull
	}
	// append clears what a file that was cut short held there
	return append(data, make([]byte, size-int64(len(data)))...), nil
}

// See io.WriterAt.
func (self *gitMemoryStoreFile) WriteAt(data []byte, offset int64) (int, error) {
	self.workspace.stateLock.Lock()
	defer self.workspace.stateLock.Unlock()
	return self.writeAt(data, offset)
}

// See WriteAt, with the workspace's stateLock held.
func (self *gitMemoryStoreFile) writeAt(data []byte, offset int64) (int, error) {
	if err := self.usable(); err != nil {
		return 0, err
	}
	if offset < 0 {
		return 0, fs.ErrInvalid
	}
	heldByteCount := int64(len(self.entry.data))
	if self.workspace.capByteCount < offset {
		return 0, ErrGitWorkspaceFull
	}
	if offset == heldByteCount {
		if self.workspace.capByteCount-self.workspace.heldByteCount < int64(len(data)) {
			return 0, ErrGitWorkspaceFull
		}
		self.put(append(self.entry.data, data...))
		return len(data), nil
	}
	written, err := self.sized(max(heldByteCount, offset+int64(len(data))))
	if err != nil {
		return 0, err
	}
	copy(written[offset:], data)
	self.put(written)
	return len(data), nil
}

// See io.Writer.
func (self *gitMemoryStoreFile) Write(data []byte) (int, error) {
	self.workspace.stateLock.Lock()
	defer self.workspace.stateLock.Unlock()
	n, err := self.writeAt(data, self.offset)
	self.offset += int64(n)
	return n, err
}

// See gitSpoolFile.
func (self *gitMemoryStoreFile) Truncate(size int64) error {
	self.workspace.stateLock.Lock()
	defer self.workspace.stateLock.Unlock()
	if err := self.usable(); err != nil {
		return err
	}
	if size < 0 {
		return fs.ErrInvalid
	}
	data, err := self.sized(size)
	if err != nil {
		return err
	}
	self.put(data)
	return nil
}

// See GitFile: what is written stands at once.
func (self *gitMemoryStoreFile) Sync() error {
	self.workspace.stateLock.Lock()
	defer self.workspace.stateLock.Unlock()
	return self.usable()
}

// See io.Closer.
func (self *gitMemoryStoreFile) Close() error {
	self.workspace.stateLock.Lock()
	defer self.workspace.stateLock.Unlock()
	self.unlock()
	self.closed = true
	if self.workspace.stores.files[self.held] == self {
		delete(self.workspace.stores.files, self.held)
	}
	return nil
}

// One file of a store, open to read.
type gitMemoryStoreReader struct {
	file   *gitMemoryStoreFile
	offset int64
}

var _ gitPackFile = (*gitMemoryStoreReader)(nil)

// See io.ReaderAt.
func (self *gitMemoryStoreReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, fs.ErrInvalid
	}
	self.file.workspace.stateLock.Lock()
	defer self.file.workspace.stateLock.Unlock()
	if self.file.workspace.removed {
		return 0, ErrHarnessWorkspaceRemoved
	}
	data := self.file.entry.data
	if int64(len(data)) <= offset {
		if len(buffer) == 0 {
			return 0, nil
		}
		return 0, io.EOF
	}
	n := copy(buffer, data[offset:])
	if n < len(buffer) {
		return n, io.EOF
	}
	return n, nil
}

// See io.Reader.
func (self *gitMemoryStoreReader) Read(buffer []byte) (int, error) {
	n, err := self.ReadAt(buffer, self.offset)
	self.offset += int64(n)
	if 0 < n {
		err = nil
	}
	return n, err
}

// See gitPackFile.
func (self *gitMemoryStoreReader) Stat() (fs.FileInfo, error) {
	self.file.workspace.stateLock.Lock()
	defer self.file.workspace.stateLock.Unlock()
	return harnessMemoryInfo(self.file.held, self.file.entry), nil
}

// See io.Closer.
func (self *gitMemoryStoreReader) Close() error { return nil }
