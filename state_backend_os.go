//go:build !js && !ios_extension

// A SidecarStoreBackend over OS files, for desktops and for an app's StateDir. Temp files all sit in
// <state>/tmp, so a kill leaves them in one place to sweep, as it does each network's scratch files, in
// <state>/net/<network_id>/.scratch (state_dir.go). js has no files, and the page Worker's main brings
// IndexedDB instead (§18.10).
//
// <state> and everything under it is the user's alone: 0700 directories and 0600 files.

package sidecar

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

// Where temp files go, inside <state>.
const osBackendTempDirectoryName = "tmp"

// What osStoreBackend's directories and files are made with.
const (
	osBackendDirectoryMode fs.FileMode = 0o700
	osBackendFileMode      fs.FileMode = 0o600
)

// A backend rooted at §5.9's <state>, or an app's StateDir, which it makes if it has to.
func NewSidecarOsBackend(directory string) (SidecarStoreBackend, error) {
	backend, err := newSidecarOsBackend(directory, syncOsDirectory)
	if err != nil {
		return nil, err
	}
	return backend, nil
}

// Initializes the state path with the backend's directory sync operation.
func newSidecarOsBackend(directory string, directorySync func(string) error) (*osStoreBackend, error) {
	if !filepath.IsAbs(directory) {
		return nil, errors.New("a state directory must be absolute")
	}
	directory = filepath.Clean(directory)
	backend := &osStoreBackend{
		directory:     directory,
		tempDirectory: filepath.Join(directory, osBackendTempDirectoryName),
		directorySync: directorySync,
	}
	if err := backend.useDirectory(backend.tempDirectory, true, nil); err != nil {
		return nil, err
	}
	return backend, nil
}

// Files under one directory, safe for concurrent use. One recently synced ancestor chain is
// retained per backend. A new backend verifies the durable directory entries it uses again.
type osStoreBackend struct {
	directory       string
	tempDirectory   string
	directorySync   func(string) error
	syncedDirectory atomic.Pointer[osStoreSyncedDirectory]
}

// An immutable chain of verified directory entries for one version of the native namespace.
type osStoreSyncedDirectory struct {
	path       string
	info       fs.FileInfo
	parent     *osStoreSyncedDirectory
	generation uint64
}

// Coordinates directory removal across backends in the process. A durable rename or append opens
// its path while directories stay in place.
var osStoreDirectoryNamespace struct {
	stateLock  sync.RWMutex
	generation uint64
}

// The OS path of path, refusing one that would leave the directory. The layers above only build
// clean paths, so this answers a bug, not an input.
func (self *osStoreBackend) osPath(storePath string) (string, error) {
	osPath := filepath.FromSlash(storePath)
	if !filepath.IsLocal(osPath) {
		return "", ErrSidecarStoreName
	}
	return filepath.Join(self.directory, osPath), nil
}

// Answers ErrSidecarStoreAbsent only for a file that is not there.
func (self *osStoreBackend) Open(storePath string) (io.ReadCloser, error) {
	osPath, err := self.osPath(storePath)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(osPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrSidecarStoreAbsent
	}
	if err != nil {
		return nil, storeFault(err)
	}
	return &osStoreReader{file: file}, nil
}

// A new 0600 file in <state>/tmp.
func (self *osStoreBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := os.CreateTemp(self.tempDirectory, "write-")
	if err != nil {
		return nil, storeFault(err)
	}
	return &osStoreFile{backend: self, file: file}, nil
}

// fsyncs the directory holding path. A directory that is not there holds no entry to make durable: a removal from it
// removed nothing, which Remove answers nil for, so its sync answers nil too (a sealed removal syncs after it).
func (self *osStoreBackend) SyncDirectory(storePath string) error {
	osPath, err := self.osPath(storePath)
	if err != nil {
		return err
	}
	directory := filepath.Dir(osPath)
	if err := self.directorySync(directory); err != nil {
		if _, statErr := os.Lstat(directory); errors.Is(statErr, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return nil
}

// Windows opens no directory for fsync, and NTFS journals the rename itself.
func syncOsDirectory(directory string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	file, err := os.Open(directory)
	if err != nil {
		return storeFault(err)
	}
	defer file.Close()
	if err := file.Sync(); err != nil {
		return storeFault(err)
	}
	return nil
}

// Removes the named path.
func (self *osStoreBackend) Remove(storePath string) error {
	osPath, err := self.osPath(storePath)
	if err != nil {
		return err
	}
	if err := removeOsStorePath(osPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return storeFault(err)
	}
	return nil
}

// Removes one component directory with the OS's batched traversal. As with directory removals
// in Remove, invalidate cached namespace checks when the directory structure may have changed.
func (self *osStoreBackend) RemoveDirectory(storePath string) error {
	osPath, err := self.osPath(storePath)
	if err != nil {
		return err
	}
	osStoreDirectoryNamespace.stateLock.Lock()
	defer osStoreDirectoryNamespace.stateLock.Unlock()
	info, err := os.Lstat(osPath)
	if errors.Is(err, fs.ErrNotExist) {
		// The last attempt may have removed the subtree and failed to sync the
		// parent. A never-created subtree can also have no parent at all.
		parent := filepath.Dir(osPath)
		info, err := os.Lstat(parent)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return storeFault(err)
		}
		if !info.IsDir() {
			return ErrSidecarStoreFailed
		}
		return self.directorySync(parent)
	}
	if err != nil {
		return storeFault(err)
	}
	if !info.IsDir() {
		return ErrSidecarStoreFailed
	}
	osStoreDirectoryNamespace.generation++
	if err := os.RemoveAll(osPath); err != nil {
		return storeFault(err)
	}
	return self.directorySync(filepath.Dir(osPath))
}

// File unlinks leave the directory namespace alone. A removal that can also remove a
// directory retires the cached proofs on success, while holding the namespace write lock.
func removeOsStorePath(path string) error {
	for {
		err := syscall.Unlink(path)
		if err == nil || (runtime.GOOS != "windows" && errors.Is(err, fs.ErrNotExist)) {
			return err
		}
		if err != syscall.EINTR {
			break
		}
	}
	osStoreDirectoryNamespace.stateLock.Lock()
	defer osStoreDirectoryNamespace.stateLock.Unlock()
	// Keep os.Remove's path conversion and read-only file behavior on Windows.
	if err := os.Remove(path); err != nil {
		return err
	}
	osStoreDirectoryNamespace.generation++
	return nil
}

// Counts a flat directory one batch at a time. WalkDir would first sort every entry in memory.
func (self *osStoreBackend) CountFlatFiles(ctx context.Context, directory string, pageCount int) (int, error) {
	if pageCount <= 0 {
		return 0, ErrSidecarStoreFailed
	}
	name, err := self.osPath(directory)
	if err != nil {
		return 0, err
	}
	dir, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, ctx.Err()
	}
	if err != nil {
		return 0, storeFault(err)
	}
	defer dir.Close()
	count := 0
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		entries, err := dir.ReadDir(pageCount)
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				return 0, ErrSidecarStoreFailed
			}
			count++
		}
		if err == io.EOF {
			return count, nil
		}
		if err != nil {
			return 0, storeFault(err)
		}
	}
}

// Walks from the deepest directory the prefix fixes, so a listing of one directory never walks the
// whole state.
func (self *osStoreBackend) List(prefix string) ([]SidecarStoreEntry, error) {
	root := self.directory
	if directory := path.Dir(prefix); directory != "." {
		osPath, err := self.osPath(directory)
		if err != nil {
			return nil, err
		}
		root = osPath
	}
	entries := []SidecarStoreEntry{}
	walked := func(osPath string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if osPath == self.tempDirectory {
			return fs.SkipDir
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(self.directory, osPath)
		if err != nil {
			return err
		}
		storePath := filepath.ToSlash(relative)
		if !strings.HasPrefix(storePath, prefix) {
			return nil
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			// a file replaced or removed during the walk
			return nil
		}
		if err != nil {
			return err
		}
		entries = append(entries, SidecarStoreEntry{Name: storePath, ByteCount: info.Size()})
		return nil
	}
	if err := filepath.WalkDir(root, walked); err != nil {
		return nil, storeFault(err)
	}
	slices.SortFunc(entries, func(a SidecarStoreEntry, b SidecarStoreEntry) int {
		return strings.Compare(a.Name, b.Name)
	})
	return entries, nil
}

// Walks just one directory, reading a bounded batch of names at a time.
func (self *osStoreBackend) WalkDirectFiles(directory string, visit func(string) error) error {
	target, err := self.osPath(directory)
	if err != nil {
		return err
	}
	dir, err := os.Open(target)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return storeFault(err)
	}
	defer dir.Close()
	for {
		entries, err := dir.ReadDir(sidecarStoreDirectFileBatch)
		for _, entry := range entries {
			if !entry.IsDir() {
				if err := visit(entry.Name()); err != nil {
					return err
				}
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return storeFault(err)
		}
	}
}

// Empties <state>/tmp, each entry one that a killed run left (temporaryDirectory), a file a writer never finished among
// them, nothing having renamed it out, and takes away each network's scratch directory, whose files no restart reads.
// Nothing is synced: a power cut that puts a file back leaves one the next start sweeps again.
func (self *osStoreBackend) RemoveTemp() error {
	entries, err := os.ReadDir(self.tempDirectory)
	if err != nil {
		return storeFault(err)
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(self.tempDirectory, entry.Name())); err != nil {
			return storeFault(err)
		}
	}
	scratchDirectories, err := filepath.Glob(filepath.Join(self.directory, networkTreeName, "*", networkScratchName))
	if err != nil {
		return storeFault(err)
	}
	for _, directory := range scratchDirectories {
		if err := os.RemoveAll(directory); err != nil {
			return storeFault(err)
		}
	}
	return nil
}

// See SidecarStoreLogBackend.
func (self *osStoreBackend) WriteUnsynced(storePath string, content []byte) error {
	osPath, err := self.osPath(storePath)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(self.tempDirectory, "write-")
	if err != nil {
		return storeFault(err)
	}
	_, err = file.Write(content)
	if err := errors.Join(err, file.Close()); err != nil {
		os.Remove(file.Name())
		return storeFault(err)
	}
	// keeps a directory removal out from between the two
	osStoreDirectoryNamespace.stateLock.RLock()
	defer osStoreDirectoryNamespace.stateLock.RUnlock()
	err = os.Rename(file.Name(), osPath)
	if errors.Is(err, fs.ErrNotExist) {
		// the first file of its directory
		if err = os.MkdirAll(filepath.Dir(osPath), osBackendDirectoryMode); err == nil {
			err = os.Rename(file.Name(), osPath)
		}
	}
	if err != nil {
		os.Remove(file.Name())
		return storeFault(err)
	}
	return nil
}

// See SidecarStoreLogBackend. Files first, then each directory once, up to the state's own.
func (self *osStoreBackend) SyncFiles(storePaths []string) error {
	directories := map[string]bool{}
	for _, storePath := range storePaths {
		osPath, err := self.osPath(storePath)
		if err != nil {
			return err
		}
		if err := syncOsFile(osPath); err != nil {
			return err
		}
		for directory := filepath.Dir(osPath); !directories[directory]; directory = filepath.Dir(directory) {
			directories[directory] = true
			if directory == self.directory {
				break
			}
		}
	}
	for directory := range directories {
		if err := self.directorySync(directory); err != nil {
			if _, statErr := os.Lstat(directory); errors.Is(statErr, fs.ErrNotExist) {
				// nothing under it, and its parent is synced here too
				continue
			}
			return err
		}
	}
	return nil
}

// fsyncs the file at path, which a removed one needs none of. Windows flushes only through a handle that may write.
func syncOsFile(path string) error {
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return storeFault(err)
	}
	defer file.Close()
	if err := file.Sync(); err != nil {
		return storeFault(err)
	}
	return nil
}

// Publishes a durable path's directories before opening its appender. O_EXCL settles which opener
// made the file.
func (self *osStoreBackend) OpenAppend(storePath string) (SidecarStoreBackendAppendFile, bool, error) {
	osPath, err := self.osPath(storePath)
	if err != nil {
		return nil, false, err
	}
	var file *os.File
	created := false
	err = self.useDirectory(filepath.Dir(osPath), false, func() error {
		var err error
		file, err = os.OpenFile(osPath, os.O_WRONLY|os.O_APPEND, osBackendFileMode)
		if err == nil || !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		file, err = os.OpenFile(osPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, osBackendFileMode)
		if errors.Is(err, fs.ErrExist) {
			file, err = os.OpenFile(osPath, os.O_WRONLY|os.O_APPEND, osBackendFileMode)
			return err
		}
		created = err == nil
		return err
	})
	if err != nil {
		return nil, false, storeFault(err)
	}
	return &osAppendFile{file: file}, created, nil
}

// A file opened O_APPEND, whose errors lose their path.
type osAppendFile struct {
	file   *os.File
	closed bool
}

// Appends p.
func (self *osAppendFile) Write(p []byte) (int, error) {
	n, err := self.file.Write(p)
	if err != nil {
		return n, storeFault(err)
	}
	return n, nil
}

// Stats the open file, so a rename over its path does not change the answer.
func (self *osAppendFile) Size() (int64, error) {
	info, err := self.file.Stat()
	if err != nil {
		return 0, storeFault(err)
	}
	return info.Size(), nil
}

// ftruncate, after which O_APPEND writes land at the new end.
func (self *osAppendFile) Truncate(byteCount int64) error {
	if err := truncateAppendFile(self.file, byteCount); err != nil {
		return storeFault(err)
	}
	return nil
}

// fsyncs the file, which on darwin is F_FULLFSYNC.
func (self *osAppendFile) Sync() error {
	if err := self.file.Sync(); err != nil {
		return storeFault(err)
	}
	return nil
}

// Closes the file once.
func (self *osAppendFile) Close() error {
	if self.closed {
		return nil
	}
	self.closed = true
	if err := self.file.Close(); err != nil {
		return storeFault(err)
	}
	return nil
}

// Checks the access needed to open a directory for fsync before creating an entry there.
func probeOsDirectory(directory string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	file, err := os.Open(directory)
	if err != nil {
		return err
	}
	return file.Close()
}

// The first visible ancestor on initialization may be the directory a previous attempt created
// and failed to publish. With no access to its parent, the host provisions the ancestor.
func (self *osStoreBackend) syncBootstrapAncestor(directory string) error {
	parent := filepath.Dir(directory)
	if parent == directory {
		return nil
	}
	if err := probeOsDirectory(parent); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil
		}
		return storeFault(err)
	}
	return self.directorySync(parent)
}

// Prepares the directories for a native rename or open, then performs that operation. The read
// lock protects durable directory entries across verification and the native operation. Only
// the native operations run under this lock, with no nested namespace locks. Scratch files need
// no such guard, and only missing shared ancestors outside scratch need a sync on their path.
func (self *osStoreBackend) useDirectory(directory string, initializing bool, use func() error) error {
	type directoryEntry struct {
		path string
		info fs.FileInfo
	}
	relative, err := filepath.Rel(self.directory, directory)
	scratch := err == nil && isNetworkScratchPath(filepath.ToSlash(relative)+"/")
	var generation uint64
	var cached *osStoreSyncedDirectory
	if !scratch {
		osStoreDirectoryNamespace.stateLock.RLock()
		defer osStoreDirectoryNamespace.stateLock.RUnlock()
		generation = osStoreDirectoryNamespace.generation
		if synced := self.syncedDirectory.Load(); synced != nil && synced.generation == generation {
			cached = synced
		}
	}
	entries := []directoryEntry{}
	var syncedParent *osStoreSyncedDirectory
walk:
	for current := directory; ; current = filepath.Dir(current) {
		info, err := os.Stat(current)
		if err == nil {
			if !info.IsDir() {
				return ErrSidecarStoreFailed
			}
			if initializing && len(entries) > 0 && entries[0].info == nil {
				if err := self.syncBootstrapAncestor(current); err != nil {
					return err
				}
				break
			}
			if scratch || current == self.directory {
				break
			}
			for synced := cached; synced != nil; synced = synced.parent {
				if synced.path == current && os.SameFile(synced.info, info) {
					syncedParent = synced
					break walk
				}
			}
			relative, err := filepath.Rel(self.directory, current)
			if err != nil || !filepath.IsLocal(relative) {
				break
			}
		} else if !errors.Is(err, fs.ErrNotExist) || filepath.Dir(current) == current {
			return storeFault(err)
		}
		entries = append(entries, directoryEntry{path: current, info: info})
	}
	for _, entry := range slices.Backward(entries) {
		current, info := entry.path, entry.info
		parent := filepath.Dir(current)
		if info == nil {
			if initializing {
				if err := probeOsDirectory(parent); err != nil {
					return storeFault(err)
				}
			}
			if err := os.Mkdir(current, osBackendDirectoryMode); err != nil && !errors.Is(err, fs.ErrExist) {
				return storeFault(err)
			}
			var err error
			info, err = os.Stat(current)
			if err != nil {
				return storeFault(err)
			}
			if !info.IsDir() {
				return ErrSidecarStoreFailed
			}
		}
		relative, err := filepath.Rel(self.directory, current)
		if err == nil && isNetworkScratchPath(filepath.ToSlash(relative)+"/") {
			continue
		}
		if err := self.directorySync(parent); err != nil {
			return err
		}
		if !scratch && err == nil && relative != "." && filepath.IsLocal(relative) {
			syncedParent = &osStoreSyncedDirectory{
				path:       current,
				info:       info,
				parent:     syncedParent,
				generation: generation,
			}
			self.syncedDirectory.Store(syncedParent)
		}
	}
	if use != nil {
		return use()
	}
	return nil
}

// A file open for reading, whose errors lose their path.
type osStoreReader struct {
	file *os.File
}

// Passes an end of file through as it is.
func (self *osStoreReader) Read(p []byte) (int, error) {
	n, err := self.file.Read(p)
	if err != nil && err != io.EOF {
		return n, storeFault(err)
	}
	return n, err
}

// Positions a new reader at an authenticated chunk boundary without exposing an OS path.
func (self *osStoreReader) Seek(offset int64, whence int) (int64, error) {
	position, err := self.file.Seek(offset, whence)
	if err != nil {
		return 0, storeFault(err)
	}
	return position, nil
}

// Closes the file.
func (self *osStoreReader) Close() error {
	return self.file.Close()
}

// A temp file in <state>/tmp.
type osStoreFile struct {
	backend *osStoreBackend
	file    *os.File
	renamed bool
	dropped bool
}

// Appends p.
func (self *osStoreFile) Write(p []byte) (int, error) {
	n, err := self.file.Write(p)
	if err != nil {
		return n, storeFault(err)
	}
	return n, nil
}

// fsyncs the file, which on darwin is F_FULLFSYNC.
func (self *osStoreFile) Sync() error {
	if err := self.file.Sync(); err != nil {
		return storeFault(err)
	}
	return nil
}

// Closes first, since Windows renames no open file, and makes path's directories.
func (self *osStoreFile) Rename(storePath string) error {
	osPath, err := self.backend.osPath(storePath)
	if err != nil {
		return err
	}
	if err := self.file.Close(); err != nil {
		return storeFault(err)
	}
	if err := self.backend.useDirectory(filepath.Dir(osPath), false, func() error {
		return os.Rename(self.file.Name(), osPath)
	}); err != nil {
		return storeFault(err)
	}
	self.renamed = true
	return nil
}

// Closes and removes the file, unless Rename took it.
func (self *osStoreFile) Discard() error {
	if self.renamed || self.dropped {
		return nil
	}
	self.dropped = true
	self.file.Close()
	if err := os.Remove(self.file.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return storeFault(err)
	}
	return nil
}
