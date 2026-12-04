//go:build !js && !ios_extension

// A SidecarStoreBackend over OS files, for desktops and for an app's StateDir. Temp files all sit in
// <state>/tmp, so a kill leaves them in one place to sweep, as it does each network's scratch files, in
// <state>/net/<network_id>/.scratch (state_dir.go). js has no files, and the page Worker's main brings
// IndexedDB instead (§18.10).
//
// <state> and everything under it is the user's alone: 0700 directories and 0600 files.

package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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
	if err := backend.makeDirectory(backend.tempDirectory, true); err != nil {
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

// An immutable chain of verified directory entries. Backend file removals leave directories in place.
type osStoreSyncedDirectory struct {
	path   string
	info   fs.FileInfo
	parent *osStoreSyncedDirectory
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

// fsyncs the directory holding path.
func (self *osStoreBackend) SyncDirectory(storePath string) error {
	osPath, err := self.osPath(storePath)
	if err != nil {
		return err
	}
	return self.directorySync(filepath.Dir(osPath))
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

// Removes the file, leaving its directory.
func (self *osStoreBackend) Remove(storePath string) error {
	osPath, err := self.osPath(storePath)
	if err != nil {
		return err
	}
	if err := removeOsStoreFile(osPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return storeFault(err)
	}
	return nil
}

// Unlinks a file without removing an empty directory. On Windows, leave path conversion and
// read-only attributes to os.Remove, since directory entries there do not need explicit sync.
func removeOsStoreFile(path string) error {
	if runtime.GOOS == "windows" {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return ErrSidecarStoreFailed
		}
		return os.Remove(path)
	}
	for {
		err := syscall.Unlink(path)
		if err != syscall.EINTR {
			return err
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

// Empties <state>/tmp, each file one a writer never finished, nothing having renamed it out, and takes
// away each network's scratch directory, whose files no restart reads. Nothing is synced: a power cut
// that puts a file back leaves one the next start sweeps again.
func (self *osStoreBackend) RemoveTemp() error {
	entries, err := os.ReadDir(self.tempDirectory)
	if err != nil {
		return storeFault(err)
	}
	for _, entry := range entries {
		err := os.Remove(filepath.Join(self.tempDirectory, entry.Name()))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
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

// Publishes a durable path's directories before opening its appender. O_EXCL settles which opener
// made the file.
func (self *osStoreBackend) OpenAppend(storePath string) (SidecarStoreBackendAppendFile, bool, error) {
	osPath, err := self.osPath(storePath)
	if err != nil {
		return nil, false, err
	}
	if err := self.makeDirectory(filepath.Dir(osPath), false); err != nil {
		return nil, false, err
	}
	file, err := os.OpenFile(osPath, os.O_WRONLY|os.O_APPEND, osBackendFileMode)
	if err == nil {
		return &osAppendFile{file: file}, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, storeFault(err)
	}
	file, err = os.OpenFile(osPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, osBackendFileMode)
	if errors.Is(err, fs.ErrExist) {
		file, err = os.OpenFile(osPath, os.O_WRONLY|os.O_APPEND, osBackendFileMode)
		if err != nil {
			return nil, false, storeFault(err)
		}
		return &osAppendFile{file: file}, false, nil
	}
	if err != nil {
		return nil, false, storeFault(err)
	}
	return &osAppendFile{file: file}, true, nil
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
	if err := self.file.Truncate(byteCount); err != nil {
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

// Makes missing directories. A durable write verifies the directory entries below the state root
// from parent to child. A directory can already be visible after a failed or concurrent mkdir, so
// only a successful parent sync records it as durable. A scratch write syncs only missing shared
// ancestors, when it creates those outside its own subtree.
func (self *osStoreBackend) makeDirectory(directory string, initializing bool) error {
	type directoryEntry struct {
		path string
		info fs.FileInfo
	}
	relative, err := filepath.Rel(self.directory, directory)
	scratch := err == nil && isNetworkScratchPath(filepath.ToSlash(relative)+"/")
	entries := []directoryEntry{}
	cached := self.syncedDirectory.Load()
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
		} else if !errors.Is(err, fs.ErrNotExist) {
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
			syncedParent = &osStoreSyncedDirectory{path: current, info: info, parent: syncedParent}
			self.syncedDirectory.Store(syncedParent)
		}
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
	if err := self.backend.makeDirectory(filepath.Dir(osPath), false); err != nil {
		return err
	}
	if err := os.Rename(self.file.Name(), osPath); err != nil {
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
	if err := removeOsStoreFile(self.file.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return storeFault(err)
	}
	return nil
}
