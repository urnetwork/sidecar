// The medium under an instance's state. Everything sealed or wrapped goes through SidecarStoreBackend,
// so no layer above it touches os: desktops and apps use state_backend_os.go, the page Worker's main
// brings IndexedDB (§18.10), and an ephemeral sidecar stays in memory here, writing nothing anywhere
// (§5.6). A backend only ever holds ciphertext, sidecar.json aside, which holds nothing secret.
//
// A write is §5.9's steps, each a call so a fault schedule can stop between any two:
//
//	CreateTemp, Write..., Sync, Rename, SyncDirectory
//
// so a kill leaves the old file or the new one, and an fsync comes before the rename that exposes
// the bytes. commitBackendFile runs the last three in that order. A scratch file (state_dir.go's
// networkScratchName) takes only the Rename (commitScratchBackendFile): nothing a restart reads is in
// it, since an instance's start empties it (RemoveTemp).
//
// An append-only log (state_log.go) is the one file that grows in place: OpenAppend, Write, Sync, and
// SyncDirectory after the Sync of a file OpenAppend made, so a record a kill cut short is a short
// tail the log's reader drops, never a whole file lost.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// Bytes by path, with / between segments and relative to the instance's state. A read that finds
// nothing answers ErrSidecarStoreAbsent and any other failure wraps ErrSidecarStoreFailed, so a fault
// never reads as nothing there (D-CORE-15). An error never carries a path (I-13). Safe for concurrent
// use.
type SidecarStoreBackend interface {
	// Streams the bytes at path.
	Open(path string) (io.ReadCloser, error)
	// A new file with no path yet.
	CreateTemp() (SidecarStoreBackendFile, error)
	// Makes the directory entry a Rename to path made survive a power cut. A medium that needs no
	// such step, as a single transaction does not, answers nil.
	SyncDirectory(path string) error
	// Takes path away. Nothing there is not an error.
	Remove(path string) error
	// Each file whose path starts with prefix, sorted by path, with Name its whole path. Temp files
	// are never listed.
	List(prefix string) ([]SidecarStoreEntry, error)
	// Drops what a kill left of CreateTemp's files, and every network's scratch directory
	// (state_dir.go's networkScratchName), whose files no restart reads. An instance calls this once,
	// on opening, while no file is being written.
	RemoveTemp() error
	// Opens the file at path to append to, making it and path's directories when it is absent, and
	// reports whether it made the file: the caller then syncs path's directory after the file's first
	// Sync, so the new name survives a power cut.
	OpenAppend(path string) (SidecarStoreBackendAppendFile, bool, error)
}

// Optional on a SidecarStore or SidecarStoreBackend. Visits just the file names immediately
// inside directory in bounded batches, without holding a store lock during the visit.
// A missing directory is empty. The first read or visitor error stops the walk.
type SidecarStoreDirectFileWalker interface {
	WalkDirectFiles(directory string, visit func(name string) error) error
}

// Directory entries held at once by the bounded walkers.
const sidecarStoreDirectFileBatch = 64

// Optional on a SidecarStoreBackend: what a network's log of durable writes needs of its medium (DESIGN-COMPUTE §53.2,
// state_network_log.go). A backend without it keeps no such log, and every file of a batch is written and synced on its
// own. A backend with it has appenders that take a Write while a Sync runs, that Sync covering at least what was
// written before it began.
type SidecarStoreLogBackend interface {
	// Swaps content in at path whole, as CreateTemp to Rename do, making path's directories as needed and syncing
	// nothing: a power cut may leave the old file, this one, or a name with other bytes behind it.
	WriteUnsynced(path string, content []byte) error
	// Makes each of paths survive a power cut as it now stands, a file there or none, with every directory down to it.
	SyncFiles(paths []string) error
}

// A backend that can durably remove a subtree without listing its files.
type sidecarStoreDirectoryRemover interface {
	RemoveDirectory(path string) error
}

// An optional operation on a store and its backend for a directory containing only files. A caller that
// owns the directory can compare this count with distinct authenticated point reads without holding a list.
// A missing directory has count zero. Each directory read returns at most pageCount names.
type sidecarFlatFileCounter interface {
	CountFlatFiles(ctx context.Context, directory string, pageCount int) (int, error)
}

// A file open at its end, which every Write extends. Not safe for concurrent use: one appender at a
// time per path, which state_log.go's per-path lock keeps.
type SidecarStoreBackendAppendFile interface {
	io.Writer
	// The file's length now.
	Size() (int64, error)
	// Cuts the file to byteCount, so the next Write lands there: how a log drops a torn tail.
	Truncate(byteCount int64) error
	// Makes what was written survive a power cut.
	Sync() error
	// Ends the appender. Safe to call again.
	Close() error
}

// A file on its way to a path. Not safe for concurrent use.
type SidecarStoreBackendFile interface {
	io.Writer
	// Makes what was written survive a power cut.
	Sync() error
	// Ends the file and swaps it in at path whole, making path's directories as needed. A reader
	// sees the old file or this one, never a part (§22.9's no torn writes). A caller that reads the file at path closes
	// it first, as before a Remove: Windows replaces and removes none that is open.
	Rename(path string) error
	// Drops the file. Does nothing after Rename, and is safe to call again.
	Discard() error
}

// The last three of a write's steps, in their order. The caller still holds file for Discard.
func commitBackendFile(backend SidecarStoreBackend, file SidecarStoreBackendFile, path string) error {
	_, err := swapBackendFile(backend, file, path)
	return err
}

// Reports whether readers see the new file, even when making its name durable failed.
func swapBackendFile(backend SidecarStoreBackend, file SidecarStoreBackendFile, path string) (bool, error) {
	if err := file.Sync(); err != nil {
		return false, err
	}
	if err := file.Rename(path); err != nil {
		return false, err
	}
	return true, backend.SyncDirectory(path)
}

// A scratch file's commit: the Rename alone, with no fsync of the file or its directory, since nothing a
// restart reads is in it. A reader still sees the old file or this one whole.
func commitScratchBackendFile(file SidecarStoreBackendFile, path string) error {
	return file.Rename(path)
}

// Whether path, a backend's, is in a network's scratch directory: net/<network_id>/.scratch/...
func isNetworkScratchPath(path string) bool {
	tree, rest, ok := strings.Cut(path, "/")
	if !ok || tree != networkTreeName {
		return false
	}
	_, rest, ok = strings.Cut(rest, "/")
	return ok && strings.HasPrefix(rest, networkScratchName+"/")
}

// A whole small file, by §5.9's steps.
func writeBackendFile(backend SidecarStoreBackend, path string, content []byte) error {
	file, err := backend.CreateTemp()
	if err != nil {
		return err
	}
	defer file.Discard()
	if _, err := file.Write(content); err != nil {
		return err
	}
	return commitBackendFile(backend, file, path)
}

// A whole small file of at most maxByteCount, since what sits on a medium is not trusted to be the size
// it should be. A longer one is ErrSidecarStoreFailed.
func readBackendFile(backend SidecarStoreBackend, path string, maxByteCount int) ([]byte, error) {
	reader, err := backend.Open(path)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, int64(maxByteCount)+1))
	if err != nil {
		return nil, storeFault(err)
	}
	if maxByteCount < len(content) {
		return nil, ErrSidecarStoreFailed
	}
	return content, nil
}

// A medium's error as a failure. Only the bare cause survives, since an os error carries its path.
func storeFault(err error) error {
	if errors.Is(err, ErrSidecarStoreAbsent) || errors.Is(err, ErrSidecarStoreFailed) ||
		errors.Is(err, ErrSidecarStoreLocked) {
		return err
	}
	for cause := errors.Unwrap(err); cause != nil; cause = errors.Unwrap(err) {
		err = cause
	}
	if storeDiskFull(err) {
		// kept as an error, so that a person can be told; no other cause is, since a missing file must not read as absent
		return fmt.Errorf("%w: %w", ErrSidecarStoreFailed, err)
	}
	return fmt.Errorf("%w: %v", ErrSidecarStoreFailed, err)
}

// Whether err says that this device's disk, or the user's quota on it, has no room.
func storeDiskFull(err error) bool {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return true
	}
	errno := syscall.Errno(0)
	// ERROR_HANDLE_DISK_FULL, ERROR_DISK_FULL and ERROR_DISK_QUOTA_EXCEEDED
	return runtime.GOOS == "windows" && errors.As(err, &errno) && slices.Contains([]syscall.Errno{39, 112, 1295}, errno)
}

// Everything in memory, for an ephemeral sidecar and for tests. Dies with the process, and writes
// nothing anywhere (§5.6).
func NewSidecarMemoryBackend() SidecarStoreBackend {
	return &memoryStoreBackend{
		pathContents: map[string][]byte{},
	}
}

// A file's bytes never change once committed, so a reader needs no copy: an append writes past the
// end of the slice a reader holds, and a truncate swaps in a new one.
type memoryStoreBackend struct {
	stateLock    sync.Mutex
	pathContents map[string][]byte
}

// Answers a reader over the bytes at path.
func (self *memoryStoreBackend) Open(path string) (io.ReadCloser, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	content, ok := self.pathContents[path]
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	return memoryStoreReader{Reader: bytes.NewReader(content)}, nil
}

// A file's bytes open for reading. It seeks as an OS file's reader does, so a record deep in a sealed file costs the
// chunk it is in and not every chunk before it (keys_keychain_stream.go's seekKeychainValue).
type memoryStoreReader struct {
	*bytes.Reader
}

// Holds nothing to give back.
func (self memoryStoreReader) Close() error {
	return nil
}

// A buffer, which reaches the map at Rename.
func (self *memoryStoreBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	return &memoryStoreFile{backend: self}, nil
}

// A write here is already whole.
func (self *memoryStoreBackend) SyncDirectory(path string) error {
	return nil
}

// Forgets path.
func (self *memoryStoreBackend) Remove(path string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.pathContents, path)
	return nil
}

// Forgets every file below the directory while retaining other paths with the same name prefix.
func (self *memoryStoreBackend) RemoveDirectory(path string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	prefix := path + "/"
	for name := range self.pathContents {
		if strings.HasPrefix(name, prefix) {
			delete(self.pathContents, name)
		}
	}
	return nil
}

// Walks the map, which is small wherever this backend is used.
func (self *memoryStoreBackend) List(prefix string) ([]SidecarStoreEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries := []SidecarStoreEntry{}
	for path, content := range self.pathContents {
		if strings.HasPrefix(path, prefix) {
			entries = append(entries, SidecarStoreEntry{Name: path, ByteCount: int64(len(content))})
		}
	}
	slices.SortFunc(entries, func(a SidecarStoreEntry, b SidecarStoreEntry) int {
		return strings.Compare(a.Name, b.Name)
	})
	return entries, nil
}

// Walks one directory a bounded page at a time and visits it outside the map lock.
func (self *memoryStoreBackend) WalkDirectFiles(directory string, visit func(string) error) error {
	prefix, after := directory+"/", ""
	page := make([]string, 0, sidecarStoreDirectFileBatch)
	for {
		page = page[:0]
		self.stateLock.Lock()
		for path := range self.pathContents {
			name, ok := strings.CutPrefix(path, prefix)
			if !ok || name <= after || strings.Contains(name, "/") {
				continue
			}
			index, _ := slices.BinarySearch(page, name)
			if index == sidecarStoreDirectFileBatch {
				continue
			}
			if len(page) == sidecarStoreDirectFileBatch {
				page = page[:len(page)-1]
			}
			page = slices.Insert(page, index, name)
		}
		self.stateLock.Unlock()
		for _, name := range page {
			if err := visit(name); err != nil {
				return err
			}
		}
		if len(page) < sidecarStoreDirectFileBatch {
			return nil
		}
		after = page[len(page)-1]
	}
}

// Counts a flat directory directly in the map, retaining no names.
func (self *memoryStoreBackend) CountFlatFiles(ctx context.Context, directory string, pageCount int) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, file := self.pathContents[directory]; file || pageCount <= 0 {
		return 0, ErrSidecarStoreFailed
	}
	prefix := directory + "/"
	count := 0
	for path := range self.pathContents {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if name, ok := strings.CutPrefix(path, prefix); ok {
			if name == "" || strings.Contains(name, "/") {
				return 0, ErrSidecarStoreFailed
			}
			count++
		}
	}
	return count, ctx.Err()
}

// No temp file outlives a process here, but an instance opened again on this backend in one process
// finds the scratch files the last one left: those go.
func (self *memoryStoreBackend) RemoveTemp() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for path := range self.pathContents {
		if isNetworkScratchPath(path) {
			delete(self.pathContents, path)
		}
	}
	return nil
}

// An appender over the map's entry, made empty when absent.
func (self *memoryStoreBackend) OpenAppend(path string) (SidecarStoreBackendAppendFile, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, ok := self.pathContents[path]
	if !ok {
		self.pathContents[path] = []byte{}
	}
	return &memoryAppendFile{backend: self, path: path}, !ok, nil
}

// One appender. A write never touches the bytes a reader opened. It copies the file only when its
// room runs out, since a record's log takes many small writes and only grows.
type memoryAppendFile struct {
	backend *memoryStoreBackend
	path    string
	closed  bool
}

// Swaps in the file with p after it.
func (self *memoryAppendFile) Write(p []byte) (int, error) {
	if self.closed {
		return 0, ErrSidecarStoreFailed
	}
	self.backend.stateLock.Lock()
	defer self.backend.stateLock.Unlock()
	self.backend.pathContents[self.path] = append(self.backend.pathContents[self.path], p...)
	return len(p), nil
}

// The entry's length, 0 for one a Remove took.
func (self *memoryAppendFile) Size() (int64, error) {
	self.backend.stateLock.Lock()
	defer self.backend.stateLock.Unlock()
	return int64(len(self.backend.pathContents[self.path])), nil
}

// Swaps in the file's first byteCount bytes.
func (self *memoryAppendFile) Truncate(byteCount int64) error {
	if self.closed {
		return ErrSidecarStoreFailed
	}
	self.backend.stateLock.Lock()
	defer self.backend.stateLock.Unlock()
	content := self.backend.pathContents[self.path]
	if byteCount < 0 || int64(len(content)) < byteCount {
		return ErrSidecarStoreFailed
	}
	self.backend.pathContents[self.path] = bytes.Clone(content[:byteCount])
	return nil
}

// Memory is as durable as this backend gets.
func (self *memoryAppendFile) Sync() error {
	return nil
}

// Ends the appender.
func (self *memoryAppendFile) Close() error {
	self.closed = true
	return nil
}

// A write not yet swapped in.
type memoryStoreFile struct {
	backend *memoryStoreBackend
	buffer  bytes.Buffer
	done    bool
}

// Buffers p.
func (self *memoryStoreFile) Write(p []byte) (int, error) {
	if self.done {
		return 0, ErrSidecarStoreFailed
	}
	return self.buffer.Write(p)
}

// Memory is as durable as this backend gets.
func (self *memoryStoreFile) Sync() error {
	return nil
}

// Publishes the buffer at path.
func (self *memoryStoreFile) Rename(path string) error {
	if self.done {
		return ErrSidecarStoreFailed
	}
	self.done = true
	content := bytes.Clone(self.buffer.Bytes())
	self.backend.stateLock.Lock()
	defer self.backend.stateLock.Unlock()
	self.backend.pathContents[path] = content
	return nil
}

// Drops the buffer.
func (self *memoryStoreFile) Discard() error {
	self.done = true
	self.buffer.Reset()
	return nil
}

// A SidecarKeyStore in memory, for an ephemeral sidecar with no OS store to use: a quick burner or
// `ur connect --ephemeral`. What it holds dies with the process (§5.6). Safe for concurrent use.
func NewSidecarMemoryKeyStore() SidecarKeyStore {
	return &memoryKeyStore{
		nameValues: map[string][]byte{},
	}
}

// Secrets by name.
type memoryKeyStore struct {
	stateLock  sync.Mutex
	nameValues map[string][]byte
}

// Always takes.
func (self *memoryKeyStore) PutSecret(name string, value []byte) SidecarKeyStoreStatus {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nameValues[name] = bytes.Clone(value)
	return SidecarKeyStoreOk
}

// A copy, or Absent.
func (self *memoryKeyStore) GetSecret(name string) ([]byte, SidecarKeyStoreStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	value, ok := self.nameValues[name]
	if !ok {
		return nil, SidecarKeyStoreAbsent
	}
	return bytes.Clone(value), SidecarKeyStorePresent
}

// Ok either way, as the interface has it.
func (self *memoryKeyStore) DeleteSecret(name string) SidecarKeyStoreStatus {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.nameValues, name)
	return SidecarKeyStoreOk
}
