//go:build !ios_extension && !sidecar_http

// The browser's workspace (DESIGN-COMPUTE §7.5, R-HARN-10, D-HARN-13, D-HARN-15; HARN-M13-04): ur.io's Harness runs in
// the key origin's page Worker, which has no file system, so a local agent's workspace there is memory, under the
// browser's cap (HarnessSettings.WorkspaceBrowserByteCount, 64 MiB), and goes when its run ends; what is kept leaves
// through git push or evs_write, as on every leg. An OPFS spill is Later (§7.5).
//
//   - Paths are held to every leg's form first (harness_workspace_path.go): `..`, an absolute path, a drive letter, a
//     colon and every .git component in every spelling git refuses are refused, by the rule, in the desktop's words.
//     There are no links here, so nothing resolves outside the root.
//   - The cap counts every file's bytes and every entry's path, files and directories alike, so a run that makes many
//     empty files or deep directories is bounded too, as memory is what it fills. It is checked before a write
//     lands, counting what the path holds now as freed, never after.
//   - Writes to one path go one at a time through the workspace's mutation queue, as Pi's withFileMutationQueue does,
//     and a file's bytes are replaced whole, never changed in place, so a reader holds the version it opened.
//   - Nothing here starts a process or opens a socket (IC-7).
//
// It builds on every leg so the native tests hold it to the desktop's rules; on the js legs it is the workspace
// (harness_workspace_js.go). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// One entry of a memory workspace: a directory, or a file and its bytes.
type harnessMemoryEntry struct {
	directory bool
	data      []byte
	// when it was written, of a git store's files alone (git_memory_store.go): zero for the agent's
	modTime time.Time
}

// One agent's workspace in memory.
type harnessMemoryWorkspace struct {
	// tells its worktrees from another agent's in a folder of the same name
	id           Id
	clock        Clock
	names        workspaceNames
	capByteCount int64

	stateLock sync.Mutex
	removed   bool
	// every entry by its held path; the root, ".", is always a directory
	entries map[string]*harnessMemoryEntry
	// what the entries hold, bytes and paths together
	heldByteCount int64
	// the mutation queue: one write at a time per path
	pathLocks map[string]*sync.Mutex
	// how often the files changed or were saved, and what the last count of the unsaved said (harness_workspace_memory_unsaved.go)
	changeCount uint64
	saved       map[string]*harnessMemoryEntry
	unsaved     harnessMemoryUnsaved
	// the open files and the locks of the git stores in it (git_memory_store.go)
	stores gitMemoryStores
}

// A fresh, empty workspace using the Harness clock and memory cap.
func newHarnessMemoryWorkspace(args *harnessWorkspaceArgs) *harnessMemoryWorkspace {
	return &harnessMemoryWorkspace{
		id:           NewId(),
		clock:        clockOrReal(args.Clock),
		capByteCount: args.CapByteCount,
		entries:      map[string]*harnessMemoryEntry{".": {directory: true}},
		pathLocks:    map[string]*sync.Mutex{},
	}
}

// What an entry costs against the cap: its bytes and its path's.
func harnessMemoryEntryByteCount(held string, entry *harnessMemoryEntry) int64 {
	if held == "." {
		return 0
	}
	return int64(len(held)) + int64(len(entry.data))
}

// No host path: a model never reads one, and the browser has none.
func (self *harnessMemoryWorkspace) HostPath() string {
	return ""
}

// The most it may hold.
func (self *harnessMemoryWorkspace) CapByteCount() int64 {
	return self.capByteCount
}

// Drops everything it holds, as its run ends. Every later use is refused.
func (self *harnessMemoryWorkspace) Remove() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.removed = true
	self.entries = map[string]*harnessMemoryEntry{}
	self.stores = gitMemoryStores{}
	self.heldByteCount = 0
	return nil
}

// Nil while the workspace stands.
func (self *harnessMemoryWorkspace) usable() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.removed {
		return ErrHarnessWorkspaceRemoved
	}
	return nil
}

// What the workspace holds now, its files' bytes and its entries' paths.
func (self *harnessMemoryWorkspace) Usage() (int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.removed {
		return 0, ErrHarnessWorkspaceRemoved
	}
	return self.heldByteCount, nil
}

// Usage: nothing writes behind a workspace in memory, so what it holds needs no count of its own.
func (self *harnessMemoryWorkspace) Recount() (int64, error) {
	return self.Usage()
}

// held's mutation lock, the queue a write to it waits in.
func (self *harnessMemoryWorkspace) pathLock(held string) *sync.Mutex {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lock, ok := self.pathLocks[held]
	if !ok {
		lock = &sync.Mutex{}
		self.pathLocks[held] = lock
	}
	return lock
}

// Runs mutate with held's mutation lock: one write at a time to a path, in the order they came.
func (self *harnessMemoryWorkspace) withMutation(held string, mutate func() error) error {
	lock := self.pathLock(held)
	lock.Lock()
	defer lock.Unlock()
	return mutate()
}

// The entry at a path held to its form, as the root names it, or the error a model reads.
func (self *harnessMemoryWorkspace) entry(held string, op string) (*harnessMemoryEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.removed {
		return nil, ErrHarnessWorkspaceRemoved
	}
	entry, ok := self.entries[held]
	if !ok {
		return nil, harnessWorkspaceError(&fs.PathError{Op: op, Path: held, Err: fs.ErrNotExist})
	}
	return entry, nil
}

// Opens a file or directory of the workspace to read. A file reads the bytes it held when opened.
func (self *harnessMemoryWorkspace) Open(name string) (fs.File, string, error) {
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return nil, "", err
	}
	entry, err := self.entry(held, "open")
	if err != nil {
		return nil, held, err
	}
	info := harnessMemoryInfo(held, entry)
	if entry.directory {
		return &harnessMemoryDirectory{workspace: self, held: held, info: info}, held, nil
	}
	return &harnessMemoryFile{info: info, reader: bytes.NewReader(entry.data)}, held, nil
}

// The file information of a path of the workspace.
func (self *harnessMemoryWorkspace) Stat(name string) (fs.FileInfo, string, error) {
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return nil, "", err
	}
	entry, err := self.entry(held, "stat")
	if err != nil {
		return nil, held, err
	}
	return harnessMemoryInfo(held, entry), held, nil
}

// The bytes of a file of the workspace, at most limit of them; refuses a larger one.
func (self *harnessMemoryWorkspace) ReadFile(name string, limit int64) ([]byte, string, error) {
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return nil, "", err
	}
	entry, err := self.entry(held, "read")
	if err != nil {
		return nil, held, err
	}
	if entry.directory {
		return nil, held, fmt.Errorf("%s is a directory", harnessShownName(held))
	}
	if limit < int64(len(entry.data)) {
		return nil, held, fmt.Errorf("%s is larger than %d bytes", harnessShownName(held), limit)
	}
	return slices.Clone(entry.data), held, nil
}

// Writes data whole to a file of the workspace, making its parents, through the path's mutation queue; the cap is
// checked first, counting what the path holds now as freed, so a write past it never lands.
func (self *harnessMemoryWorkspace) WriteFile(name string, data []byte) (string, error) {
	if err := self.usable(); err != nil {
		return "", err
	}
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return "", err
	}
	if held == "." {
		return "", fmt.Errorf("%w: the workspace itself is no file", ErrHarnessWorkspacePath)
	}
	return held, self.withMutation(held, func() error {
		return self.writeWithMutation(held, data)
	})
}

// Writes held with its mutation lock held: its missing parents made, its bytes replaced whole.
func (self *harnessMemoryWorkspace) writeWithMutation(held string, data []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.removed {
		return ErrHarnessWorkspaceRemoved
	}
	added := int64(0)
	parents := []string{}
	for parent := path.Dir(held); parent != "."; parent = path.Dir(parent) {
		entry, ok := self.entries[parent]
		if ok {
			if !entry.directory {
				return fmt.Errorf("%s is not a directory", harnessShownName(parent))
			}
			break
		}
		parents = append(parents, parent)
		added += int64(len(parent))
	}
	freed := int64(0)
	if existing, ok := self.entries[held]; ok {
		if existing.directory {
			return fmt.Errorf("%s is a directory", harnessShownName(held))
		}
		freed = harnessMemoryEntryByteCount(held, existing)
	}
	file := &harnessMemoryEntry{data: slices.Clone(data)}
	added += harnessMemoryEntryByteCount(held, file)
	if self.capByteCount < self.heldByteCount-freed+added {
		return fmt.Errorf("%w: %d bytes held, %d asked, %d allowed", ErrHarnessWorkspaceFull, self.heldByteCount-freed,
			added, self.capByteCount)
	}
	for _, parent := range parents {
		self.entries[parent] = &harnessMemoryEntry{directory: true}
	}
	self.entries[held] = file
	self.heldByteCount += added - freed
	self.changeCount++
	self.names.put(held, file.data, self.clock.Now())
	return nil
}

// The entries of a directory of the workspace, sorted by name.
func (self *harnessMemoryWorkspace) ReadDir(name string) ([]fs.DirEntry, string, error) {
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return nil, "", err
	}
	entries, err := self.readDir(held)
	if held == "." {
		entries = slices.DeleteFunc(entries, func(entry fs.DirEntry) bool { return harnessInCopies(entry.Name()) })
	}
	return entries, held, err
}

// held's children, sorted by name.
func (self *harnessMemoryWorkspace) readDir(held string) ([]fs.DirEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.removed {
		return nil, ErrHarnessWorkspaceRemoved
	}
	directory, ok := self.entries[held]
	if !ok {
		return nil, harnessWorkspaceError(&fs.PathError{Op: "readdir", Path: held, Err: fs.ErrNotExist})
	}
	if !directory.directory {
		return nil, fmt.Errorf("%s is not a directory", harnessShownName(held))
	}
	prefix := held + "/"
	if held == "." {
		prefix = ""
	}
	children := []fs.DirEntry{}
	for entryPath, entry := range self.entries {
		if entryPath == "." || !strings.HasPrefix(entryPath, prefix) || strings.Contains(entryPath[len(prefix):], "/") {
			continue
		}
		children = append(children, fs.FileInfoToDirEntry(harnessMemoryInfo(entryPath, entry)))
	}
	slices.SortFunc(children, func(a fs.DirEntry, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})
	return children, nil
}

// The workspace as a file system to walk, as grep and find walk the desktop's root.
func (self *harnessMemoryWorkspace) walkFS() fs.FS {
	return harnessMemoryFS{workspace: self}
}

// The workspace as an fs.FS: fs.ValidPath names, which are already held to the workspace's form but are checked again.
type harnessMemoryFS struct {
	workspace *harnessMemoryWorkspace
}

var _ fs.ReadDirFS = harnessMemoryFS{}
var _ fs.StatFS = harnessMemoryFS{}

// See fs.FS.
func (self harnessMemoryFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	file, _, err := self.workspace.Open(name)
	return file, err
}

// See fs.ReadDirFS.
func (self harnessMemoryFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	entries, _, err := self.workspace.ReadDir(name)
	return entries, err
}

// See fs.StatFS.
func (self harnessMemoryFS) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	info, _, err := self.workspace.Stat(name)
	return info, err
}

// An entry's file information: its base name, its size, a directory's mode or a file's, and no time, since the
// workspace keeps none but a git store's.
type harnessMemoryFileInfo struct {
	name      string
	size      int64
	directory bool
	modTime   time.Time
}

// The file information of the entry at held.
func harnessMemoryInfo(held string, entry *harnessMemoryEntry) *harnessMemoryFileInfo {
	return &harnessMemoryFileInfo{name: path.Base(held), size: int64(len(entry.data)), directory: entry.directory, modTime: entry.modTime}
}

// See fs.FileInfo.
func (self *harnessMemoryFileInfo) Name() string {
	return self.name
}

// See fs.FileInfo.
func (self *harnessMemoryFileInfo) Size() int64 {
	return self.size
}

// A directory's mode, or a regular file's, the modes the desktop's workspace makes.
func (self *harnessMemoryFileInfo) Mode() fs.FileMode {
	if self.directory {
		return fs.ModeDir | 0o700
	}
	return 0o600
}

// Zero where none is kept.
func (self *harnessMemoryFileInfo) ModTime() time.Time {
	return self.modTime
}

// See fs.FileInfo.
func (self *harnessMemoryFileInfo) IsDir() bool {
	return self.directory
}

// None.
func (self *harnessMemoryFileInfo) Sys() any {
	return nil
}

// An opened file: the bytes it held when opened.
type harnessMemoryFile struct {
	info   *harnessMemoryFileInfo
	reader *bytes.Reader
}

// See fs.File.
func (self *harnessMemoryFile) Stat() (fs.FileInfo, error) {
	return self.info, nil
}

// See fs.File.
func (self *harnessMemoryFile) Read(p []byte) (int, error) {
	return self.reader.Read(p)
}

// Nothing to release.
func (self *harnessMemoryFile) Close() error {
	return nil
}

// An opened directory, whose entries are read from the workspace when asked.
type harnessMemoryDirectory struct {
	workspace *harnessMemoryWorkspace
	held      string
	info      *harnessMemoryFileInfo
	// what ReadDir has not yet answered; nil until the first call
	unread []fs.DirEntry
	read   bool
}

var _ fs.ReadDirFile = (*harnessMemoryDirectory)(nil)

// See fs.File.
func (self *harnessMemoryDirectory) Stat() (fs.FileInfo, error) {
	return self.info, nil
}

// A directory holds no bytes to read.
func (self *harnessMemoryDirectory) Read(p []byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: self.held, Err: fs.ErrInvalid}
}

// Nothing to release.
func (self *harnessMemoryDirectory) Close() error {
	return nil
}

// See fs.ReadDirFile: the entries as they stand at the first call, count at a time.
func (self *harnessMemoryDirectory) ReadDir(count int) ([]fs.DirEntry, error) {
	if !self.read {
		entries, err := self.workspace.readDir(self.held)
		if err != nil {
			return nil, err
		}
		self.unread, self.read = entries, true
	}
	if count <= 0 {
		entries := self.unread
		self.unread = nil
		return entries, nil
	}
	if len(self.unread) == 0 {
		return nil, io.EOF
	}
	taken := min(count, len(self.unread))
	entries := self.unread[:taken]
	self.unread = self.unread[taken:]
	return entries, nil
}

// Roll back one candidate creation while the caller still owns its path.
func (self *harnessMemoryWorkspace) undoCreatedFile(held string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.removed {
		return ErrHarnessWorkspaceRemoved
	}
	if entry := self.entries[held]; entry != nil && !entry.directory {
		self.heldByteCount -= harnessMemoryEntryByteCount(held, entry)
		delete(self.entries, held)
		self.changeCount++
		self.names.withdrawFile(held)
	}
	return nil
}
