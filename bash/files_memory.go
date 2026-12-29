package bash

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// Files held in memory: a page's /tmp, where there is no disk, and a test's. It holds at most
// Settings.MemoryFileByteCount bytes of content. Safe for concurrent use.
type MemoryFiles struct {
	settings *Settings
	now      func() time.Time

	stateLock     sync.Mutex
	nameNodes     map[string]*memoryNode
	usedByteCount int64
	// The files are a part of a tree, which follows their links that begin at its root.
	isPart bool
	// The number that the last file got.
	lastNumber uint64
}

// One file, folder or link.
type memoryNode struct {
	// Which file it is, and how many names it has.
	number    uint64
	nameCount int

	mode    fs.FileMode
	content []byte
	target  string
	changed time.Time
}

// An empty tree with its root.
func NewMemoryFiles(settings *Settings, now func() time.Time) *MemoryFiles {
	return &MemoryFiles{
		settings:  settings,
		now:       now,
		nameNodes: map[string]*memoryNode{"/": {number: 1, nameCount: 1, mode: fs.ModeDir | 0o755, changed: now()}},

		lastNumber: 1,
	}
}

func (self *MemoryFiles) setPart() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isPart = true
}

func (self *MemoryFiles) putWithLock(name string, node *memoryNode) {
	self.lastNumber += 1
	node.number, node.nameCount = self.lastNumber, 1
	self.nameNodes[name] = node
	self.touchParentWithLock(name)
}

// A folder changes with the names in it.
func (self *MemoryFiles) touchParentWithLock(name string) {
	if folder := self.nameNodes[path.Dir(name)]; folder != nil {
		folder.changed = self.now()
	}
}

// Takes a name away, and the file with its last one.
func (self *MemoryFiles) dropWithLock(name string) {
	node := self.nameNodes[name]
	if node.nameCount -= 1; node.nameCount == 0 {
		self.usedByteCount -= int64(len(node.content))
	}
	delete(self.nameNodes, name)
	self.touchParentWithLock(name)
}

// The permissions that a file's own person needs.
const (
	mayRead   = fs.FileMode(0o400)
	mayWrite  = fs.FileMode(0o200)
	maySearch = fs.FileMode(0o100)
)

func (self *MemoryFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// a link that leads nowhere is something where a new file is wanted
	resolved, err := self.resolveWithLock(name, flag&os.O_EXCL == 0)
	if err != nil {
		return nil, err
	}
	node := self.nameNodes[resolved]
	writes := flag&(os.O_WRONLY|os.O_RDWR) != 0
	switch {
	case node == nil && flag&os.O_CREATE == 0:
		return nil, pathError("open", name, fs.ErrNotExist)
	case node == nil:
		if err := self.parentWithLock(resolved); err != nil {
			return nil, err
		}
		node = &memoryNode{mode: 0o644, changed: self.now()}
		self.putWithLock(resolved, node)
	case flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0:
		return nil, pathError("open", name, fs.ErrExist)
	case node.mode.IsDir() && writes:
		return nil, pathError("open", name, ErrIsDirectory)
	case writes && node.mode&mayWrite == 0 || !writes && node.mode&mayRead == 0:
		return nil, pathError("open", name, fs.ErrPermission)
	}
	if writes && flag&os.O_TRUNC != 0 {
		self.usedByteCount -= int64(len(node.content))
		node.content = nil
		node.changed = self.now()
	}
	return &memoryFile{files: self, node: node, appends: flag&os.O_APPEND != 0, writes: writes}, nil
}

func (self *MemoryFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	return self.info(name, true)
}

func (self *MemoryFiles) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	return self.info(name, false)
}

func (self *MemoryFiles) info(name string, follow bool) (fs.FileInfo, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	resolved, err := self.resolveWithLock(name, follow)
	if err != nil {
		return nil, err
	}
	node := self.nameNodes[resolved]
	if node == nil {
		return nil, pathError("stat", name, fs.ErrNotExist)
	}
	return self.infoWithLock(resolved, node, path.Base(name)), nil
}

func (self *MemoryFiles) infoWithLock(resolved string, node *memoryNode, name string) *Info {
	return &Info{EntryName: name, ByteCount: int64(len(node.content) + len(node.target)), FileMode: node.mode, Changed: node.changed,
		names: func() FileNames { return self.names(resolved, node) }}
}

// A folder has a name in the folder around it, one of its own, and one in each folder it holds.
func (self *MemoryFiles) names(resolved string, node *memoryNode) FileNames {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := FileNames{Count: node.nameCount, Device: self, Number: node.number}
	if node.mode.IsDir() {
		names.Count = 2
		for child, childNode := range self.nameNodes {
			if childNode.mode.IsDir() && child != "/" && path.Dir(child) == resolved {
				names.Count += 1
			}
		}
	}
	return names
}

func (self *MemoryFiles) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	resolved, err := self.resolveWithLock(name, true)
	if err != nil {
		return nil, err
	}
	node := self.nameNodes[resolved]
	if node == nil {
		return nil, pathError("open", name, fs.ErrNotExist)
	}
	if !node.mode.IsDir() {
		return nil, pathError("readdir", name, ErrNotDirectory)
	}
	if node.mode&mayRead == 0 {
		return nil, pathError("open", name, fs.ErrPermission)
	}
	entries := []fs.DirEntry{}
	for child, childNode := range self.nameNodes {
		if child != "/" && path.Dir(child) == resolved {
			entries = append(entries, fs.FileInfoToDirEntry(self.infoWithLock(child, childNode, path.Base(child))))
		}
	}
	sortEntries(entries)
	return entries, nil
}

func (self *MemoryFiles) Mkdir(ctx context.Context, name string) error {
	return self.add("mkdir", name, &memoryNode{mode: fs.ModeDir | 0o755})
}

func (self *MemoryFiles) Symlink(ctx context.Context, target string, name string) error {
	return self.add("symlink", name, &memoryNode{mode: fs.ModeSymlink | 0o777, target: target})
}

func (self *MemoryFiles) add(operation string, name string, node *memoryNode) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	resolved, err := self.resolveWithLock(name, false)
	if err != nil {
		return err
	}
	if self.nameNodes[resolved] != nil {
		return pathError(operation, name, fs.ErrExist)
	}
	if err := self.parentWithLock(resolved); err != nil {
		return err
	}
	node.changed = self.now()
	self.putWithLock(resolved, node)
	return nil
}

func (self *MemoryFiles) Remove(ctx context.Context, name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	resolved, err := self.resolveWithLock(name, false)
	if err != nil {
		return err
	}
	node := self.nameNodes[resolved]
	switch {
	case node == nil:
		return pathError("remove", name, fs.ErrNotExist)
	case resolved == "/":
		return pathError("remove", name, fs.ErrPermission)
	case self.nameNodes[path.Dir(resolved)].mode&mayWrite == 0:
		return pathError("remove", name, fs.ErrPermission)
	case node.mode.IsDir() && self.filledWithLock(resolved):
		return pathError("remove", name, ErrNotEmpty)
	}
	self.dropWithLock(resolved)
	return nil
}

func (self *MemoryFiles) Rename(ctx context.Context, from string, to string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	source, err := self.resolveWithLock(from, false)
	if err != nil {
		return err
	}
	target, err := self.resolveWithLock(to, false)
	if err != nil {
		return err
	}
	node, there := self.nameNodes[source], self.nameNodes[target]
	switch {
	case node == nil:
		return pathError("rename", from, fs.ErrNotExist)
	case source == target || node == there:
		// two names of one file both stay, as a disk has it
		return nil
	case self.nameNodes[path.Dir(source)].mode&mayWrite == 0:
		return pathError("rename", from, fs.ErrPermission)
	case node.mode.IsDir() && strings.HasPrefix(target, source+"/"):
		return pathError("rename", to, fs.ErrInvalid)
	case there != nil && there.mode.IsDir() && !node.mode.IsDir():
		return pathError("rename", to, ErrIsDirectory)
	case there != nil && !there.mode.IsDir() && node.mode.IsDir():
		return pathError("rename", to, ErrNotDirectory)
	case there != nil && there.mode.IsDir() && self.filledWithLock(target):
		return pathError("rename", to, ErrNotEmpty)
	}
	if err := self.parentWithLock(target); err != nil {
		return err
	}
	if there != nil {
		self.dropWithLock(target)
	}
	moved := map[string]*memoryNode{target: node}
	for name, child := range self.nameNodes {
		if rest, ok := strings.CutPrefix(name, source+"/"); ok {
			moved[target+"/"+rest] = child
			delete(self.nameNodes, name)
		}
	}
	delete(self.nameNodes, source)
	for name, child := range moved {
		self.nameNodes[name] = child
	}
	self.touchParentWithLock(source)
	self.touchParentWithLock(target)
	return nil
}

func (self *MemoryFiles) Link(ctx context.Context, from string, to string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	source, err := self.resolveWithLock(from, false)
	if err != nil {
		return err
	}
	target, err := self.resolveWithLock(to, false)
	if err != nil {
		return err
	}
	node := self.nameNodes[source]
	switch {
	case node == nil:
		return pathError("link", from, fs.ErrNotExist)
	case self.nameNodes[target] != nil:
		return pathError("link", to, fs.ErrExist)
	case node.mode.IsDir():
		return pathError("link", from, ErrNotPermitted)
	}
	if err := self.parentWithLock(target); err != nil {
		return err
	}
	node.nameCount += 1
	self.nameNodes[target] = node
	self.touchParentWithLock(target)
	return nil
}

func (self *MemoryFiles) SetMode(ctx context.Context, name string, mode fs.FileMode) error {
	return self.change(name, true, func(node *memoryNode) {
		kept := fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
		node.mode = node.mode&^kept | mode&kept
	})
}

func (self *MemoryFiles) SetLinkTime(ctx context.Context, name string, changed time.Time) error {
	return self.change(name, false, func(node *memoryNode) { node.changed = changed })
}

func (self *MemoryFiles) change(name string, follow bool, act func(node *memoryNode)) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	resolved, err := self.resolveWithLock(name, follow)
	if err != nil {
		return err
	}
	node := self.nameNodes[resolved]
	if node == nil {
		return pathError("chtimes", name, fs.ErrNotExist)
	}
	act(node)
	return nil
}

func (self *MemoryFiles) Space(ctx context.Context, name string) (total int64, free int64, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.settings.MemoryFileByteCount, self.settings.MemoryFileByteCount - self.usedByteCount, nil
}

func (self *MemoryFiles) Readlink(ctx context.Context, name string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	resolved, err := self.resolveWithLock(name, false)
	if err != nil {
		return "", err
	}
	node := self.nameNodes[resolved]
	if node == nil {
		return "", pathError("readlink", name, fs.ErrNotExist)
	}
	if node.mode&fs.ModeSymlink == 0 {
		return "", pathError("readlink", name, fs.ErrInvalid)
	}
	return node.target, nil
}

func (self *MemoryFiles) SetTime(ctx context.Context, name string, changed time.Time) error {
	return self.change(name, true, func(node *memoryNode) { node.changed = changed })
}

// The longest name of one file, and of one with all its folders, as Linux has them.
const (
	nameByteCount = 255
	pathByteCount = 4096
)

// Follows the links in a name, the last one where follow is set. The name it answers may not be there.
func (self *MemoryFiles) resolveWithLock(name string, follow bool) (string, error) {
	if pathByteCount <= len(name) {
		return "", pathError("open", name, ErrNameTooLong)
	}
	resolved, rest := "/", strings.Split(strings.Trim(name, "/"), "/")
	for links := 0; 0 < len(rest); {
		part := rest[0]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			resolved = path.Dir(resolved)
			continue
		}
		if nameByteCount < len(part) {
			return "", pathError("open", name, ErrNameTooLong)
		}
		next := resolved + "/" + part
		if resolved == "/" {
			next = "/" + part
		}
		node := self.nameNodes[next]
		if folder := self.nameNodes[resolved]; folder != nil && folder.mode&maySearch == 0 {
			return "", pathError("open", name, fs.ErrPermission)
		}
		if node != nil && node.mode&fs.ModeSymlink != 0 && (follow || 0 < len(rest)) {
			if links++; self.settings.LinkCount < links {
				return "", pathError("open", name, ErrLinkLoop)
			}
			if path.IsAbs(node.target) && self.isPart {
				return "", pathError("open", name, fs.ErrNotExist)
			}
			rest = append(strings.Split(node.target, "/"), rest...)
			if path.IsAbs(node.target) {
				resolved = "/"
			}
			continue
		}
		if 0 < len(rest) && node != nil && !node.mode.IsDir() {
			return "", pathError("open", name, ErrNotDirectory)
		}
		resolved = next
	}
	return resolved, nil
}

func (self *MemoryFiles) parentWithLock(name string) error {
	parent := self.nameNodes[path.Dir(name)]
	if parent == nil {
		return pathError("open", name, fs.ErrNotExist)
	}
	if !parent.mode.IsDir() {
		return pathError("open", name, ErrNotDirectory)
	}
	if parent.mode&mayWrite == 0 {
		return pathError("open", name, fs.ErrPermission)
	}
	return nil
}

func (self *MemoryFiles) filledWithLock(name string) bool {
	for child := range self.nameNodes {
		if strings.HasPrefix(child, name+"/") {
			return true
		}
	}
	return false
}

// An open file of MemoryFiles. A write is seen at once by whoever else has it open, as on a disk.
type memoryFile struct {
	files   *MemoryFiles
	node    *memoryNode
	offset  int64
	appends bool
	writes  bool
}

func (self *memoryFile) Read(buffer []byte) (int, error) {
	self.files.stateLock.Lock()
	defer self.files.stateLock.Unlock()
	if self.node.mode.IsDir() {
		return 0, ErrIsDirectory
	}
	if int64(len(self.node.content)) <= self.offset {
		return 0, io.EOF
	}
	count := copy(buffer, self.node.content[self.offset:])
	self.offset += int64(count)
	return count, nil
}

func (self *memoryFile) Write(data []byte) (int, error) {
	self.files.stateLock.Lock()
	defer self.files.stateLock.Unlock()
	if !self.writes {
		return 0, fs.ErrPermission
	}
	if self.appends {
		self.offset = int64(len(self.node.content))
	}
	end := self.offset + int64(len(data))
	grown := max(0, end-int64(len(self.node.content)))
	if self.files.settings.MemoryFileByteCount < self.files.usedByteCount+grown {
		return 0, errHoldLimit
	}
	if 0 < grown {
		self.node.content = append(self.node.content, bytes.Repeat([]byte{0}, int(grown))...)
		self.files.usedByteCount += grown
	}
	copy(self.node.content[self.offset:], data)
	self.offset = end
	self.node.changed = self.files.now()
	return len(data), nil
}

func (self *memoryFile) Close() error { return nil }

// A fs.FileInfo of plain values.
type Info struct {
	EntryName string
	ByteCount int64
	FileMode  fs.FileMode
	Changed   time.Time
	// The names of the file, nil where they aren't known.
	names func() FileNames
}

func (self *Info) Name() string       { return self.EntryName }
func (self *Info) Size() int64        { return self.ByteCount }
func (self *Info) Mode() fs.FileMode  { return self.FileMode }
func (self *Info) ModTime() time.Time { return self.Changed }
func (self *Info) IsDir() bool        { return self.FileMode.IsDir() }
func (self *Info) Sys() any {
	if self.names == nil {
		return nil
	}
	return self.names()
}

func pathError(operation string, name string, err error) error {
	return &fs.PathError{Op: operation, Path: name, Err: err}
}

func sortEntries(entries []fs.DirEntry) {
	slices.SortFunc(entries, func(a fs.DirEntry, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
}
