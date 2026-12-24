//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tetratelabs/wazero/experimental/sys"
	wazerosys "github.com/tetratelabs/wazero/sys"
)

// What each file and folder counts beside its content, so that empty ones end too.
const memoryNodeByteCount = 256

// A run's files, in memory alone and gone with it: a Go app keeps nothing on the computer, and what it wants to keep
// goes to EVS over the bridge. /tmp is there from the start. Links and rights are not. What would go over the limit
// answers an error, and the file goes on. One goroutine uses it, the run's.
type memoryFiles struct {
	sys.UnimplementedFS

	root         *memoryNode
	byteCount    int64
	maxByteCount int64
	lastInode    uint64
}

var _ sys.FS = (*memoryFiles)(nil)

// One file or folder. It goes once nothing names it and nobody has it open.
type memoryNode struct {
	inode uint64
	// nil for a file
	children  map[string]*memoryNode
	content   []byte
	modNanos  int64
	named     bool
	openCount int
}

func newMemoryFiles(maxByteCount int64) *memoryFiles {
	self := &memoryFiles{maxByteCount: maxByteCount}
	self.root = self.add(nil, "", true)
	self.add(self.root, "tmp", true)
	return self
}

// A new node in parent, nil where it would be over the limit.
func (self *memoryFiles) add(parent *memoryNode, name string, folder bool) *memoryNode {
	byteCount := int64(memoryNodeByteCount + len(name))
	if parent != nil && self.maxByteCount < self.byteCount+byteCount {
		return nil
	}
	self.byteCount += byteCount
	self.lastInode += 1
	node := &memoryNode{inode: self.lastInode, modNanos: time.Now().UnixNano(), named: true}
	if folder {
		node.children = map[string]*memoryNode{}
	}
	if parent != nil {
		parent.children[name] = node
		parent.modNanos = node.modNanos
	}
	return node
}

// Takes a node's name away, and the node once nobody has it open.
func (self *memoryFiles) remove(parent *memoryNode, name string) {
	node := parent.children[name]
	delete(parent.children, name)
	parent.modNanos = time.Now().UnixNano()
	node.named = false
	self.byteCount -= int64(memoryNodeByteCount + len(name))
	self.release(node)
}

func (self *memoryFiles) release(node *memoryNode) {
	if !node.named && node.openCount == 0 {
		self.byteCount -= int64(len(node.content))
		node.content = nil
	}
}

// Gives a file another size, filled with zeros where it grows.
func (self *memoryFiles) resize(node *memoryNode, byteCount int64) sys.Errno {
	if byteCount < 0 {
		return sys.EINVAL
	}
	grown := byteCount - int64(len(node.content))
	if 0 < grown && self.maxByteCount-self.byteCount < grown {
		return sys.EIO
	}
	if grown <= 0 {
		// what is cut off reads as zeros if the file grows again
		clear(node.content[byteCount:])
		node.content = node.content[:byteCount]
	} else {
		node.content = slices.Grow(node.content, int(grown))[:byteCount]
	}
	self.byteCount += grown
	node.modNanos = time.Now().UnixNano()
	return 0
}

// The node of a path, its folder and its last name. The folder is nil for the root, and the node is nil where the
// folder has no such name.
func (self *memoryFiles) find(name string) (node *memoryNode, parent *memoryNode, last string, errno sys.Errno) {
	node = self.root
	for part := range strings.SplitSeq(strings.Trim(path.Clean("/"+name), "/"), "/") {
		if part == "" {
			continue
		}
		if node == nil {
			return nil, nil, "", sys.ENOENT
		}
		if node.children == nil {
			return nil, nil, "", sys.ENOTDIR
		}
		parent, last = node, part
		node = parent.children[part]
	}
	if strings.HasSuffix(name, "/") && node != nil && node.children == nil {
		return nil, nil, "", sys.ENOTDIR
	}
	return node, parent, last, 0
}

func (self *memoryNode) stat() wazerosys.Stat_t {
	stat := wazerosys.Stat_t{Dev: 1, Ino: self.inode, Mode: 0o644, Nlink: 1, Size: int64(len(self.content)), Atim: self.modNanos, Mtim: self.modNanos, Ctim: self.modNanos}
	if self.children != nil {
		stat.Mode = fs.ModeDir | 0o755
	}
	return stat
}

func (self *memoryNode) setTime(modNanos int64) sys.Errno {
	if modNanos != sys.UTIME_OMIT {
		self.modNanos = modNanos
	}
	return 0
}

func (self *memoryFiles) OpenFile(name string, flag sys.Oflag, perm fs.FileMode) (sys.File, sys.Errno) {
	node, parent, last, errno := self.find(name)
	if errno != 0 {
		return nil, errno
	}
	write := flag&(sys.O_RDWR|sys.O_WRONLY) != 0
	switch {
	case node == nil && flag&sys.O_CREAT == 0:
		return nil, sys.ENOENT
	case node == nil && (flag&sys.O_DIRECTORY != 0 || strings.HasSuffix(name, "/")):
		return nil, sys.EINVAL
	case node == nil:
		if node = self.add(parent, last, false); node == nil {
			return nil, sys.EIO
		}
	case flag&(sys.O_CREAT|sys.O_EXCL) == sys.O_CREAT|sys.O_EXCL:
		return nil, sys.EEXIST
	case node.children != nil && write:
		return nil, sys.EISDIR
	case node.children == nil && flag&sys.O_DIRECTORY != 0:
		return nil, sys.ENOTDIR
	}
	if node.children == nil && flag&sys.O_TRUNC != 0 {
		if errno := self.resize(node, 0); errno != 0 {
			return nil, errno
		}
	}
	node.openCount += 1
	handle := memoryHandle{files: self, node: node}
	if node.children != nil {
		return &memoryFolder{memoryHandle: handle}, 0
	}
	return &memoryFile{memoryHandle: handle, read: flag&sys.O_WRONLY == 0, write: write, appends: flag&sys.O_APPEND != 0}, 0
}

func (self *memoryFiles) Stat(name string) (wazerosys.Stat_t, sys.Errno) {
	node, _, _, errno := self.find(name)
	if errno == 0 && node == nil {
		errno = sys.ENOENT
	}
	if errno != 0 {
		return wazerosys.Stat_t{}, errno
	}
	return node.stat(), 0
}

func (self *memoryFiles) Lstat(name string) (wazerosys.Stat_t, sys.Errno) {
	return self.Stat(name)
}

func (self *memoryFiles) Mkdir(name string, perm fs.FileMode) sys.Errno {
	node, parent, last, errno := self.find(name)
	switch {
	case errno != 0:
		return errno
	case node != nil:
		return sys.EEXIST
	case self.add(parent, last, true) == nil:
		return sys.EIO
	}
	return 0
}

// There are no rights to change, so it changes none and says nothing.
func (self *memoryFiles) Chmod(name string, perm fs.FileMode) sys.Errno {
	_, errno := self.Stat(name)
	return errno
}

func (self *memoryFiles) Rename(from string, to string) sys.Errno {
	node, parent, last, errno := self.find(from)
	if errno != 0 {
		return errno
	}
	if node == nil {
		return sys.ENOENT
	}
	replaced, toParent, toLast, errno := self.find(to)
	switch {
	case errno != 0:
		return errno
	case parent == nil || toParent == nil:
		return sys.EINVAL
	case replaced == node:
		return 0
	case node.has(toParent):
		return sys.EINVAL
	case replaced != nil && replaced.children == nil && node.children != nil:
		return sys.ENOTDIR
	case replaced != nil && replaced.children != nil && node.children == nil:
		return sys.EISDIR
	case replaced != nil && 0 < len(replaced.children):
		return sys.ENOTEMPTY
	}
	if replaced != nil {
		self.remove(toParent, toLast)
	}
	delete(parent.children, last)
	toParent.children[toLast] = node
	self.byteCount += int64(len(toLast) - len(last))
	parent.modNanos = time.Now().UnixNano()
	toParent.modNanos = parent.modNanos
	return 0
}

// Whether other is this folder or lies in it.
func (self *memoryNode) has(other *memoryNode) bool {
	if self == other {
		return true
	}
	for _, child := range self.children {
		if child.children != nil && child.has(other) {
			return true
		}
	}
	return false
}

func (self *memoryFiles) Rmdir(name string) sys.Errno {
	node, parent, last, errno := self.find(name)
	switch {
	case errno != 0:
		return errno
	case node == nil:
		return sys.ENOENT
	case node.children == nil:
		return sys.ENOTDIR
	case parent == nil:
		return sys.EINVAL
	case 0 < len(node.children):
		return sys.ENOTEMPTY
	}
	self.remove(parent, last)
	return 0
}

func (self *memoryFiles) Unlink(name string) sys.Errno {
	node, parent, last, errno := self.find(name)
	switch {
	case errno != 0:
		return errno
	case node == nil:
		return sys.ENOENT
	case node.children != nil:
		return sys.EISDIR
	}
	self.remove(parent, last)
	return 0
}

func (self *memoryFiles) Utimens(name string, atim int64, mtim int64) sys.Errno {
	node, _, _, errno := self.find(name)
	if errno == 0 && node == nil {
		errno = sys.ENOENT
	}
	if errno != 0 {
		return errno
	}
	return node.setTime(mtim)
}

// What an open file and an open folder have alike.
type memoryHandle struct {
	files  *memoryFiles
	node   *memoryNode
	closed bool
}

func (self *memoryHandle) Dev() (uint64, sys.Errno)                 { return 1, 0 }
func (self *memoryHandle) Ino() (wazerosys.Inode, sys.Errno)        { return self.node.inode, 0 }
func (self *memoryHandle) Stat() (wazerosys.Stat_t, sys.Errno)      { return self.node.stat(), 0 }
func (self *memoryHandle) Sync() sys.Errno                          { return 0 }
func (self *memoryHandle) Datasync() sys.Errno                      { return 0 }
func (self *memoryHandle) Utimens(atim int64, mtim int64) sys.Errno { return self.node.setTime(mtim) }

func (self *memoryHandle) Close() sys.Errno {
	if !self.closed {
		self.closed = true
		self.node.openCount -= 1
		self.files.release(self.node)
	}
	return 0
}

type memoryFile struct {
	memoryHandle

	read    bool
	write   bool
	appends bool
	offset  int64
}

var _ sys.File = (*memoryFile)(nil)

func (self *memoryFile) IsDir() (bool, sys.Errno) { return false, 0 }
func (self *memoryFile) IsAppend() bool           { return self.appends }

func (self *memoryFile) SetAppend(enable bool) sys.Errno {
	self.appends = enable
	return 0
}

func (self *memoryFile) Readdir(n int) ([]sys.Dirent, sys.Errno) {
	return nil, sys.ENOTDIR
}

func (self *memoryFile) Read(into []byte) (int, sys.Errno) {
	n, errno := self.Pread(into, self.offset)
	self.offset += int64(n)
	return n, errno
}

func (self *memoryFile) Pread(into []byte, offset int64) (int, sys.Errno) {
	switch {
	case !self.read:
		return 0, sys.EBADF
	case offset < 0:
		return 0, sys.EINVAL
	case int64(len(self.node.content)) <= offset:
		return 0, 0
	}
	return copy(into, self.node.content[offset:]), 0
}

func (self *memoryFile) Seek(offset int64, whence int) (int64, sys.Errno) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += self.offset
	case io.SeekEnd:
		offset += int64(len(self.node.content))
	default:
		return 0, sys.EINVAL
	}
	if offset < 0 {
		return 0, sys.EINVAL
	}
	self.offset = offset
	return offset, 0
}

func (self *memoryFile) Write(content []byte) (int, sys.Errno) {
	if self.appends {
		self.offset = int64(len(self.node.content))
	}
	n, errno := self.Pwrite(content, self.offset)
	self.offset += int64(n)
	return n, errno
}

func (self *memoryFile) Pwrite(content []byte, offset int64) (int, sys.Errno) {
	switch {
	case !self.write:
		return 0, sys.EBADF
	case offset < 0 || self.files.maxByteCount < offset:
		return 0, sys.EINVAL
	case len(content) == 0:
		return 0, 0
	}
	if end := offset + int64(len(content)); int64(len(self.node.content)) < end {
		if errno := self.files.resize(self.node, end); errno != 0 {
			return 0, errno
		}
	}
	self.node.modNanos = time.Now().UnixNano()
	return copy(self.node.content[offset:], content), 0
}

func (self *memoryFile) Truncate(size int64) sys.Errno {
	if !self.write {
		return sys.EBADF
	}
	return self.files.resize(self.node, size)
}

type memoryFolder struct {
	memoryHandle
	sys.DirFile

	// what Readdir has yet to give, nil before its first
	names []string
}

var _ sys.File = (*memoryFolder)(nil)

// Back to the first name; nothing else is a place in a folder.
func (self *memoryFolder) Seek(offset int64, whence int) (int64, sys.Errno) {
	if offset != 0 || whence != io.SeekStart {
		return 0, sys.EINVAL
	}
	self.names = nil
	return 0, 0
}

// Fewer than n names mean the end to who asks, so a name that went since is still given.
func (self *memoryFolder) Readdir(n int) ([]sys.Dirent, sys.Errno) {
	if self.names == nil {
		self.names = append([]string{}, slices.Sorted(maps.Keys(self.node.children))...)
	}
	count := len(self.names)
	if 0 < n {
		count = min(n, count)
	}
	entries := []sys.Dirent{}
	for _, name := range self.names[:count] {
		entry := sys.Dirent{Name: name}
		if child := self.node.children[name]; child != nil {
			entry.Ino, entry.Type = child.inode, child.stat().Mode.Type()
		}
		entries = append(entries, entry)
	}
	self.names = self.names[count:]
	return entries, 0
}
