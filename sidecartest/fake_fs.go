// T2's disk for a local store (§22.4, §22.8; owner decision 816): the root's StorageFs in memory, with the durability a
// real disk has and no more.
//
//   - A file's bytes are durable as of its last Sync, and a directory's names as of its last SyncDirectory. Every
//     process sees what was written since; PowerLoss drops it. A file whose name is durable and whose bytes never were
//     comes back empty.
//   - KeepUnsyncedNames is a disk that writes names early: PowerLoss then keeps every name and drops only bytes that no
//     sync covered, so a rename issued before its file's sync shows as a damaged file.
//   - Each Process is a process on the machine: Kill ends it, its lock goes, its later calls fail, and what it wrote
//     stays, synced or not, as a killed process's writes stay in the system's cache. PowerLoss ends them all.
//   - Faults come from a FaultQueue under FaultOpFs, one for each step that changes the disk: FailBeforeApply changes
//     nothing and answers an error, ApplyThenDrop changes it and answers the same error, CrashBeforeApply and
//     CrashAfterApply kill the calling process around it, and PowerLoss cuts the power as the step begins. A call that
//     kills its caller never returns.
//   - DiskByteCount is the disk's size: a write past it answers ErrStorageDiskFull and changes nothing.
//
// Links, modes and times are not modelled: no store reads them. Safe for concurrent use.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The steps that change a disk, as a FaultOpFs key begins.
const (
	FakeFsWrite         = "write"
	FakeFsSync          = "sync"
	FakeFsCreate        = "create"
	FakeFsRename        = "rename"
	FakeFsRemove        = "remove"
	FakeFsMakeDirectory = "mkdir"
	// removes a directory
	FakeFsRemoveDirectory = "rmdir"
	FakeFsSyncDirectory   = "dirsync"
)

var (
	// What a step a plan failed answers: an I/O error, as a failing drive gives.
	ErrFakeFsIo = errors.New("fake disk: input/output error")
	// A call by a process that is dead.
	ErrFakeFsDead = errors.New("fake disk: the process is dead")
)

type FakeFsSettings struct {
	// The disk's size. Non-positive: no bound, and DiskSpace answers a terabyte free.
	DiskByteCount int64
	// Whether PowerLoss keeps the names no sync covered, dropping only bytes.
	KeepUnsyncedNames bool
}

func DefaultFakeFsSettings() *FakeFsSettings {
	return &FakeFsSettings{}
}

// One file or directory. A name points at one, and a rename moves the pointer.
type fakeFsNode struct {
	isDirectory bool
	// a file's bytes, as processes read them and as of its last sync
	content []byte
	synced  []byte
	// a directory's names, as processes read them and as of its last sync
	nodes       map[string]*fakeFsNode
	syncedNodes map[string]*fakeFsNode
}

func newFakeFsDirectory() *fakeFsNode {
	return &fakeFsNode{
		isDirectory: true,
		nodes:       map[string]*fakeFsNode{},
		syncedNodes: map[string]*fakeFsNode{},
	}
}

// One disk.
type FakeFs struct {
	faults   *FaultQueue
	settings *FakeFsSettings

	stateLock sync.Mutex
	root      *fakeFsNode
	byteCount int64
	// the processes on it that are alive
	processes map[*FakeFsProcess]bool
	// who holds each store's lock, by the lock's path
	lockProcesses map[string]*fakeFsLock
	// AtRead's call, and how many reads begin before it runs
	atRead      func()
	atReadCount int
}

// faults and settings may be nil, for a queue of the disk's own and the defaults.
func NewFakeFs(faults *FaultQueue, settings *FakeFsSettings) *FakeFs {
	if faults == nil {
		faults = NewFaultQueue()
	}
	if settings == nil {
		settings = DefaultFakeFsSettings()
	}
	return &FakeFs{
		faults:        faults,
		settings:      settings,
		root:          newFakeFsDirectory(),
		processes:     map[*FakeFsProcess]bool{},
		lockProcesses: map[string]*fakeFsLock{},
	}
}

func (self *FakeFs) Faults() *FaultQueue {
	return self.faults
}

// The disk as a process that lives while ctx does: an actor's context makes it that actor, which a crash of the process
// kills and whose death ends the process.
func (self *FakeFs) Process(ctx context.Context) *FakeFsProcess {
	process := &FakeFsProcess{disk: self, ctx: ctx}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.processes[process] = true
	return process
}

// The disk as a process of its own each time, for a test with no process to kill.
func (self *FakeFs) OpenStorageRoot(directory string) (sidecar.StorageRoot, error) {
	return self.Process(context.Background()).OpenStorageRoot(directory)
}

// Runs call once, as the nth read from now begins and before it is served: how a test has a process die under a read.
func (self *FakeFs) AtRead(nth int, call func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.atRead, self.atReadCount = call, nth
}

// Runs AtRead's call where this read is the one it waits for, with no lock held.
func (self *FakeFs) beginRead() {
	call := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.atRead == nil {
			return nil
		}
		self.atReadCount -= 1
		if 0 < self.atReadCount {
			return nil
		}
		call := self.atRead
		self.atRead = nil
		return call
	}()
	if call != nil {
		call()
	}
}

// Cuts the power: every process dies, and the disk keeps what a sync made durable, and the names too where
// KeepUnsyncedNames says so.
func (self *FakeFs) PowerLoss() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.powerLossWithLock()
}

func (self *FakeFs) powerLossWithLock() {
	clear(self.processes)
	clear(self.lockProcesses)
	self.root = self.root.durable(self.settings.KeepUnsyncedNames, map[*fakeFsNode]*fakeFsNode{})
	self.byteCount = self.root.countBytes(map[*fakeFsNode]bool{})
}

// The disk as it would stand if the power went now, as a disk of its own with no process on it and no faults, so a test
// can ask what is durable and go on.
func (self *FakeFs) Durable() *FakeFs {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	settings := *self.settings
	durable := NewFakeFs(nil, &settings)
	durable.root = self.root.durable(self.settings.KeepUnsyncedNames, map[*fakeFsNode]*fakeFsNode{})
	durable.byteCount = durable.root.countBytes(map[*fakeFsNode]bool{})
	return durable
}

// The node as a power cut leaves it. A file under two names stays one file.
func (self *fakeFsNode) durable(keepNames bool, durables map[*fakeFsNode]*fakeFsNode) *fakeFsNode {
	if durable, ok := durables[self]; ok {
		return durable
	}
	if !self.isDirectory {
		durable := &fakeFsNode{content: slices.Clone(self.synced), synced: slices.Clone(self.synced)}
		durables[self] = durable
		return durable
	}
	durable := newFakeFsDirectory()
	durables[self] = durable
	nodes := self.syncedNodes
	if keepNames {
		nodes = self.nodes
	}
	for name, node := range nodes {
		durable.nodes[name] = node.durable(keepNames, durables)
	}
	durable.syncedNodes = maps.Clone(durable.nodes)
	return durable
}

// The bytes of every file under the node, each file once.
func (self *fakeFsNode) countBytes(counted map[*fakeFsNode]bool) int64 {
	if counted[self] {
		return 0
	}
	counted[self] = true
	byteCount := int64(len(self.content))
	for _, node := range self.nodes {
		byteCount += node.countBytes(counted)
	}
	return byteCount
}

// Every file under a directory of the disk, by its path, in order.
func (self *FakeFs) Files(directory string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	files := []string{}
	var walk func(node *fakeFsNode, name string)
	walk = func(node *fakeFsNode, name string) {
		if !node.isDirectory {
			files = append(files, name)
			return
		}
		for _, child := range slices.Sorted(maps.Keys(node.nodes)) {
			walk(node.nodes[child], path.Join(name, child))
		}
	}
	if node := self.lookupWithLock(directory); node != nil {
		walk(node, path.Clean(directory))
	}
	slices.Sort(files)
	return files
}

// A file's bytes as processes read them, false for none.
func (self *FakeFs) Content(name string) ([]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	node := self.lookupWithLock(name)
	if node == nil || node.isDirectory {
		return nil, false
	}
	return slices.Clone(node.content), true
}

// Puts a file on the disk, durably, with the directories above it, as something other than the store would: another
// program, a damaged drive, a copy made by hand.
func (self *FakeFs) Plant(name string, content []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	parts := strings.Split(path.Clean(name), "/")
	node := self.root
	for _, part := range parts[:len(parts)-1] {
		child := node.nodes[part]
		if child == nil {
			child = newFakeFsDirectory()
			node.nodes[part] = child
			node.syncedNodes[part] = child
		}
		node = child
	}
	file := &fakeFsNode{content: slices.Clone(content), synced: slices.Clone(content)}
	node.nodes[parts[len(parts)-1]] = file
	node.syncedNodes[parts[len(parts)-1]] = file
	self.byteCount = self.root.countBytes(map[*fakeFsNode]bool{})
}

// Changes the disk's size, as a disk filling up or being freed does.
func (self *FakeFs) SetDiskByteCount(byteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	settings := *self.settings
	settings.DiskByteCount = byteCount
	self.settings = &settings
}

// The bytes of every file on the disk.
func (self *FakeFs) ByteCount() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.byteCount
}

// The node a path names, nil for none.
func (self *FakeFs) lookupWithLock(name string) *fakeFsNode {
	node := self.root
	for _, part := range strings.Split(path.Clean(name), "/") {
		if part == "." {
			continue
		}
		if !node.isDirectory {
			return nil
		}
		child, ok := node.nodes[part]
		if !ok {
			return nil
		}
		node = child
	}
	return node
}

// The directory a path's name is in, and that name.
func (self *FakeFs) parentWithLock(name string) (*fakeFsNode, string, error) {
	directory, base := path.Split(path.Clean(name))
	node := self.lookupWithLock(directory)
	if node == nil || !node.isDirectory {
		return nil, "", fs.ErrNotExist
	}
	return node, base, nil
}

// Room for byteCount more bytes.
func (self *FakeFs) growWithLock(byteCount int64) error {
	if 0 < self.settings.DiskByteCount && 0 < byteCount && self.settings.DiskByteCount < self.byteCount+byteCount {
		return fmt.Errorf("%w: fake disk", sidecar.ErrStorageDiskFull)
	}
	self.byteCount += byteCount
	return nil
}

// The disk as one process sees it, a StorageFs.
type FakeFsProcess struct {
	disk *FakeFs
	ctx  context.Context
}

// Ends the process: its locks go and its later calls fail. What it wrote stays.
func (self *FakeFsProcess) Kill() {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	self.killWithLock()
}

func (self *FakeFsProcess) killWithLock() {
	delete(self.disk.processes, self)
	for name, lock := range self.disk.lockProcesses {
		if lock.process == self {
			delete(self.disk.lockProcesses, name)
		}
	}
}

func (self *FakeFsProcess) Dead() bool {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	return self.deadWithLock()
}

func (self *FakeFsProcess) deadWithLock() bool {
	return !self.disk.processes[self] || self.ctx.Err() != nil
}

// A call that changes nothing, under the disk's lock, by a process that must be alive.
func (self *FakeFsProcess) read(call func() error) error {
	self.disk.beginRead()
	stopIfDead(self.ctx)
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	if self.deadWithLock() {
		return ErrFakeFsDead
	}
	return call()
}

// A step that changes the disk: its fault, then change under the disk's lock.
func (self *FakeFsProcess) step(directory string, step string, name string, change func() error) error {
	stopIfDead(self.ctx)
	if self.Dead() {
		return ErrFakeFsDead
	}
	plan := self.disk.faults.take(self.ctx, FaultOpFs, directory, step+"/"+name, true)
	result := FaultResult(0)
	if plan != nil {
		result = plan.Result
	}
	switch result {
	case FailBeforeApply:
		return ErrFakeFsIo
	case CrashBeforeApply:
		self.Kill()
		crashCaller(self.ctx)
	case PowerLoss:
		self.disk.PowerLoss()
		crashCaller(self.ctx)
	}
	err := func() error {
		self.disk.stateLock.Lock()
		defer self.disk.stateLock.Unlock()
		if self.deadWithLock() {
			return ErrFakeFsDead
		}
		return change()
	}()
	switch result {
	case ApplyThenDrop:
		if err == nil {
			return ErrFakeFsIo
		}
	case CrashAfterApply:
		self.Kill()
		crashCaller(self.ctx)
	}
	return err
}

// Opens a store's directory, made durably.
func (self *FakeFsProcess) OpenStorageRoot(directory string) (sidecar.StorageRoot, error) {
	if directory == "" || directory == "." || directory == ".." || strings.Contains(directory, "/") {
		return nil, fmt.Errorf("fake disk: %q names no store directory", directory)
	}
	err := self.read(func() error {
		disk := self.disk
		node := disk.root.nodes[directory]
		if node == nil {
			node = newFakeFsDirectory()
			disk.root.nodes[directory] = node
		}
		if !node.isDirectory {
			return errors.New("fake disk: a store directory that is a file")
		}
		disk.root.syncedNodes[directory] = node
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &fakeFsRoot{process: self, directory: directory}, nil
}

// One store's directory on the disk.
type fakeFsRoot struct {
	process   *FakeFsProcess
	directory string
}

// The disk's path of a name in the store.
func (self *fakeFsRoot) path(name string) string {
	return path.Join(self.directory, name)
}

func (self *fakeFsRoot) step(step string, name string, change func(disk *FakeFs) error) error {
	return self.process.step(self.directory, step, name, func() error { return change(self.process.disk) })
}

func fakeFsInfo(node *fakeFsNode) sidecar.StorageFileInfo {
	if node.isDirectory {
		return sidecar.StorageFileInfo{Kind: sidecar.StorageFileDirectory}
	}
	return sidecar.StorageFileInfo{Kind: sidecar.StorageFileRegular, ByteCount: int64(len(node.content))}
}

func (self *fakeFsRoot) Lstat(name string) (sidecar.StorageFileInfo, error) {
	var info sidecar.StorageFileInfo
	err := self.process.read(func() error {
		node := self.process.disk.lookupWithLock(self.path(name))
		if node == nil {
			return fs.ErrNotExist
		}
		info = fakeFsInfo(node)
		return nil
	})
	return info, err
}

func (self *fakeFsRoot) OpenFile(name string) (sidecar.StorageFile, error) {
	var file *fakeFsFile
	err := self.process.read(func() error {
		node := self.process.disk.lookupWithLock(self.path(name))
		if node == nil {
			return fs.ErrNotExist
		}
		file = &fakeFsFile{root: self, name: name, node: node, isReadOnly: true}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return file, nil
}

func (self *fakeFsRoot) CreateFile(name string) (sidecar.StorageFile, error) {
	var file *fakeFsFile
	err := self.step(FakeFsCreate, name, func(disk *FakeFs) error {
		parent, base, err := disk.parentWithLock(self.path(name))
		if err != nil {
			return err
		}
		if _, ok := parent.nodes[base]; ok {
			return fs.ErrExist
		}
		// a disk with no byte left takes no new file either
		if err := disk.growWithLock(1); err != nil {
			return err
		}
		disk.byteCount -= 1
		node := &fakeFsNode{}
		parent.nodes[base] = node
		file = &fakeFsFile{root: self, name: name, node: node}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return file, nil
}

func (self *fakeFsRoot) Rename(oldName string, newName string) error {
	return self.step(FakeFsRename, newName, func(disk *FakeFs) error {
		oldParent, oldBase, err := disk.parentWithLock(self.path(oldName))
		if err != nil {
			return err
		}
		node, ok := oldParent.nodes[oldBase]
		if !ok {
			return fs.ErrNotExist
		}
		newParent, newBase, err := disk.parentWithLock(self.path(newName))
		if err != nil {
			return err
		}
		replaced := newParent.nodes[newBase]
		if replaced == node {
			return nil
		}
		if replaced != nil && (replaced.isDirectory || node.isDirectory) {
			return errors.New("fake disk: a rename over a directory")
		}
		if replaced != nil {
			disk.byteCount -= int64(len(replaced.content))
		}
		delete(oldParent.nodes, oldBase)
		newParent.nodes[newBase] = node
		return nil
	})
}

func (self *fakeFsRoot) Remove(name string) error {
	return self.step(FakeFsRemove, name, func(disk *FakeFs) error {
		parent, base, err := disk.parentWithLock(self.path(name))
		if err != nil {
			return err
		}
		node, ok := parent.nodes[base]
		if !ok {
			return fs.ErrNotExist
		}
		if node.isDirectory {
			return errors.New("fake disk: a directory is no file")
		}
		disk.byteCount -= int64(len(node.content))
		delete(parent.nodes, base)
		return nil
	})
}

func (self *fakeFsRoot) RemoveDirectory(name string) error {
	return self.step(FakeFsRemoveDirectory, name, func(disk *FakeFs) error {
		parent, base, err := disk.parentWithLock(self.path(name))
		if err != nil {
			return err
		}
		node, ok := parent.nodes[base]
		if !ok {
			return fs.ErrNotExist
		}
		if !node.isDirectory || 0 < len(node.nodes) {
			return errors.New("fake disk: not an empty directory")
		}
		delete(parent.nodes, base)
		return nil
	})
}

func (self *fakeFsRoot) MakeDirectory(name string) error {
	return self.step(FakeFsMakeDirectory, name, func(disk *FakeFs) error {
		parent, base, err := disk.parentWithLock(self.path(name))
		if err != nil {
			return err
		}
		if _, ok := parent.nodes[base]; ok {
			return fs.ErrExist
		}
		parent.nodes[base] = newFakeFsDirectory()
		return nil
	})
}

func (self *fakeFsRoot) SyncDirectory(name string) error {
	return self.step(FakeFsSyncDirectory, name, func(disk *FakeFs) error {
		node := disk.lookupWithLock(self.path(name))
		if node == nil || !node.isDirectory {
			return fs.ErrNotExist
		}
		node.syncedNodes = maps.Clone(node.nodes)
		return nil
	})
}

func (self *fakeFsRoot) OpenDirectory(name string) (sidecar.StorageDirectory, error) {
	var directory *fakeFsDirectory
	err := self.process.read(func() error {
		node := self.process.disk.lookupWithLock(self.path(name))
		if node == nil || !node.isDirectory {
			return fs.ErrNotExist
		}
		// the reverse of the names' own order, so a store that counts on an order fails the same way each run
		names := slices.Sorted(maps.Keys(node.nodes))
		slices.Reverse(names)
		directory = &fakeFsDirectory{root: self, node: node, names: names}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return directory, nil
}

func (self *fakeFsRoot) Lock(name string) (io.Closer, error) {
	lock := &fakeFsLock{process: self.process, path: self.path(name)}
	err := self.process.read(func() error {
		disk := self.process.disk
		// the holder's file stays once it is dead, and the lock on it does not
		if held, ok := disk.lockProcesses[lock.path]; ok && !held.process.deadWithLock() {
			return sidecar.ErrStorageHeld
		}
		parent, base, err := disk.parentWithLock(lock.path)
		if err != nil {
			return err
		}
		if _, ok := parent.nodes[base]; !ok {
			parent.nodes[base] = &fakeFsNode{}
		}
		disk.lockProcesses[lock.path] = lock
		return nil
	})
	if err != nil {
		return nil, err
	}
	return lock, nil
}

func (self *fakeFsRoot) DiskSpace() (*sidecar.StorageDiskSpace, error) {
	var space *sidecar.StorageDiskSpace
	err := self.process.read(func() error {
		disk := self.process.disk
		byteCount := disk.settings.DiskByteCount
		if byteCount <= 0 {
			byteCount = disk.byteCount + 1024*1024*1024*1024
		}
		space = &sidecar.StorageDiskSpace{ByteCount: byteCount, FreeByteCount: max(0, byteCount-disk.byteCount)}
		return nil
	})
	return space, err
}

func (self *fakeFsRoot) Close() error {
	return nil
}

// A store's lock, held by a process until it closes it or dies.
type fakeFsLock struct {
	process *FakeFsProcess
	path    string
}

func (self *fakeFsLock) Close() error {
	disk := self.process.disk
	disk.stateLock.Lock()
	defer disk.stateLock.Unlock()
	if disk.lockProcesses[self.path] == self {
		delete(disk.lockProcesses, self.path)
	}
	return nil
}

// One open file.
type fakeFsFile struct {
	root       *fakeFsRoot
	name       string
	node       *fakeFsNode
	isReadOnly bool
}

func (self *fakeFsFile) ReadAt(p []byte, offset int64) (int, error) {
	count := 0
	err := self.root.process.read(func() error {
		if self.node.isDirectory {
			return errors.New("fake disk: a read of a directory")
		}
		if offset < int64(len(self.node.content)) {
			count = copy(p, self.node.content[offset:])
		}
		if count < len(p) {
			return io.EOF
		}
		return nil
	})
	return count, err
}

func (self *fakeFsFile) WriteAt(p []byte, offset int64) (int, error) {
	if self.isReadOnly {
		return 0, errors.New("fake disk: a write of a file open to read")
	}
	count := 0
	err := self.root.step(FakeFsWrite, self.name, func(disk *FakeFs) error {
		end := offset + int64(len(p))
		if int64(len(self.node.content)) < end {
			if err := disk.growWithLock(end - int64(len(self.node.content))); err != nil {
				return err
			}
			self.node.content = append(self.node.content, make([]byte, end-int64(len(self.node.content)))...)
		}
		count = copy(self.node.content[offset:], p)
		return nil
	})
	return count, err
}

func (self *fakeFsFile) Info() (sidecar.StorageFileInfo, error) {
	var info sidecar.StorageFileInfo
	err := self.root.process.read(func() error {
		info = fakeFsInfo(self.node)
		return nil
	})
	return info, err
}

func (self *fakeFsFile) Sync() error {
	return self.root.step(FakeFsSync, self.name, func(disk *FakeFs) error {
		self.node.synced = slices.Clone(self.node.content)
		return nil
	})
}

func (self *fakeFsFile) Close() error {
	return nil
}

// One open directory: the names it held as it opened, as they stand when they are read.
type fakeFsDirectory struct {
	root  *fakeFsRoot
	node  *fakeFsNode
	names []string
}

func (self *fakeFsDirectory) Next(count int) ([]sidecar.StorageDirectoryEntry, error) {
	if count <= 0 {
		return nil, errors.New("fake disk: a read of no names")
	}
	entries := []sidecar.StorageDirectoryEntry{}
	err := self.root.process.read(func() error {
		for 0 < len(self.names) && len(entries) < count {
			name := self.names[0]
			self.names = self.names[1:]
			if node, ok := self.node.nodes[name]; ok {
				entries = append(entries, sidecar.StorageDirectoryEntry{Name: name, Kind: fakeFsInfo(node).Kind})
			}
		}
		if len(entries) == 0 {
			return io.EOF
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func (self *fakeFsDirectory) Close() error {
	return nil
}
