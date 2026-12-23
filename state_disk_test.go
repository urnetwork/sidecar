// A disk with the durability a real one has and no more, under a SidecarStoreBackend (§22.8; DESIGN-COMPUTE MANY-2). A
// file's bytes are durable as of its last Sync, and a directory's names as of its last sync, each on its own: a synced
// file in a directory whose name was never synced is gone after a power cut. Every step that changes the disk is
// numbered, so a run can die at any of them, or have one fail with the machine still on.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
)

// What a power cut leaves of what no sync covered.
type testDiskCut int

const (
	// Nothing: neither names nor bytes.
	testDiskCutAll testDiskCut = iota
	// Everything: the process was killed and the machine stayed on.
	testDiskCutNone
	// Every name, and only synced bytes behind it.
	testDiskCutBytes
	// Names as synced, and an appended tail cut in its middle.
	testDiskCutHalf
	// Names as synced, and an appended tail at its full length, never written: zeros.
	testDiskCutZero
	// Names as synced, and an appended tail whose first half was never written: pages reach a medium in any order.
	testDiskCutHole
)

var testDiskCuts = []testDiskCut{testDiskCutAll, testDiskCutNone, testDiskCutBytes, testDiskCutHalf, testDiskCutZero, testDiskCutHole}

// One file: what processes read, and what its last Sync covered.
type testDiskFile struct {
	content []byte
	synced  []byte
}

// The machine. Safe for concurrent use.
type testDisk struct {
	stateLock sync.Mutex
	// by path, and by directory, as processes see them and as synced
	files             map[string]*testDiskFile
	durableFiles      map[string]*testDiskFile
	directories       map[string]bool
	durableDirs       map[string]bool
	steps             int
	dieAt             int
	faultAt           int
	faultAppliesFirst bool
	// which syncs of files and directories fail, one in this many: 1 for all, 0 for none
	syncFaultInterval int
	dead              bool
	trace             []string
	// how many times each kind of step ran: "sync", "dirsync" and the rest
	kindCounts map[string]int
	// the bytes written to files of any kind
	writtenByteCount int
	// runs inside each Sync of an appender, before it covers anything, with nothing held
	onAppendSync func()
	// runs after each Write of an appender, with nothing held
	onAppended func()
}

// A disk with nothing on it.
func newTestDisk() *testDisk {
	return &testDisk{
		files:        map[string]*testDiskFile{},
		durableFiles: map[string]*testDiskFile{},
		directories:  map[string]bool{},
		durableDirs:  map[string]bool{},
		kindCounts:   map[string]int{},
	}
}

// The syncs made so far, files' and directories'.
func (self *testDisk) syncCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.kindCounts["sync"] + self.kindCounts["dirsync"]
}

// Counts a step and makes its change, unless the machine is off, goes off here or fails it here.
func (self *testDisk) stepWithLock(kind string, name string, change func()) error {
	if self.dead {
		return errKilled
	}
	self.steps += 1
	self.kindCounts[kind] += 1
	self.trace = append(self.trace, kind+" "+name)
	if self.steps == self.dieAt {
		self.dead = true
		return errKilled
	}
	if self.steps == self.faultAt {
		if self.faultAppliesFirst {
			change()
		}
		return errMediumFault
	}
	if isSync := kind == "sync" || kind == "dirsync"; isSync && 0 < self.syncFaultInterval &&
		(self.kindCounts["sync"]+self.kindCounts["dirsync"])%self.syncFaultInterval == 0 {
		return errMediumFault
	}
	change()
	return nil
}

// Turns the machine off, and on again on what cut leaves.
func (self *testDisk) reboot(cut testDiskCut) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	files, directories := self.durableFiles, self.durableDirs
	if cut == testDiskCutNone || cut == testDiskCutBytes {
		files, directories = self.files, self.directories
	}
	kept := map[string]*testDiskFile{}
	fileCopies := map[*testDiskFile]*testDiskFile{}
	for name, file := range files {
		reachable := true
		for directory := path.Dir(name); directory != "."; directory = path.Dir(directory) {
			reachable = reachable && directories[directory]
		}
		if !reachable {
			continue
		}
		if _, ok := fileCopies[file]; !ok {
			content := cutTestDiskFile(file, cut)
			fileCopies[file] = &testDiskFile{content: content, synced: bytes.Clone(content)}
		}
		kept[name] = fileCopies[file]
	}
	keptDirectories := map[string]bool{}
	for directory := range directories {
		reachable := true
		for above := directory; above != "."; above = path.Dir(above) {
			reachable = reachable && directories[above]
		}
		if reachable {
			keptDirectories[directory] = true
		}
	}
	self.files, self.durableFiles = kept, maps.Clone(kept)
	self.directories, self.durableDirs = keptDirectories, maps.Clone(keptDirectories)
	self.steps, self.dieAt, self.faultAt, self.dead, self.trace = 0, 0, 0, false, nil
	self.kindCounts = map[string]int{}
}

// A file's bytes after a cut.
func cutTestDiskFile(file *testDiskFile, cut testDiskCut) []byte {
	if cut == testDiskCutNone {
		return bytes.Clone(file.content)
	}
	tail, isAppended := bytes.CutPrefix(file.content, file.synced)
	if !isAppended || cut == testDiskCutAll || cut == testDiskCutBytes {
		return bytes.Clone(file.synced)
	}
	tail = bytes.Clone(tail)
	switch cut {
	case testDiskCutHalf:
		tail = tail[:len(tail)/2]
	case testDiskCutZero:
		clear(tail)
	case testDiskCutHole:
		clear(tail[:len(tail)/2])
	}
	return slices.Concat(file.synced, tail)
}

// An independent copy as it stands, for a run that dies at another step.
func (self *testDisk) clone() *testDisk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := newTestDisk()
	fileCopies := map[*testDiskFile]*testDiskFile{}
	copyFiles := func(files map[string]*testDiskFile) map[string]*testDiskFile {
		copies := map[string]*testDiskFile{}
		for name, file := range files {
			if _, ok := fileCopies[file]; !ok {
				fileCopies[file] = &testDiskFile{content: bytes.Clone(file.content), synced: bytes.Clone(file.synced)}
			}
			copies[name] = fileCopies[file]
		}
		return copies
	}
	copied.files, copied.durableFiles = copyFiles(self.files), copyFiles(self.durableFiles)
	copied.directories, copied.durableDirs = maps.Clone(self.directories), maps.Clone(self.durableDirs)
	return copied
}

// Makes every directory down to name exist, unsynced.
func (self *testDisk) makeDirectoriesWithLock(name string) {
	for directory := path.Dir(name); directory != "."; directory = path.Dir(directory) {
		self.directories[directory] = true
	}
}

// Makes the names in directory durable as they stand, files and directories both.
func (self *testDisk) syncDirectoryWithLock(directory string) {
	for name, file := range self.files {
		if path.Dir(name) == directory {
			self.durableFiles[name] = file
		}
	}
	for name := range self.durableFiles {
		if _, ok := self.files[name]; !ok && path.Dir(name) == directory {
			delete(self.durableFiles, name)
		}
	}
	for name := range self.directories {
		if path.Dir(name) == directory {
			self.durableDirs[name] = true
		}
	}
}

// See SidecarStoreBackend.
func (self *testDisk) Open(name string) (io.ReadCloser, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.dead {
		return nil, errKilled
	}
	file, ok := self.files[name]
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	return io.NopCloser(bytes.NewReader(bytes.Clone(file.content))), nil
}

// See SidecarStoreBackend.
func (self *testDisk) CreateTemp() (SidecarStoreBackendFile, error) {
	return &testDiskTemp{disk: self, file: &testDiskFile{}}, nil
}

// See SidecarStoreBackend.
func (self *testDisk) SyncDirectory(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stepWithLock("dirsync", path.Dir(name), func() { self.syncDirectoryWithLock(path.Dir(name)) })
}

// See SidecarStoreBackend.
func (self *testDisk) Remove(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stepWithLock("remove", name, func() { delete(self.files, name) })
}

// See SidecarStoreBackend.
func (self *testDisk) List(prefix string) ([]SidecarStoreEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.dead {
		return nil, errKilled
	}
	entries := []SidecarStoreEntry{}
	for _, name := range slices.Sorted(maps.Keys(self.files)) {
		if strings.HasPrefix(name, prefix) {
			entries = append(entries, SidecarStoreEntry{Name: name, ByteCount: int64(len(self.files[name].content))})
		}
	}
	return entries, nil
}

// See SidecarStoreBackend. Temp files die with the machine, and scratch files are swept as on a real one.
func (self *testDisk) RemoveTemp() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for name := range self.files {
		if isNetworkScratchPath(name) {
			delete(self.files, name)
		}
	}
	return nil
}

// See sidecarStoreDirectoryRemover.
func (self *testDisk) RemoveDirectory(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.stepWithLock("remove", name, func() {
		for held := range self.files {
			if strings.HasPrefix(held, name+"/") {
				delete(self.files, held)
			}
		}
	})
	if err != nil {
		return err
	}
	return self.stepWithLock("dirsync", name, func() {
		for directory := range self.directories {
			if directory == name || strings.HasPrefix(directory, name+"/") {
				self.syncDirectoryWithLock(directory)
			}
		}
	})
}

// See SidecarStoreLogBackend.
func (self *testDisk) WriteUnsynced(name string, content []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stepWithLock("write", name, func() {
		self.makeDirectoriesWithLock(name)
		self.files[name] = &testDiskFile{content: bytes.Clone(content)}
	})
}

// See SidecarStoreLogBackend. Each file and each directory is a step of its own.
func (self *testDisk) SyncFiles(names []string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	directories := map[string]bool{".": true}
	for _, name := range names {
		if file, ok := self.files[name]; ok {
			if err := self.stepWithLock("sync", name, func() { file.synced = bytes.Clone(file.content) }); err != nil {
				return err
			}
		}
		for directory := path.Dir(name); directory != "."; directory = path.Dir(directory) {
			directories[directory] = true
		}
	}
	for _, directory := range slices.Sorted(maps.Keys(directories)) {
		if err := self.stepWithLock("dirsync", directory, func() { self.syncDirectoryWithLock(directory) }); err != nil {
			return err
		}
	}
	return nil
}

// See SidecarStoreBackend. The directories it makes are durable, as the file system's own backend has them.
func (self *testDisk) OpenAppend(name string) (SidecarStoreBackendAppendFile, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.dead {
		return nil, false, errKilled
	}
	file, ok := self.files[name]
	if !ok {
		file = &testDiskFile{}
		if err := self.stepWithLock("create", name, func() {
			self.makeDurableDirectoriesWithLock(name)
			self.files[name] = file
		}); err != nil {
			return nil, false, err
		}
	}
	return &testDiskAppender{disk: self, name: name, file: file}, !ok, nil
}

// Makes name's directories exist and survive.
func (self *testDisk) makeDurableDirectoriesWithLock(name string) {
	self.makeDirectoriesWithLock(name)
	for directory := path.Dir(name); directory != "."; directory = path.Dir(directory) {
		self.durableDirs[directory] = true
	}
}

// A file with no name yet.
type testDiskTemp struct {
	disk *testDisk
	file *testDiskFile
}

// Appends p.
func (self *testDiskTemp) Write(p []byte) (int, error) {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	if self.disk.dead {
		return 0, errKilled
	}
	self.disk.writtenByteCount += len(p)
	self.file.content = append(self.file.content, p...)
	return len(p), nil
}

// Covers what was written.
func (self *testDiskTemp) Sync() error {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	return self.disk.stepWithLock("sync", "a temp file", func() { self.file.synced = bytes.Clone(self.file.content) })
}

// Names the file, its directories made durable.
func (self *testDiskTemp) Rename(name string) error {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	return self.disk.stepWithLock("rename", name, func() {
		self.disk.makeDurableDirectoriesWithLock(name)
		self.disk.files[name] = self.file
	})
}

// Nothing to drop.
func (self *testDiskTemp) Discard() error {
	return nil
}

// An appender, which takes a Write while a Sync runs.
type testDiskAppender struct {
	disk *testDisk
	name string
	file *testDiskFile
}

// Appends p. A machine that dies here has written half of it.
func (self *testDiskAppender) Write(p []byte) (int, error) {
	self.disk.stateLock.Lock()
	onAppended := self.disk.onAppended
	self.disk.stateLock.Unlock()
	if onAppended != nil {
		defer onAppended()
	}
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	self.disk.writtenByteCount += len(p)
	wasOn := !self.disk.dead
	err := self.disk.stepWithLock("append", self.name, func() { self.file.content = append(self.file.content, p...) })
	if err != nil && wasOn {
		self.file.content = append(self.file.content, p[:len(p)/2]...)
		return len(p) / 2, err
	}
	return len(p), err
}

// The bytes a process reads.
func (self *testDiskAppender) Size() (int64, error) {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	return int64(len(self.file.content)), nil
}

// Cuts the file.
func (self *testDiskAppender) Truncate(byteCount int64) error {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	if int64(len(self.file.content)) < byteCount {
		return ErrSidecarStoreFailed
	}
	return self.disk.stepWithLock("truncate", self.name, func() { self.file.content = bytes.Clone(self.file.content[:byteCount]) })
}

// Covers what was written before it began, and not what is written while it runs.
func (self *testDiskAppender) Sync() error {
	covered, onSync := func() ([]byte, func()) {
		self.disk.stateLock.Lock()
		defer self.disk.stateLock.Unlock()
		return bytes.Clone(self.file.content), self.disk.onAppendSync
	}()
	if onSync != nil {
		onSync()
	}
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	return self.disk.stepWithLock("sync", self.name, func() { self.file.synced = covered })
}

// Nothing to end.
func (self *testDiskAppender) Close() error {
	return nil
}

var _ SidecarStoreLogBackend = (*testDisk)(nil)
var _ sidecarStoreDirectoryRemover = (*testDisk)(nil)

// The disk itself: a synced file whose directory was not is lost, and each cut leaves what it says.
func TestTestDiskKeepsOnlyWhatWasSynced(t *testing.T) {
	disk := newTestDisk()
	if err := disk.WriteUnsynced("a/b/unsynced", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := disk.WriteUnsynced("a/b/synced", []byte("two")); err != nil {
		t.Fatal(err)
	}
	if err := disk.SyncFiles([]string{"a/b/synced"}); err != nil {
		t.Fatal(err)
	}
	appender, _, err := disk.OpenAppend("log/1")
	if err != nil {
		t.Fatal(err)
	}
	appender.Write([]byte("durable"))
	if err := errors.Join(appender.Sync(), disk.SyncDirectory("log/1")); err != nil {
		t.Fatal(err)
	}
	appender.Write([]byte("tail"))
	for _, want := range []struct {
		cut      testDiskCut
		unsynced string
		log      string
	}{
		// its directory was synced with the other file, so its name is there and its bytes are not
		{cut: testDiskCutAll, log: "durable"},
		{cut: testDiskCutNone, unsynced: "one", log: "durabletail"},
		{cut: testDiskCutBytes, log: "durable"},
		{cut: testDiskCutHalf, unsynced: "o", log: "durableta"},
		{cut: testDiskCutZero, unsynced: "\x00\x00\x00", log: "durable\x00\x00\x00\x00"},
		{cut: testDiskCutHole, unsynced: "\x00ne", log: "durable\x00\x00il"},
	} {
		cutDisk := disk.clone()
		cutDisk.reboot(want.cut)
		for name, content := range map[string]string{"a/b/synced": "two", "a/b/unsynced": want.unsynced, "log/1": want.log} {
			reader, err := cutDisk.Open(name)
			if err != nil {
				t.Fatalf("cut %d: %s: %v", want.cut, name, err)
			}
			got, _ := io.ReadAll(reader)
			if string(got) != content {
				t.Fatalf("cut %d: %s holds %q, want %q", want.cut, name, got, content)
			}
		}
	}

	// a file synced in a directory whose own name was not
	disk = newTestDisk()
	temp := &testDiskFile{content: []byte("x"), synced: []byte("x")}
	disk.directories["new"], disk.files["new/file"], disk.durableFiles["new/file"] = true, temp, temp
	disk.reboot(testDiskCutAll)
	if _, err := disk.Open("new/file"); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatal(fmt.Errorf("a file outlived its directory: %w", err))
	}
}
