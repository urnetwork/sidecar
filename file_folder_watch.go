//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// Watch before scanning an attached folder. An overflow, restart or polling
// interval takes the same rescan path. Searches do no work on the host.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// A prior scan is only a hint about identity. It cannot resurrect a file
// or authorize access. The current scan must independently find each path.
type fileFolderHint struct {
	File        *FileName
	Device      uint64
	Inode       uint64
	ChangeNanos int64
}

// A parent may be a link, but the selected directory must be a real
// leaf. Verify the same directory after resolving its parents.
func fileFolderDirectory(folder string) (string, fs.FileInfo, error) {
	if !filepath.IsAbs(folder) || filepath.Clean(folder) != folder {
		return "", nil, errHarnessDesignNotAllowed
	}
	info, err := os.Lstat(folder)
	if err != nil || !info.IsDir() {
		return "", nil, errHarnessDesignNotAllowed
	}
	canonical, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return "", nil, errHarnessDesignNotAllowed
	}
	resolved, err := os.Lstat(canonical)
	if err != nil || !resolved.IsDir() || !os.SameFile(info, resolved) {
		return "", nil, errHarnessDesignNotAllowed
	}
	return canonical, info, nil
}

// Neither a root, a home directory, its ancestors nor a link can be a
// worktree. Require the caller to identify this host's home directory.
func fileFolderPath(folder, home string) (string, error) {
	root, _, err := fileFolderAnchor(folder, home)
	return root, err
}

// Whether folder is the home folder or one above it, however its path is written. Another case names the same directory
// on most Macs, as does the path through the data volume, and links resolve to neither.
func fileFolderHolds(folder fs.FileInfo, home string) bool {
	for {
		if held, err := os.Stat(home); err == nil && os.SameFile(held, folder) {
			return true
		}
		above := filepath.Dir(home)
		if above == home {
			return false
		}
		home = above
	}
}

// Pin the selected directory's identity through opening and later reads.
// A replacement directory at the same path is a different registration.
func fileFolderAnchor(folder, home string) (string, fs.FileInfo, error) {
	if !filepath.IsAbs(home) {
		return "", nil, errHarnessDesignNotAllowed
	}
	canonical, info, err := fileFolderDirectory(folder)
	if err != nil {
		return "", nil, errHarnessDesignNotAllowed
	}
	personal, err := filepath.EvalSymlinks(home)
	if err != nil || canonical == filepath.Dir(canonical) {
		return "", nil, errHarnessDesignNotAllowed
	}
	if relative, err := filepath.Rel(canonical, personal); err == nil && filepath.IsLocal(relative) || fileFolderHolds(info, personal) {
		return "", nil, errHarnessDesignNotAllowed
	}
	if parent, err := os.Stat(filepath.Dir(canonical)); err == nil {
		device, _ := folderDiskId(info)
		above, _ := folderDiskId(parent)
		if above != device {
			return "", nil, errHarnessDesignNotAllowed
		}
	} else {
		return "", nil, errHarnessDesignNotAllowed
	}
	for _, part := range strings.Split(filepath.ToSlash(canonical), "/") {
		if strings.EqualFold(part, ".git") || part == threadJjName || strings.EqualFold(part, ".ur-index") {
			return "", nil, errHarnessDesignNotAllowed
		}
	}
	return filepath.ToSlash(canonical), info, nil
}

// A worktree verified by an attached session or added by the person. A
// duplicate session shares the same watch, snapshot and stable identities.
// A nil watch polls, as does a host whose watch budget is exhausted.
func (self *Sidecar) WatchFileFolder(folder, home string, watch func(string, func()) (func(), error)) error {
	if watch == nil {
		return self.WatchFilePaths(folder, home, nil)
	}
	return self.WatchFilePaths(folder, home, func(root string, changed func(string)) (func(), error) {
		return watch(root, func() { changed("") })
	})
}

// The daemon can report the specific relative path that changed. An
// empty path means an overflow, and restarts the scan at the root.
func (self *Sidecar) WatchFilePaths(folder, home string, watch func(string, func(string)) (func(), error)) error {
	return self.watchFilePaths(folder, home, "", nil, watch)
}

// Bind a restore point's checked containment to the same real leaf at
// registration. A parent may have moved after the containment check.
func (self *Sidecar) WatchCheckedFilePaths(folder, home, canonical string, expected fs.FileInfo, watch func(string, func(string)) (func(), error)) error {
	if expected == nil || !expected.IsDir() || !filepath.IsAbs(canonical) {
		return errHarnessDesignNotAllowed
	}
	return self.watchFilePaths(folder, home, filepath.ToSlash(canonical), expected, watch)
}

// Registration is shared with a person's explicit selection. Only the
// already checked restore path additionally carries an expected identity.
func (self *Sidecar) watchFilePaths(folder, home, canonical string, expected fs.FileInfo, watch func(string, func(string)) (func(), error)) error {
	root, anchor, err := fileFolderAnchor(folder, home)
	if err != nil {
		return err
	}
	if expected != nil && (canonical != root || !os.SameFile(expected, anchor)) {
		return errHarnessDesignNotAllowed
	}
	identity := self.Identity()
	if identity == nil || self.ctx == nil {
		return errHarnessDesignNotAllowed
	}
	registry := self.folderSet()
	index := &fileFolder{root: root, anchor: anchor, deviceId: identity.SidecarId, names: &workspaceNames{deviceId: identity.SidecarId}, warning: "Indexing folder", indexing: true, label: fileFolderLabel(root, home)}
	ctx, cancel := context.WithCancel(self.ctx)
	index.cancel = cancel
	previous, err := registry.register(filepath.ToSlash(folder), index)
	if err != nil {
		cancel()
		return err
	}
	if previous != nil {
		if previous.deviceId == identity.SidecarId {
			cancel()
			return nil
		}
		previous.cancel()
	}
	store, err := self.LocalStore().Directory("file-names", "search")
	if err != nil {
		self.removeFileFolder(index)
		return err
	}
	editors := self.editors()
	editors.stateLock.Lock()
	native := editors.nativeFolder
	editors.stateLock.Unlock()
	go func() {
		defer self.removeFileFolder(index)
		index.observe(ctx, self.clock, store, native, watch, func() bool {
			held := self.Identity()
			return held != nil && held.SidecarId == identity.SidecarId && held.NetworkId == identity.NetworkId
		})
	}()
	return nil
}

// The folder as its person writes it, from their home folder where it is in there.
func fileFolderLabel(root, home string) string {
	personal, err := filepath.EvalSymlinks(home)
	if err != nil {
		return root
	}
	relative, err := filepath.Rel(personal, filepath.FromSlash(root))
	if err != nil || !filepath.IsLocal(relative) {
		return root
	}
	return "~/" + filepath.ToSlash(relative)
}

// Register every supplied spelling even where the watch already exists.
// An active enrollment cannot move an earlier registration by retargeting
// a parent. Only the canonical name is enumerated by search.
func (self *fileFolderSet) register(name string, index *fileFolder) (*fileFolder, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, existing := range []*fileFolder{self.spellings[name], self.spellings[index.root], self.folders[name]} {
		if existing != nil && existing.deviceId == index.deviceId && existing.root != index.root {
			return nil, errHarnessDesignNotAllowed
		}
	}
	previous := self.folders[index.root]
	if previous != nil && previous.deviceId == index.deviceId && previous.anchor != nil && !os.SameFile(previous.anchor, index.anchor) {
		return nil, errHarnessDesignNotAllowed
	}
	if previous == nil || previous.deviceId != index.deviceId {
		self.folders[index.root] = index
	}
	if name != index.root {
		if self.spellings == nil {
			self.spellings = map[string]*fileFolder{}
		}
		self.spellings[name] = self.folders[index.root]
	}
	return previous, nil
}

// Removal uses the exact registered spelling even if a parent moved or
// disappeared. Lookup independently checks the current directory below.
func (self *fileFolderSet) registered(name string) *fileFolder {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return nil
	}
	name = filepath.ToSlash(name)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.folders[name]; held != nil {
		return held
	}
	if held := self.spellings[name]; held != nil && self.folders[held.root] == held {
		return held
	}
	return nil
}

// Concurrent replacement must not detach the newer enrollment's watch.
func (self *Sidecar) removeFileFolder(index *fileFolder) {
	registry := self.folderSet()
	registry.stateLock.Lock()
	if registry.folders[index.root] == index {
		delete(registry.folders, index.root)
	}
	for name, held := range registry.spellings {
		if held == index {
			delete(registry.spellings, name)
		}
	}
	registry.stateLock.Unlock()
	index.cancel()
}

// Stop indexing a folder removed in Settings. An already absent watch
// needs no action and cannot bring the index back.
func (self *Sidecar) UnwatchFileFolder(folder string) {
	index := self.folderSet().registered(folder)
	if index != nil {
		self.removeFileFolder(index)
	}
}

// Return ids only for a currently watched worktree, so that ingest and
// local search agree after an in-place rename or a resumed session.
func (self *Sidecar) FileFolderIds(folder string) map[string]Id {
	snap := self.fileFolderSnapshot(folder, nil)
	if snap == nil {
		return nil
	}
	ids := map[string]Id{}
	for name, row := range snap.paths {
		if row.file.Kind == "file" && (row.info == nil || row.info.Mode().IsRegular()) {
			ids[name] = row.file.FileId
		}
	}
	return ids
}

// File ids and coverage consume one immutable snapshot under the same registration checks.
func (self *Sidecar) fileFolderSnapshot(folder string, expected *fileFolder) *workspaceSnapshot {
	identity := self.Identity()
	if identity == nil {
		return nil
	}
	index := self.folderSet().registered(folder)
	if index == nil || index.names == nil || index.deviceId != identity.SidecarId || expected != nil && index != expected {
		return nil
	}
	root, info, err := fileFolderDirectory(folder)
	if err != nil || filepath.ToSlash(root) != index.root || index.anchor != nil && !os.SameFile(info, index.anchor) || self.folderSet().registered(folder) != index {
		return nil
	}
	if ready, _ := index.coverage(); !ready {
		return nil
	}
	snap := index.names.snapshot()
	checked := self.Identity()
	if checked == nil || checked.SidecarId != identity.SidecarId || checked.NetworkId != identity.NetworkId ||
		self.folderSet().registered(folder) != index {
		return nil
	}
	return snap
}

// One batch has at most one directory to rescan, the common ancestor of
// the reported paths. A missing path or overflow widens it to the root.
type fileFolderBatch struct {
	stateLock sync.Mutex
	directory string
	// The system dropped events, so what changed is not known.
	gap     bool
	pending chan struct{}
}

// Never follow an event into a repository's own directory or above the root.
func (self *fileFolderBatch) changed(name string) {
	dir := "."
	if workspaceNameIndexed(name) {
		dir = path.Dir(name)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.gap = self.gap || name == ""
	if self.directory == "" {
		self.directory = dir
	}
	for self.directory != "." && self.directory != dir && !strings.HasPrefix(dir, self.directory+"/") {
		self.directory = path.Dir(self.directory)
	}
	select {
	case self.pending <- struct{}{}:
	default:
	}
}

// Whether events were lost since the last call.
func (self *fileFolderBatch) missed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	gap := self.gap
	self.gap = false
	return gap
}

// Reports arriving after this call belong to the next batch.
func (self *fileFolderBatch) take() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	dir := self.directory
	self.directory = ""
	select {
	case <-self.pending:
	default:
	}
	if dir == "" {
		return "."
	}
	return dir
}

// Wait for quiet only once. A busy folder cannot starve the next scan.
// A stopped watch or a missed report cannot disable the periodic repair.
func (self *fileFolder) observe(ctx context.Context, clock Clock, store SidecarStore, native FileFolderEventSource, watch func(string, func(string)) (func(), error), current func() bool) {
	settings := DefaultFileFindSettings()
	path := filepath.FromSlash(self.root)
	root, err := os.OpenRoot(path)
	if err != nil {
		return
	}
	defer func() {
		if root != nil {
			root.Close()
		}
	}()
	before, err := root.Stat(".")
	if err != nil || self.anchor != nil && !os.SameFile(before, self.anchor) {
		return
	}
	batch := &fileFolderBatch{pending: make(chan struct{}, 1)}
	warning := "Folder uses periodic rescans"
	hash := sha256.Sum256([]byte(self.deviceId.String() + "/" + self.root))
	key := hex.EncodeToString(hash[:])
	var stop func()
	var checkpoint func() func()
	if native != nil {
		stop, checkpoint, _ = native(store, key, path, settings, batch.changed)
	}
	if stop == nil && watch != nil {
		stop, _ = watch(path, batch.changed)
	}
	if stop != nil {
		defer stop()
		warning = ""
	}
	prior := readFolderHints(store, key)
	dir := "."
	// The first scan, and each one that repairs a gap, says how far it is.
	tell := true
	var repair <-chan time.Time
	// Waits until the next scan is due: false once the watch ends.
	wait := func() bool {
		if repair == nil {
			repair = clock.After(settings.FolderRescanInterval)
		}
		select {
		case <-ctx.Done():
			return false
		case <-repair:
			repair = nil
			dir = "."
			tell = batch.missed()
		case <-batch.pending:
			select {
			case <-ctx.Done():
				return false
			case <-clock.After(settings.FolderRefreshDelay):
				tell = batch.missed()
				dir = batch.take()
			}
		}
		return true
	}
	for ctx.Err() == nil && current() {
		var commitCursor func()
		if checkpoint != nil {
			commitCursor = checkpoint()
		}
		live, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, live) {
			return
		}
		if root == nil {
			if root, err = os.OpenRoot(path); err != nil {
				// another program has it for this moment
				self.status(false, "Folder unavailable")
				if !wait() {
					return
				}
				continue
			}
			if opened, err := root.Stat("."); err != nil || !os.SameFile(before, opened) {
				return
			}
		}
		self.scanning()
		workspace := &harnessWorkspace{root: root}
		snapshot := self.names.snapshot()
		workspace.names.paths = maps.Clone(snapshot.paths)
		workspace.names.ignores = maps.Clone(snapshot.ignores)
		workspace.names.gitRoots = maps.Clone(snapshot.gitRoots)
		if dir != "." {
			if parent := snapshot.paths[dir]; parent == nil || parent.file.Kind != "folder" {
				dir = "."
			}
		}
		if tell {
			self.expect(0, 0)
			self.expect(folderTotals(ctx, root, snapshot, prior))
		}
		tell = false
		err = workspace.rescanNamesWith(dir, self.advance)
		if err != nil && dir != "." {
			err = workspace.rescanNames(".")
		}
		if err != nil {
			self.status(false, "Folder unavailable")
		} else {
			next := workspace.names.snapshot()
			if prior != nil {
				restoreFolderIds(root, next, prior)
				prior = nil
			}
			if !current() || ctx.Err() != nil {
				return
			}
			self.names.publishScan(snapshot, next.paths, next.ignores, next.gitRoots, func(string) bool { return true })
			self.status(true, warning)
			if err := writeFolderHints(root, store, key, next); err != nil {
				self.status(true, "Folder cache unavailable")
			} else if commitCursor != nil {
				commitCursor()
			}
		}
		if runtime.GOOS == "windows" {
			// Windows renames and removes no folder that is open, so its person's is open only while it is scanned.
			// Elsewhere it stays open, which keeps its inode from a folder made later at the same path.
			root.Close()
			root = nil
		}
		if !wait() {
			return
		}
	}
}

// How many names and files a scan of the folder will pass: what it held last, or on the first scan ever, a count
// that lists the directories and opens no file.
func folderTotals(ctx context.Context, root *os.Root, held *workspaceSnapshot, prior []*fileFolderHint) (int, int) {
	total, files := 0, 0
	count := func(folder bool) {
		total++
		if !folder {
			files++
		}
	}
	for _, row := range held.paths {
		count(row.file.Kind == "folder")
	}
	if total == 0 {
		for _, hint := range prior {
			count(hint.File.Kind == "folder")
		}
	}
	if total != 0 {
		return total, files
	}
	_ = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return fs.SkipAll
		}
		if name == "." {
			return nil
		}
		if !indexNameAllowed(name) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		count(entry.IsDir())
		return nil
	})
	return total, files
}

// A cached row is usable only after authenticating the file through EOF.
func readFolderHints(store SidecarStore, key string) []*fileFolderHint {
	reader, err := store.Open(key)
	if err != nil {
		return nil
	}
	defer reader.Close()
	var rows []*fileFolderHint
	decoder := json.NewDecoder(reader)
	for {
		var hint fileFolderHint
		err := decoder.Decode(&hint)
		if err == io.EOF {
			return rows
		}
		if err != nil || hint.File == nil || !indexNameAllowed(hint.File.Path) || hint.File.FileId == (Id{}) {
			return nil
		}
		rows = append(rows, &hint)
	}
}

// Durable metadata, never file contents or an unsealed host path.
func writeFolderHints(root *os.Root, store SidecarStore, key string, snapshot *workspaceSnapshot) error {
	writer, err := store.Create(key)
	if err != nil {
		return err
	}
	defer writer.Close()
	encoder := json.NewEncoder(writer)
	for _, row := range snapshot.paths {
		hint := folderHint(root, row)
		if hint != nil {
			if err := encoder.Encode(hint); err != nil {
				return err
			}
		}
	}
	return writer.Commit()
}

// Check device and inode together with the size and nanosecond stamp.
// Hard links are ambiguous across moves, so prefer an exact path.
func restoreFolderIds(root *os.Root, snapshot *workspaceSnapshot, hints []*fileFolderHint) {
	type fingerprint struct {
		device, inode, size uint64
		nanos               int64
		kind                string
	}
	key := func(hint *fileFolderHint) fingerprint {
		return fingerprint{device: hint.Device, inode: hint.Inode, size: hint.File.Size, nanos: hint.ChangeNanos, kind: hint.File.Kind}
	}
	ids := map[fingerprint][]*FileName{}
	for _, hint := range hints {
		ids[key(hint)] = append(ids[key(hint)], hint.File)
	}
	for name, row := range snapshot.paths {
		hint := folderHint(root, row)
		if hint == nil {
			continue
		}
		matches := ids[key(hint)]
		for _, match := range matches {
			old := snapshot.paths[match.Path]
			var previous *fileFolderHint
			if old != nil {
				previous = folderHint(root, old)
			}
			if name == match.Path || len(matches) == 1 && (previous == nil || key(previous) != key(hint)) {
				row.file.FileId, row.file.Former = match.FileId, match.Former
				if name != match.Path {
					row.file.movedFrom(match, DefaultFileFindSettings().FormerNameCount)
				}
				delete(ids, key(hint))
				break
			}
		}
	}
}

// Platforms without a stable native id retain the names only in memory.
// A link is recorded but never opened to identify its target.
func folderHint(root *os.Root, row *fileCandidate) *fileFolderHint {
	if row.info == nil || row.info.Mode()&fs.ModeSymlink != 0 {
		return nil
	}
	device, inode := folderDiskId(row.info)
	if inode == 0 && fileFolderDiskId != nil {
		device, inode = fileFolderDiskId(root, row.file.Path, row.info)
	}
	if inode == 0 {
		return nil
	}
	return &fileFolderHint{File: row.file, Device: device, Inode: inode, ChangeNanos: row.info.ModTime().UnixNano()}
}
