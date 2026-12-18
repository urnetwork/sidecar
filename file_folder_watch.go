//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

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

// Neither a root, a home directory, its ancestors nor a link can be a
// worktree. Require the caller to identify this host's home directory.
func fileFolderPath(folder, home string) (string, error) {
	if !filepath.IsAbs(folder) || !filepath.IsAbs(home) || filepath.Clean(folder) != folder {
		return "", errHarnessDesignNotAllowed
	}
	canonical, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return "", errHarnessDesignNotAllowed
	}
	personal, err := filepath.EvalSymlinks(home)
	if err != nil || canonical == filepath.Dir(canonical) {
		return "", errHarnessDesignNotAllowed
	}
	if relative, err := filepath.Rel(canonical, personal); err == nil && filepath.IsLocal(relative) {
		return "", errHarnessDesignNotAllowed
	}
	info, err := os.Lstat(folder)
	if err != nil || !info.IsDir() {
		return "", errHarnessDesignNotAllowed
	}
	if parent, err := os.Stat(filepath.Dir(canonical)); err == nil {
		device, _ := folderDiskId(info)
		above, _ := folderDiskId(parent)
		if above != device {
			return "", errHarnessDesignNotAllowed
		}
	} else {
		return "", errHarnessDesignNotAllowed
	}
	for _, part := range strings.Split(filepath.ToSlash(canonical), "/") {
		if strings.EqualFold(part, ".git") || strings.EqualFold(part, ".ur-index") {
			return "", errHarnessDesignNotAllowed
		}
	}
	return filepath.ToSlash(canonical), nil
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
	root, err := fileFolderPath(folder, home)
	if err != nil {
		return err
	}
	identity := self.Identity()
	if identity == nil || self.ctx == nil {
		return errHarnessDesignNotAllowed
	}
	registry := self.folderSet()
	index := &fileFolder{root: root, deviceId: identity.SidecarId, names: &workspaceNames{deviceId: identity.SidecarId}, warning: "Indexing folder"}
	ctx, cancel := context.WithCancel(self.ctx)
	index.cancel = cancel
	previous := func() *fileFolder {
		registry.stateLock.Lock()
		defer registry.stateLock.Unlock()
		held := registry.folders[root]
		if held == nil || held.deviceId != identity.SidecarId {
			registry.folders[root] = index
		}
		return held
	}()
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

// Concurrent replacement must not detach the newer enrollment's watch.
func (self *Sidecar) removeFileFolder(index *fileFolder) {
	registry := self.folderSet()
	registry.stateLock.Lock()
	if registry.folders[index.root] == index {
		delete(registry.folders, index.root)
	}
	registry.stateLock.Unlock()
	index.cancel()
}

// Stop indexing a folder removed in Settings. An already absent watch
// needs no action and cannot bring the index back.
func (self *Sidecar) UnwatchFileFolder(folder string) {
	registry := self.folderSet()
	registry.stateLock.Lock()
	index := registry.folders[filepath.ToSlash(filepath.Clean(folder))]
	registry.stateLock.Unlock()
	if index != nil {
		self.removeFileFolder(index)
	}
}

// Return ids only for a currently watched worktree, so that ingest and
// local search agree after an in-place rename or a resumed session.
func (self *Sidecar) FileFolderIds(folder string) map[string]Id {
	identity := self.Identity()
	if identity == nil {
		return nil
	}
	registry := self.folderSet()
	registry.stateLock.Lock()
	index := registry.folders[filepath.ToSlash(filepath.Clean(folder))]
	registry.stateLock.Unlock()
	if index == nil || index.deviceId != identity.SidecarId {
		return nil
	}
	if ready, _ := index.coverage(); !ready {
		return nil
	}
	ids := map[string]Id{}
	for name, row := range index.names.snapshot().paths {
		if row.file.Kind == "file" {
			ids[name] = row.file.FileId
		}
	}
	return ids
}

// One batch has at most one directory to rescan, the common ancestor of
// the reported paths. A missing path or overflow widens it to the root.
type fileFolderBatch struct {
	stateLock sync.Mutex
	directory string
	pending   chan struct{}
}

// Never follow an event into a hidden git directory or above the root.
func (self *fileFolderBatch) changed(name string) {
	dir := "."
	if indexNameAllowed(name) {
		dir = path.Dir(name)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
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
	defer root.Close()
	before, err := root.Stat(".")
	if err != nil {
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
	var repair <-chan time.Time
	for ctx.Err() == nil && current() {
		var commitCursor func()
		if checkpoint != nil {
			commitCursor = checkpoint()
		}
		live, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, live) {
			return
		}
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
		err = workspace.rescanNames(dir)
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
		if repair == nil {
			repair = clock.After(settings.FolderRescanInterval)
		}
		select {
		case <-ctx.Done():
			return
		case <-repair:
			repair = nil
			dir = "."
		case <-batch.pending:
			select {
			case <-ctx.Done():
				return
			case <-clock.After(settings.FolderRefreshDelay):
				dir = batch.take()
			}
		}
	}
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
				row.file.FileId = match.FileId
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
