//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// Folder counts describe the same immutable publication as FileFolderIds.
// The registration and device are checked again before returning the result.
package sidecar

import (
	"context"
	"io"
	"os"
	"path/filepath"
)

// The last complete publication remains usable for search during a rescan. For
// status, hide its counts until the current scan finishes and still owns the root.
func (self *fileFolder) scanning() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.indexing = true
	self.revision++
}

// The current watch can change even when the path and file count stay equal.
func (self *fileFolder) progress() (uint64, bool, bool, string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.revision, self.indexing, self.ready, self.warning
}

// Validate the actual open directory, including read permission. The pathname
// alone cannot distinguish an old watch from an unrelated replacement.
func (self *fileFolder) readable(path string) bool {
	if self.anchor == nil || filepath.ToSlash(path) != self.root {
		return false
	}
	canonical, info, err := fileFolderDirectory(path)
	if err != nil || canonical != path || info.Mode().Perm()&0444 == 0 || !os.SameFile(info, self.anchor) {
		return false
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return false
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return false
	}
	defer directory.Close()
	live, err := directory.Stat()
	if err != nil || !live.IsDir() || !os.SameFile(self.anchor, live) {
		return false
	}
	_, err = directory.ReadDir(1)
	return err == nil || err == io.EOF
}

// Reuse the device-bound file id path and its one publication for both totals.
// The path and identity guards also apply to the first, still incomplete scan.
func (self *harnessSidecarThreads) threadFolderStatus(ctx context.Context, path string, holder Id) (ThreadFolderCoverage, func() bool) {
	missing := ThreadFolderCoverage{Path: path, State: "unavailable"}
	if self == nil || self.sidecar == nil || holder == (Id{}) || ctx.Err() != nil {
		return missing, nil
	}
	host := self.sidecar
	identity := host.Identity()
	if identity == nil || identity.SidecarId != holder {
		return missing, nil
	}
	network := identity.NetworkId
	registry := host.folderSet()
	index := registry.registered(path)
	if index == nil || index.deviceId != holder || index.names == nil {
		return missing, nil
	}
	revision, indexing, ready, warning := index.progress()
	current := func() bool {
		if ctx.Err() != nil || !index.readable(path) {
			return false
		}
		checked := host.Identity()
		last, active, complete, note := index.progress()
		return last == revision && active == indexing && complete == ready && note == warning &&
			checked != nil && checked.SidecarId == holder && checked.NetworkId == network &&
			host.folderSet() == registry && registry.registered(path) == index && ctx.Err() == nil
	}
	if !current() {
		return missing, nil
	}
	if indexing {
		return ThreadFolderCoverage{Path: path, State: "indexing"}, current
	}
	if !ready {
		return missing, nil
	}
	snap := host.fileFolderSnapshot(path, index)
	if snap == nil || snap.deviceId != holder {
		return missing, nil
	}
	row := snap.threadFolderCounts(path, warning)
	return row, current
}

// Only regular indexed files and distinct repository roots are counted. A watcher
// warning is one of these two known states, never free text from another host.
func (self *workspaceSnapshot) threadFolderCounts(path, warning string) ThreadFolderCoverage {
	missing := ThreadFolderCoverage{Path: path, State: "unavailable"}
	note := ""
	switch warning {
	case "":
	case "Folder uses periodic rescans":
		note = "periodic"
	case "Folder cache unavailable":
		note = "cache"
	default:
		return missing
	}
	files, repos := 0, 0
	for _, row := range self.paths {
		if row == nil || row.file == nil {
			return missing
		}
		if row.file.Kind == "file" && (row.info == nil || row.info.Mode().IsRegular()) {
			if row.file.FileId == (Id{}) {
				return missing
			}
			files++
		}
	}
	for _, held := range self.gitRoots {
		if held {
			repos++
		}
	}
	return ThreadFolderCoverage{Path: path, State: "ready", Files: &files, Repositories: &repos, Warning: note}
}
