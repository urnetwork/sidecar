//go:build !ios_extension && !sidecar_http && !js

// Publish changes made by bundled git before its tool returns. The same
// rescan repairs an event gap without replacing a newer workspace write.
package sidecar

import (
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// A directory listing is permitted only on the mutation or rescan side
// of the index. A file search takes a snapshot and has no root handle.
func (self *harnessWorkspace) rescanNames(held string) error {
	return self.rescanNamesWith(held, nil)
}

// As rescanNames, telling progress how many names it has passed so far.
func (self *harnessWorkspace) rescanNamesWith(held string, progress func(int)) error {
	old := self.names.snapshot()
	names := map[string]*fileCandidate{}
	ignores := map[string][]byte{}
	roots := map[string]bool{}
	format := DefaultIndexFormatSettings()
	find := DefaultFileFindSettings()
	ignoreLimit := find.IgnoreFileByteCount
	passed := 0
	err := fs.WalkDir(self.walkFS(), held, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		if !indexNameAllowed(name) || strings.HasPrefix(path.Base(name), ".ur-restore-") || strings.HasPrefix(path.Base(name), ".ur-save-") {
			if strings.EqualFold(path.Base(name), ".git") && entry.Type()&fs.ModeSymlink == 0 {
				roots[path.Dir(name)] = true
			}
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if passed++; progress != nil && 0 < find.ProgressNameCount && passed%find.ProgressNameCount == 0 {
			progress(passed)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if previous := old.paths[name]; previous.unchanged(info) {
			// The row still holds, and a find need not lay it out again.
			if data, ok := old.ignores[name]; ok {
				ignores[name] = data
			}
			names[name] = previous
			return nil
		}
		file := &FileName{Path: name, FileId: newFileIdentity(), Kind: "file", Size: uint64(max(0, info.Size())), ChangedSeconds: info.ModTime().Unix(), Hidden: strings.Contains("/"+name, "/.")}
		row := &fileCandidate{file: file, folded: fileFoldName(name), info: info}
		switch {
		case info.IsDir():
			file.Kind = "folder"
		case info.Mode()&fs.ModeSymlink != 0:
			file.Kind = "link"
		case !info.Mode().IsRegular():
			return nil
		default:
			limit := int64(format.SniffByteCount)
			control := false
			switch path.Base(name) {
			case ".ignore", ".rgignore", ".gitignore":
				control = true
				limit = max(limit, ignoreLimit+1)
			}
			f, _, err := self.Open(name)
			if err != nil {
				return err
			}
			defer f.Close()
			if opened, err := f.Stat(); err != nil || !os.SameFile(opened, info) {
				return fs.ErrInvalid
			}
			prefix, err := io.ReadAll(io.LimitReader(f, limit))
			if err != nil {
				return err
			}
			_, text := indexSniff(prefix, format)
			file.Binary = !text
			if control {
				ignores[name] = prefix
			}
		}
		names[name] = row
		return nil
	})
	if err != nil {
		return harnessWorkspaceError(err)
	}
	if progress != nil {
		progress(passed)
	}
	inside := func(name string) bool { return held == "." || name == held || strings.HasPrefix(name, held+"/") }
	type fingerprint struct {
		size    int64
		seconds int64
	}
	// Publication times come from the Harness clock. Compare the disk
	// timestamps on both sides of a move before checking the inode.
	metadata := func(info fs.FileInfo) fingerprint {
		return fingerprint{size: info.Size(), seconds: info.ModTime().Unix()}
	}
	missing := map[fingerprint][]*fileCandidate{}
	for name, row := range old.paths {
		if inside(name) && row.info != nil && (names[name] == nil || !os.SameFile(row.info, names[name].info)) {
			key := metadata(row.info)
			missing[key] = append(missing[key], row)
		}
	}
	for name, row := range names {
		previous := old.paths[name]
		if previous == row {
			continue
		}
		if previous != nil && previous.info != nil && os.SameFile(row.info, previous.info) {
			row.retainFileIdentity(previous)
			continue
		}
		key := metadata(row.info)
		for _, candidate := range missing[key] {
			if os.SameFile(candidate.info, row.info) {
				row.retainFileIdentity(candidate)
				break
			}
		}
	}
	self.names.publishScan(old, names, ignores, roots, inside)
	return nil
}

// The captured row pointers are the compare-and-swap guard for a write
// made during a scan. An event observed after it started always wins.
func (self *workspaceNames) publishScan(old *workspaceSnapshot, names map[string]*fileCandidate, ignores map[string][]byte, roots map[string]bool, inside func(string) bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.paths == nil {
		self.paths = map[string]*fileCandidate{}
		self.ignores = map[string][]byte{}
	}
	if self.gitRoots == nil {
		self.gitRoots = map[string]bool{}
	}
	for name, previous := range old.paths {
		if inside(name) && names[name] == nil && self.paths[name] == previous {
			self.changedWithLock(name)
			delete(self.paths, name)
			delete(self.ignores, name)
		}
	}
	for name, row := range names {
		if self.paths[name] != old.paths[name] || self.paths[name] == row {
			continue
		}
		self.changedWithLock(name)
		self.paths[name] = row
		if data, ok := ignores[name]; ok {
			self.ignores[name] = data
		} else {
			delete(self.ignores, name)
		}
	}
	for name := range self.gitRoots {
		if inside(name) && !roots[name] {
			self.rules++
			delete(self.gitRoots, name)
		}
	}
	for name := range roots {
		if !self.gitRoots[name] {
			self.rules++
		}
		self.gitRoots[name] = true
	}
}

// Whether info is of the very file this row was made from, with the size and time it had. A link names a target that
// neither tells of, and a row a tool published without a file has nothing to compare.
func (self *fileCandidate) unchanged(info fs.FileInfo) bool {
	return self != nil && self.info != nil && info.Mode() == self.info.Mode() && (info.IsDir() || info.Mode().IsRegular()) &&
		os.SameFile(info, self.info) && info.Size() == self.info.Size() && info.ModTime().Equal(self.info.ModTime())
}

// Carry the publication time and digest over a metadata-only rescan, including a rename.
// A changed size or modification time makes that digest unavailable.
func (self *fileCandidate) retainFileIdentity(previous *fileCandidate) {
	self.file.FileId, self.file.Former = previous.file.FileId, previous.file.Former
	if previous.file.Path != self.file.Path {
		self.file.movedFrom(previous.file, DefaultFileFindSettings().FormerNameCount)
	}
	if self.info.Mode().IsRegular() && previous.info.Size() == self.info.Size() && previous.info.ModTime().Equal(self.info.ModTime()) {
		self.file.ChangedSeconds = previous.file.ChangedSeconds
		self.digest = previous.digest
	}
}
