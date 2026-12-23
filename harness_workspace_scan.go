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
	old := self.names.snapshot()
	names := map[string]*fileCandidate{}
	ignores := map[string][]byte{}
	roots := map[string]bool{}
	format := DefaultIndexFormatSettings()
	ignoreLimit := DefaultFileFindSettings().IgnoreFileByteCount
	err := fs.WalkDir(self.walkFS(), held, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		if !workspaceNameIndexed(name) || strings.HasPrefix(path.Base(name), ".ur-restore-") || strings.HasPrefix(path.Base(name), ".ur-save-") {
			// a jj workspace with no git beside it is read by its ignore files too (DESIGN-THIRD-PASS.md 52.5)
			if (strings.EqualFold(path.Base(name), ".git") || path.Base(name) == threadJjName && entry.IsDir()) && entry.Type()&fs.ModeSymlink == 0 {
				roots[path.Dir(name)] = true
			}
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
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
		if previous := old.paths[name]; previous != nil && previous.info != nil && os.SameFile(row.info, previous.info) {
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
			delete(self.paths, name)
			delete(self.ignores, name)
		}
	}
	for name, row := range names {
		if self.paths[name] != old.paths[name] {
			continue
		}
		self.paths[name] = row
		if data, ok := ignores[name]; ok {
			self.ignores[name] = data
		} else {
			delete(self.ignores, name)
		}
	}
	for name := range self.gitRoots {
		if inside(name) {
			delete(self.gitRoots, name)
		}
	}
	for name := range roots {
		self.gitRoots[name] = true
	}
}

// Carry the publication time and digest over a metadata-only rescan, including a rename.
// A changed size or modification time makes that digest unavailable.
func (self *fileCandidate) retainFileIdentity(previous *fileCandidate) {
	self.file.FileId = previous.file.FileId
	if self.info.Mode().IsRegular() && previous.info.Size() == self.info.Size() && previous.info.ModTime().Equal(self.info.ModTime()) {
		self.file.ChangedSeconds = previous.file.ChangedSeconds
		self.digest = previous.digest
	}
}
