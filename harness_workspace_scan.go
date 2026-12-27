//go:build !ios_extension && !sidecar_http && !js

// Publish changes made by bundled git before its tool returns. Git names
// the paths it changed, so only those are read (refreshNames). The same
// rescan of a whole tree repairs an event gap, once an hour and after a
// program wrote behind the names, without replacing a newer workspace write.
package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
)

// The rows read from the disk for one publication, beside the ignore files and the
// repository roots found with them.
type workspaceNamesScan struct {
	workspace   *harnessWorkspace
	format      *IndexFormatSettings
	ignoreLimit int64
	names       map[string]*fileCandidate
	ignores     map[string][]byte
	roots       map[string]bool

	// The rows that a walk keeps where their files are as they were, nil to read each file anew.
	old *workspaceSnapshot
	// Told how many names a walk has passed so far, at every progressStep of them. Nil for nobody.
	progress     func(int)
	progressStep int
	passed       int
}

// A scan that has read nothing.
func (self *harnessWorkspace) newNamesScan() *workspaceNamesScan {
	find := DefaultFileFindSettings()
	return &workspaceNamesScan{workspace: self, format: DefaultIndexFormatSettings(), ignoreLimit: find.IgnoreFileByteCount, progressStep: find.ProgressNameCount,
		names: map[string]*fileCandidate{}, ignores: map[string][]byte{}, roots: map[string]bool{}}
}

// Whether the names never hold name: git's or jj's own files, or a staged
// copy of the editor's or a restore's.
func workspaceNameHidden(name string) bool {
	return !workspaceNameIndexed(name) || strings.Contains("/"+name, "/.ur-restore-") || strings.Contains("/"+name, "/.ur-save-")
}

// How often a file that keeps being replaced under a read is tried.
const workspaceNamesTryCount = 16

// Reads one path of info. A file replaced since is read as it stands now,
// and one gone since adds nothing: whoever changed it reads it again once
// this read has published.
func (self *workspaceNamesScan) read(name string, info fs.FileInfo) error {
	for range workspaceNamesTryCount {
		err := self.readAs(name, info)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if !errors.Is(err, fs.ErrInvalid) || self.workspace.container != nil {
			return err
		}
		info, err = self.workspace.root.Lstat(harnessWorkspaceHostName(name))
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return fs.ErrInvalid
}

// Reads one path while it is the one info names, a file's first bytes among
// it. Neither a file, a folder nor a link adds nothing.
func (self *workspaceNamesScan) readAs(name string, info fs.FileInfo) error {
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
		limit := int64(self.format.SniffByteCount)
		control := false
		switch path.Base(name) {
		case ".ignore", ".rgignore", ".gitignore":
			control = true
			limit = max(limit, self.ignoreLimit+1)
		}
		f, _, err := self.workspace.Open(name)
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
		_, text := indexSniff(prefix, self.format)
		file.Binary = !text
		if control {
			self.ignores[name] = prefix
		}
	}
	self.names[name] = row
	return nil
}

// The row that name had before this scan, nil for none.
func (self *workspaceNamesScan) standing(name string) *fileCandidate {
	if self.old == nil {
		return nil
	}
	return self.old.paths[name]
}

// Reads held and everything beneath it, passing over what goes meanwhile.
func (self *workspaceNamesScan) walk(held string) error {
	return fs.WalkDir(self.workspace.walkFS(), held, func(name string, entry fs.DirEntry, err error) error {
		if name != held && errors.Is(err, fs.ErrNotExist) {
			// a folder read as it was listed and gone before its own listing
			delete(self.names, name)
			return nil
		}
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		if workspaceNameHidden(name) {
			// a jj workspace with no git beside it is read by its ignore files too (DESIGN-THIRD-PASS.md 52.5)
			if (strings.EqualFold(path.Base(name), ".git") || path.Base(name) == threadJjName && entry.IsDir()) && entry.Type()&fs.ModeSymlink == 0 {
				self.roots[path.Dir(name)] = true
			}
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if self.passed += 1; self.progress != nil && 0 < self.progressStep && self.passed%self.progressStep == 0 {
			self.progress(self.passed)
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if previous := self.standing(name); previous.unchanged(info) {
			// The row still holds, and a find need not lay it out again.
			if data, ok := self.old.ignores[name]; ok {
				self.ignores[name] = data
			}
			self.names[name] = previous
			return nil
		}
		return self.read(name, info)
	})
}

// A directory listing is permitted only on the mutation or rescan side
// of the index. A file search takes a snapshot and has no root handle.
func (self *harnessWorkspace) rescanNames(held string) error {
	return self.rescanNamesWith(held, nil)
}

// As rescanNames, telling progress how many names it has passed so far.
func (self *harnessWorkspace) rescanNamesWith(held string, progress func(int)) error {
	self.namesGate.Lock()
	defer self.namesGate.Unlock()
	return self.rescanNamesWithGate(held, progress)
}

// rescanNamesWith beneath the names' gate.
func (self *harnessWorkspace) rescanNamesWithGate(held string, progress func(int)) error {
	read := self.namesSurvey.begin(clockOrReal(self.clock).Now())
	old := self.names.snapshot()
	scan := self.newNamesScan()
	scan.old, scan.progress = old, progress
	if err := scan.walk(held); err != nil {
		return harnessWorkspaceError(err)
	}
	if progress != nil {
		progress(scan.passed)
	}
	scan.publish(old, func(name string) bool { return held == "." || name == held || strings.HasPrefix(name, held+"/") })
	if held == "." {
		self.namesSurvey.taken(read)
	}
	return nil
}

// Publishes the paths a git command changed, each with whether everything
// beneath it moved too, and nothing else of the tree. A read of the whole
// tree takes its place where one is due, or where a path would not read.
func (self *harnessWorkspace) refreshNames(changed map[string]bool) error {
	if err := self.usable(); err != nil {
		return err
	}
	self.namesGate.Lock()
	defer self.namesGate.Unlock()
	if self.container != nil || self.namesSurvey.due(clockOrReal(self.clock).Now(), self.recountInterval) {
		return self.rescanNamesWithGate(".", nil)
	}
	if len(changed) == 0 {
		return nil
	}
	if err := self.readChangedNames(changed); err != nil {
		// something else is changing the tree at the same time
		self.namesSurvey.forget()
		return self.rescanNamesWithGate(".", nil)
	}
	return nil
}

// refreshNames for paths that read, beneath the names' gate.
func (self *harnessWorkspace) readChangedNames(changed map[string]bool) error {
	old := self.names.snapshot()
	scan := self.newNamesScan()
	// each folder on the way to a changed path, nil for one that is gone or is not a folder of its own
	folders := map[string]fs.FileInfo{}
	var folder func(name string) (fs.FileInfo, error)
	folder = func(name string) (fs.FileInfo, error) {
		if info, ok := folders[name]; ok {
			return info, nil
		}
		folders[name] = nil
		if name != "." {
			if parent, err := folder(path.Dir(name)); parent == nil || err != nil {
				return nil, err
			}
		}
		info, err := self.root.Lstat(harnessWorkspaceHostName(name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if err == nil && info.IsDir() {
			folders[name] = info
		}
		return folders[name], nil
	}
	// what this reads: a path alone, and one with everything beneath it
	alone, beneath := map[string]bool{}, map[string]bool{}
	// the folders that are repositories no more
	bare := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(changed)) {
		marks := path.Base(name) == ".git"
		if !marks && workspaceNameHidden(name) {
			continue
		}
		directory := path.Dir(name)
		parent, err := folder(directory)
		if err != nil {
			return err
		}
		// a change moves its folder's time, and a new folder has no row yet
		for at := directory; at != "." && folders[at] != nil && (at == directory || old.paths[at] == nil); at = path.Dir(at) {
			if alone[at] {
				continue
			}
			alone[at] = true
			if err := scan.read(at, folders[at]); err != nil {
				return err
			}
		}
		var info fs.FileInfo
		if parent != nil {
			if info, err = self.root.Lstat(harnessWorkspaceHostName(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			} else if err != nil {
				info = nil
			}
		}
		if marks {
			repository := info != nil && info.Mode()&fs.ModeSymlink == 0
			if !repository && parent != nil {
				// a jj workspace is still one with no git beside it, as a read of the whole tree has it
				jj, err := self.root.Lstat(harnessWorkspaceHostName(path.Join(directory, threadJjName)))
				if err != nil && !errors.Is(err, fs.ErrNotExist) {
					return err
				}
				repository = err == nil && jj.IsDir()
			}
			if repository {
				scan.roots[directory] = true
			} else {
				alone[directory], bare[directory] = true, true
			}
			continue
		}
		switch {
		case info == nil || !info.IsDir():
			// what stood beneath a folder that is gone went with it
			beneath[name] = true
			if info == nil {
				continue
			}
			if err := scan.read(name, info); err != nil {
				return err
			}
		case changed[name]:
			beneath[name] = true
			if err := scan.walk(name); err != nil {
				return err
			}
		default:
			alone[name] = true
			if err := scan.read(name, info); err != nil {
				return err
			}
		}
	}
	inside := func(name string) bool {
		if alone[name] || beneath[name] {
			return true
		}
		for at := path.Dir(name); at != "."; at = path.Dir(at) {
			if beneath[at] {
				return true
			}
		}
		return false
	}
	// a repository whose folder is read alone is still one
	for name := range old.gitRoots {
		if alone[name] && !bare[name] {
			scan.roots[name] = true
		}
	}
	scan.publish(old, inside)
	return nil
}

// Publishes what was read over old for the names inside holds, a file that
// moved keeping its identity.
func (self *workspaceNamesScan) publish(old *workspaceSnapshot, inside func(string) bool) {
	names := self.names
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
	self.workspace.names.publishScan(old, names, self.ignores, self.roots, inside)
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
