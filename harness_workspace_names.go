//go:build !ios_extension && !sidecar_http

// An agent starts in an empty workspace. Both workspace implementations
// publish a file and any missing parents before returning the mutation.
// Queries borrow immutable rows and never enumerate the host file system.
package sidecar

import (
	"context"
	"crypto/sha256"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Shared by find, rg --files and the journal. No callback holds stateLock.
type workspaceNames struct {
	enclave   bool
	remotes   map[string]*fileCandidate
	stateLock sync.Mutex
	paths     map[string]*fileCandidate
	ignores   map[string][]byte
	gitRoots  map[string]bool
	turns     []*fileTurn
	deviceId  Id
}

// Whether a workspace's index holds name. A repository's own files are never in it (§39.5): git's, which no index
// anywhere holds, and jj's, whose directory may be the whole repository.
func workspaceNameIndexed(name string) bool {
	return indexNameAllowed(name) && !strings.Contains("/"+name+"/", "/"+threadJjName+"/")
}

// A write through the workspace boundary or one observed by its watcher.
func (self *workspaceNames) put(name string, data []byte, now time.Time) {
	self.publishFile(name, data, now, nil)
}

// A native write also records the file's device and file-system identity.
func (self *workspaceNames) publishFile(name string, data []byte, now time.Time, info fs.FileInfo) {
	if !workspaceNameIndexed(name) {
		return
	}
	candidate := workspaceFileCandidate(name, data, now, info)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.installFileWithLock(candidate, data, Id{})
}

// Compute the immutable content evidence before taking a shared names lock.
func workspaceFileCandidate(name string, data []byte, now time.Time, info fs.FileInfo) *fileCandidate {
	_, text := indexSniff(data, DefaultIndexFormatSettings())
	sum := sha256.Sum256(data)
	file := &FileName{Path: name, Kind: "file", Size: uint64(len(data)), ChangedSeconds: now.Unix(), Binary: !text, Hidden: strings.Contains("/"+name, "/.")}
	return &fileCandidate{file: file, folded: fileFoldName(name), digest: sum[:], info: info}
}

// A move within the same workspace supplies the verified source id.
// Ordinary writes retain the identity at this name.
func (self *workspaceNames) installFileWithLock(candidate *fileCandidate, data []byte, moved Id) {
	file := candidate.file
	name := file.Path
	if self.paths == nil {
		self.paths = map[string]*fileCandidate{}
		self.ignores = map[string][]byte{}
		if self.deviceId == (Id{}) {
			self.deviceId = newFileIdentity()
		}
	}
	if moved != (Id{}) {
		file.FileId = moved
	} else if old := self.paths[name]; old != nil {
		file.FileId = old.file.FileId
	} else {
		file.FileId = newFileIdentity()
	}
	self.paths[name] = candidate
	for parent := path.Dir(name); parent != "." && self.paths[parent] == nil; parent = path.Dir(parent) {
		self.paths[parent] = &fileCandidate{file: &FileName{Path: parent, Kind: "folder", FileId: newFileIdentity(), ChangedSeconds: file.ChangedSeconds, Hidden: strings.Contains("/"+parent, "/.")}, folded: fileFoldName(parent)}
	}
	switch path.Base(name) {
	case ".ignore", ".rgignore", ".gitignore":
		limit := DefaultFileFindSettings().IgnoreFileByteCount
		self.ignores[name] = slices.Clone(data[:min(int64(len(data)), limit+1)])
	}
}

// One point-in-time image. Values are never changed after publication.
type workspaceSnapshot struct {
	enclave  bool
	remotes  map[string]*fileCandidate
	paths    map[string]*fileCandidate
	ignores  map[string][]byte
	gitRoots map[string]bool
	turns    []*fileTurn
	deviceId Id
}

// A short critical section suffices because all of the rows are immutable.
func (self *workspaceNames) snapshot() *workspaceSnapshot {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &workspaceSnapshot{enclave: self.enclave, remotes: maps.Clone(self.remotes), paths: maps.Clone(self.paths), ignores: maps.Clone(self.ignores), gitRoots: maps.Clone(self.gitRoots), turns: slices.Clone(self.turns), deviceId: self.deviceId}
}

// Directories keep their own ignore scope. A pattern-only find keeps Pi's
// visibility of ignored files. A word query ranks them last.
func (self *workspaceSnapshot) candidates(held string, settings *FileFindSettings) ([]*fileCandidate, error) {
	prefix := ""
	if held != "." {
		if parent := self.paths[held]; parent == nil || parent.file.Kind != "folder" {
			return nil, fs.ErrNotExist
		}
		prefix = held + "/"
	}
	scopes := map[string]rgWalkIgnore{}
	ignored := map[string]string{}
	var enter func(string) rgWalkIgnore
	enter = func(dir string) rgWalkIgnore {
		if held, ok := scopes[dir]; ok {
			return held
		}
		files := rgWalkIgnoreFiles{Ignore: self.ignores[path.Join(dir, ".ignore")], RgIgnore: self.ignores[path.Join(dir, ".rgignore")], GitIgnore: self.ignores[path.Join(dir, ".gitignore")], GitRoot: self.gitRoots[dir]}
		if dir == "." {
			scope, _ := newRgWalkIgnore(false, files, nil)
			scopes[dir] = scope
			return scope
		}
		parent := path.Dir(dir)
		scope := enter(parent)
		if ignored[parent] != "" {
			ignored[dir] = ignored[parent]
		} else if scope.match(path.Base(dir), true) == rgWalkIgnoreExclude {
			ignored[dir] = dir
		}
		scope, _ = scope.enter(path.Base(dir), files, nil)
		scopes[dir] = scope
		return scope
	}
	counts := map[string]int{}
	for name := range self.paths {
		if strings.HasPrefix(name, prefix) {
			parent := path.Dir(name)
			enter(parent)
			if folder := ignored[parent]; folder != "" {
				counts[folder]++
			}
		}
	}
	rows := make([]*fileCandidate, 0, len(self.paths))
	for name, entry := range self.paths {
		relative, ok := strings.CutPrefix(name, prefix)
		if !ok {
			continue
		}
		parent := path.Dir(name)
		folder := ignored[parent]
		if folder != "" && settings.IgnoredEntryCount < counts[folder] && held != folder && !strings.HasPrefix(held, folder+"/") {
			continue
		}
		file := *entry.file
		file.Ignored = folder != "" || scopes[parent].match(path.Base(name), file.Kind == "folder") == rgWalkIgnoreExclude
		file.Path = relative
		folded := entry.folded
		if prefix != "" {
			folded = fileFoldName(relative)
		}
		rows = append(rows, &fileCandidate{scope: fileScope{where: self.where(), deviceId: self.deviceId}, file: &file, folded: folded, digest: entry.digest})
	}
	return rows, nil
}

// The existing rg walker supplies all globs, type filters, diagnostics and
// limits. Its directory source here has no file opener.
type namesDirectory struct {
	snapshot *workspaceSnapshot
	children map[string][]rgWalkEntry
	dir      string
}

// Derive directory entries from held names once per walk.
func (self *workspaceSnapshot) directory() *namesDirectory {
	children := map[string][]rgWalkEntry{}
	for name, entry := range self.paths {
		var mode fs.FileMode
		switch entry.file.Kind {
		case "folder":
			mode = fs.ModeDir
		case "link":
			mode = fs.ModeSymlink
		}
		parent := path.Dir(name)
		children[parent] = append(children[parent], rgWalkEntry{name: path.Base(name), mode: mode})
	}
	return &namesDirectory{snapshot: self, children: children, dir: "."}
}

// The immutable snapshot needs no external lifetime.
func (self *namesDirectory) usable(ctx context.Context) error { return ctx.Err() }

// Entry names are single components already checked by the walker.
func (self *namesDirectory) entry(ctx context.Context, name string) (rgWalkEntry, error) {
	if err := ctx.Err(); err != nil {
		return rgWalkEntry{}, err
	}
	for _, entry := range self.children[self.dir] {
		if entry.name == name {
			return entry, nil
		}
	}
	return rgWalkEntry{}, fs.ErrNotExist
}

// The walker sorts in place, so each directory read owns its slice.
func (self *namesDirectory) entries(ctx context.Context, limit int) ([]rgWalkEntry, error) {
	entries := self.children[self.dir]
	if len(entries) > limit {
		return nil, errRgWalkDirectoryLimit
	}
	return slices.Clone(entries), ctx.Err()
}

// Descend only through a recorded folder, never a link.
func (self *namesDirectory) openDirectory(ctx context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	if !entry.mode.IsDir() {
		return nil, fs.ErrInvalid
	}
	child := *self
	child.dir = path.Join(self.dir, entry.name)
	return &child, ctx.Err()
}

// Only the controls cached at indexing time may be read on a listing.
func (self *namesDirectory) readFile(ctx context.Context, name string, limit int64) ([]byte, error) {
	data, ok := self.snapshot.ignores[path.Join(self.dir, name)]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if int64(len(data)) > limit {
		return nil, errRgWalkReadLimit
	}
	return data, ctx.Err()
}

// An indexed file needs no open for a listing.
func (self *namesDirectory) probeEntry(ctx context.Context, entry rgWalkEntry) error {
	return ctx.Err()
}

// Only a proved worktree starts a new scope.
func (self *namesDirectory) gitRoot() bool { return self.snapshot.gitRoots[self.dir] }

// No descriptors were opened.
func (self *namesDirectory) close() {}

// Ignore rules may be shared between operands of the same snapshot.
func (self *namesDirectory) sameIgnoreParent(ctx context.Context, other rgWalkDirectory) bool {
	held, ok := other.(*namesDirectory)
	return ok && held.snapshot == self.snapshot && self.dir == held.dir && ctx.Err() == nil
}

// Bind the workspace to its writer's device before sealing any links.
func (self *workspaceNames) setDevice(id Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.deviceId = id
}

// Resolve against one immutable workspace image. A mention can never
// trigger a directory walk or open the file.
func (self *workspaceNames) linkIndex() *FileLinkIndex {
	snapshot := self.snapshot()
	index := &FileLinkIndex{}
	scope := fileScope{where: snapshot.where(), deviceId: snapshot.deviceId}
	for _, candidate := range snapshot.paths {
		index.add(scope, candidate.file, candidate.digest)
	}
	for _, candidate := range snapshot.remotes {
		index.addRemote(candidate)
	}
	return index
}

// Keep immediate local history after a successful append. Never mutate
// the previous turn in place, since a finder can still be reading it.
func (self *workspaceNames) remember(words []fileWords, links []*protocol.FileLink, now time.Time, tainted, private bool) {
	settings := DefaultFileFindSettings()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	target := len(self.turns)
	next := fileTurn{seconds: now.Unix()}
	if target != 0 && !words[0].user {
		target--
		next = *self.turns[target]
	}
	next.tainted = next.tainted || tainted
	next.private = next.private || private
	for _, part := range words {
		if part.user {
			next.user = indexCutUtf8(strings.TrimSpace(next.user+" "+part.text), settings.TurnByteCount)
		} else {
			next.agent = indexCutUtf8(strings.TrimSpace(next.agent+" "+part.text+" "+strings.Join(part.paths, " ")), settings.TurnByteCount-len(next.user))
		}
	}
	next.links = append(slices.Clone(next.links), links...)
	if target == len(self.turns) {
		self.turns = append(self.turns, &next)
	} else {
		self.turns[target] = &next
	}
}

// A journal-only run has no worktree to resolve against.
func (self *harnessAgent) workspaceNames() *workspaceNames {
	if self.workspace == nil {
		return nil
	}
	return &self.workspace.names
}

// Workspace links and agent activity share one scope. Only the measured
// daemon makes an enclave workspace, independently of a visible host name.
func (self *workspaceSnapshot) where() uint32 {
	if self.enclave {
		return 4
	}
	return 2
}
