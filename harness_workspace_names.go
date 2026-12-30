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
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Shared by find, rg --files and the journal. No callback holds stateLock.
type workspaceNames struct {
	enclave bool
	remotes map[string]*fileCandidate
	// how else the paths of remotes are written, by what they start with, and what remotes has there
	remoteRoots map[string]string
	stateLock   sync.Mutex
	paths       map[string]*fileCandidate
	ignores     map[string][]byte
	gitRoots    map[string]bool
	turns       []*fileTurn
	deviceId    Id
	// One layout for every find, made without holding stateLock. See file_names_layout.go.
	layoutLock sync.Mutex
	layout     *fileNamesLayout
	changed    map[string]bool
	laying     bool
	rules      uint64
}

// Whether a workspace's index holds name. A repository's own files are never in it (§39.5): git's, which no index
// anywhere holds, and jj's, whose directory may be the whole repository. A working copy's files are found at /evs.
func workspaceNameIndexed(name string) bool {
	return indexNameAllowed(name) && !strings.Contains("/"+name+"/", "/"+threadJjName+"/") && !harnessInCopies(name)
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

// Keeps the hash of a file the scan found, once a tool has read it whole through the handle info is of: the links to it
// then say which content they are of (RECORD.md 6.4). A row of another file, size or time keeps what it has.
func (self *workspaceNames) noteDigest(name string, info fs.FileInfo, digest []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.paths[name]
	if info == nil || row == nil || row.info == nil || len(row.digest) != 0 || row.file.Kind != "file" ||
		!os.SameFile(info, row.info) || info.Size() != row.info.Size() || !info.ModTime().Equal(row.info.ModTime()) {
		return
	}
	// rows are immutable, and no find reads the digest, so its layout stands
	known := *row
	known.digest = digest
	self.paths[name] = &known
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
		file.FileId, file.Former = old.file.FileId, old.file.Former
	} else {
		file.FileId = newFileIdentity()
	}
	self.paths[name] = candidate
	self.changedWithLock(name)
	for parent := path.Dir(name); parent != "." && self.paths[parent] == nil; parent = path.Dir(parent) {
		self.changedWithLock(parent)
		self.paths[parent] = &fileCandidate{file: &FileName{Path: parent, Kind: "folder", FileId: newFileIdentity(), ChangedSeconds: file.ChangedSeconds, Hidden: strings.Contains("/"+parent, "/.")}, folded: fileFoldName(parent)}
	}
	switch path.Base(name) {
	case ".ignore", ".rgignore", ".gitignore":
		limit := DefaultFileFindSettings().IgnoreFileByteCount
		self.ignores[name] = slices.Clone(data[:min(int64(len(data)), limit+1)])
	}
}

// A removed file is found no more, and its ignore rules end with it.
func (self *workspaceNames) withdrawFile(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.changedWithLock(name)
	delete(self.paths, name)
	delete(self.ignores, name)
}

// The row at name, nil for none.
func (self *workspaceNames) row(name string) *fileCandidate {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.paths[name]
}

// One point-in-time image. Values are never changed after publication.
type workspaceSnapshot struct {
	enclave bool
	remotes map[string]*fileCandidate
	// see workspaceNames
	remoteRoots map[string]string
	paths       map[string]*fileCandidate
	ignores     map[string][]byte
	gitRoots    map[string]bool
	turns       []*fileTurn
	deviceId    Id
}

// A short critical section suffices because all of the rows are immutable.
func (self *workspaceNames) snapshot() *workspaceSnapshot {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &workspaceSnapshot{enclave: self.enclave, remotes: maps.Clone(self.remotes), remoteRoots: maps.Clone(self.remoteRoots), paths: maps.Clone(self.paths), ignores: maps.Clone(self.ignores), gitRoots: maps.Clone(self.gitRoots), turns: slices.Clone(self.turns), deviceId: self.deviceId}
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

// The turns of the sessions that share this workspace, as they stand.
func (self *workspaceNames) heldTurns() []*fileTurn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.turns)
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
	index.otherRoots = snapshot.remoteRoots
	return index
}

// Keep immediate local history after a successful append. Never mutate
// the previous turn in place, since a finder can still be reading it.
func (self *workspaceNames) remember(session string, words []fileWords, links []*protocol.FileLink, now time.Time, tainted, private bool) {
	settings := DefaultFileFindSettings()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	target := len(self.turns)
	next := fileTurn{seconds: now.Unix(), session: session}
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
