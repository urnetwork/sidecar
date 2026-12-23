//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// The walk's directories over a sparse worktree (rg_sparse.go's overlay row): a held directory of the workspace, the
// names its worktree's checkout left out beside its own.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"path"
)

// One directory of a workspace search.
type rgSparseDirectory struct {
	search *rgSparseSearch
	// The directory on disk, nil for one the checkout left out whole.
	held rgWalkDirectory
	// The search's root on disk, whose lifetime a directory on no disk shares.
	root rgWalkDirectory
	// Its path in the workspace.
	name string
	// The sparse worktree it lies in, nil outside one, and its path there.
	worktree *rgSparseWorktree
	path     string
	// The provider resolves links, and this directory was reached through one.
	links    bool
	followed bool
	// Closes the search's worktrees with it.
	owns bool
}

// The directory as the walker takes it: with links resolved where the provider on disk resolves them.
func (self *rgSparseDirectory) offer() rgWalkDirectory {
	if self.links {
		return &rgSparseLinkDirectory{rgSparseDirectory: self}
	}
	return self
}

// The directory a name of this one leads to, held on disk or nil.
func (self *rgSparseDirectory) child(ctx context.Context, held rgWalkDirectory, name string) rgWalkDirectory {
	child := &rgSparseDirectory{
		search: self.search, held: held, root: self.root, name: path.Join(self.name, name), worktree: self.worktree, links: self.links, followed: self.followed,
	}
	if child.worktree != nil {
		child.path = path.Join(self.path, name)
	}
	if held != nil && !self.followed && held.gitRoot() {
		// a repository of its own, whatever holds it
		child.worktree, child.path = self.search.worktreeAt(ctx, child.name), "."
	}
	return child.offer()
}

// The unfetched name of this directory, whatever stands on disk.
func (self *rgSparseDirectory) unfetched(name string) (rgWalkEntry, bool) {
	if self.worktree == nil {
		return rgWalkEntry{}, false
	}
	entry, ok := self.worktree.names[path.Join(self.path, name)]
	if ok {
		self.offerFile(entry)
	}
	return entry, ok
}

// Notes an unfetched file the walk is offered, which its visit is known by.
func (self *rgSparseDirectory) offerFile(entry rgWalkEntry) {
	if entry.mode.IsRegular() {
		self.search.offered[path.Join(self.name, entry.name)] = self.worktree.files[path.Join(self.path, entry.name)]
	}
}

// See rgWalkDirectory: the disk directory's lifetime, or the root's for one on no disk.
func (self *rgSparseDirectory) usable(ctx context.Context) error {
	if self.held != nil {
		return self.held.usable(ctx)
	}
	return self.root.usable(ctx)
}

// See rgWalkDirectory: the name on disk, else the unfetched one.
func (self *rgSparseDirectory) entry(ctx context.Context, name string) (rgWalkEntry, error) {
	missing := fs.ErrNotExist
	if self.held != nil {
		entry, err := self.held.entry(ctx, name)
		if !errors.Is(err, fs.ErrNotExist) {
			return entry, err
		}
		missing = err
	} else if err := self.usable(ctx); err != nil {
		return rgWalkEntry{}, err
	}
	if entry, ok := self.unfetched(name); ok {
		return entry, nil
	}
	return rgWalkEntry{}, missing
}

// See rgWalkDirectory: the names on disk and the unfetched ones no name on disk stands for.
func (self *rgSparseDirectory) entries(ctx context.Context, limit int) ([]rgWalkEntry, error) {
	var entries []rgWalkEntry
	if self.held != nil {
		held, err := self.held.entries(ctx, limit)
		if err != nil {
			return nil, err
		}
		entries = held
	} else if err := self.usable(ctx); err != nil {
		return nil, err
	}
	if self.worktree == nil {
		return entries, nil
	}
	onDisk := map[string]bool{}
	for _, entry := range entries {
		onDisk[entry.name] = true
	}
	for _, entry := range self.worktree.directories[self.path] {
		if onDisk[entry.name] {
			continue
		}
		if limit <= len(entries) {
			return nil, errRgWalkDirectoryLimit
		}
		self.offerFile(entry)
		entries = append(entries, entry)
	}
	return entries, nil
}

// See rgWalkDirectory: the directory on disk, else the one the checkout left out.
func (self *rgSparseDirectory) openDirectory(ctx context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	return self.open(ctx, entry, func() (rgWalkDirectory, error) { return self.held.openDirectory(ctx, entry) })
}

// Opens a child through the disk directory's own way of opening one.
func (self *rgSparseDirectory) open(ctx context.Context, entry rgWalkEntry, openHeld func() (rgWalkDirectory, error)) (rgWalkDirectory, error) {
	missing := fs.ErrNotExist
	if self.held != nil && !(self.links && entry.identity == (rgWalkEntryIdentity{})) {
		held, err := openHeld()
		if err == nil {
			return self.child(ctx, held, entry.name), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		missing = err
	} else if err := self.usable(ctx); err != nil {
		return nil, err
	}
	if listed, ok := self.unfetched(entry.name); ok && listed.mode.IsDir() {
		return self.child(ctx, nil, entry.name), nil
	}
	return nil, missing
}

// See rgWalkDirectory: the file on disk, else the unfetched one's blob.
func (self *rgSparseDirectory) readFile(ctx context.Context, name string, limit int64) ([]byte, error) {
	missing := fs.ErrNotExist
	if self.held != nil {
		content, err := self.held.readFile(ctx, name, limit)
		if !errors.Is(err, fs.ErrNotExist) {
			return content, err
		}
		missing = err
	}
	return self.readUnfetched(ctx, name, limit, missing)
}

// The unfetched file's blob, missing where the checkout left no regular file of the name out.
func (self *rgSparseDirectory) readUnfetched(ctx context.Context, name string, limit int64, missing error) ([]byte, error) {
	if err := self.usable(ctx); err != nil {
		return nil, err
	}
	if self.worktree != nil {
		if file := self.worktree.files[path.Join(self.path, name)]; file != nil && file.mode.IsRegular() {
			return self.search.read(ctx, file, limit)
		}
	}
	return nil, missing
}

// See rgWalkDirectory: an unfetched file opens, as a full clone's would.
func (self *rgSparseDirectory) probeEntry(ctx context.Context, entry rgWalkEntry) error {
	if self.held != nil {
		if err := self.held.probeEntry(ctx, entry); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if _, ok := self.unfetched(entry.name); !ok {
		return fs.ErrNotExist
	}
	return self.usable(ctx)
}

// See rgWalkDirectory: a directory on no disk holds no repository of its own.
func (self *rgSparseDirectory) gitRoot() bool {
	return self.held != nil && self.held.gitRoot()
}

// See rgWalkDirectory.
func (self *rgSparseDirectory) close() {
	if self.held != nil {
		self.held.close()
	}
	if self.owns {
		self.search.close()
	}
}

// See rgWalkIgnoreParentDirectory: the same directory on disk, or the same one the checkout left out.
func (self *rgSparseDirectory) sameIgnoreParent(ctx context.Context, other rgWalkDirectory) bool {
	previous, ok := other.(*rgSparseDirectory)
	if !ok {
		return false
	}
	if self.held == nil || previous.held == nil {
		return self.sameUnfetched(previous) && self.usable(ctx) == nil
	}
	held, ok := self.held.(rgWalkIgnoreParentDirectory)
	return ok && held.sameIgnoreParent(ctx, previous.held)
}

// Whether both are the same directory the checkout left out whole.
func (self *rgSparseDirectory) sameUnfetched(other *rgSparseDirectory) bool {
	return self.held == nil && other.held == nil && self.worktree == other.worktree && self.path == other.path
}

// A directory whose provider on disk resolves links.
type rgSparseLinkDirectory struct {
	*rgSparseDirectory
}

// The disk directory as the link provider it is, nil for one on no disk.
func (self *rgSparseLinkDirectory) heldLinks() rgWalkLinkDirectory {
	held, _ := self.held.(rgWalkLinkDirectory)
	return held
}

// Whether entry is an unfetched name's: the provider on disk gives each of its own an identity.
func (self *rgSparseLinkDirectory) isUnfetched(entry rgWalkEntry) bool {
	return self.held == nil || entry.identity == (rgWalkEntryIdentity{})
}

// See rgWalkLinkDirectory: a link on disk, over the files on disk alone.
func (self *rgSparseLinkDirectory) resolveLink(ctx context.Context, entry rgWalkEntry, linksFollowed *int) (rgWalkLinkTarget, error) {
	if self.isUnfetched(entry) {
		return rgWalkLinkTarget{}, errRgSparseLink
	}
	target, err := self.heldLinks().resolveLink(ctx, entry, linksFollowed)
	if err != nil {
		return target, err
	}
	followed := &rgSparseDirectory{search: self.search, held: target.directory, root: self.root, name: path.Join(self.name, entry.name), links: true, followed: true}
	target.directory = followed.offer()
	return target, nil
}

// See rgWalkLinkDirectory.
func (self *rgSparseLinkDirectory) openPathDirectory(ctx context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	return self.open(ctx, entry, func() (rgWalkDirectory, error) { return self.heldLinks().openPathDirectory(ctx, entry) })
}

// See rgWalkLinkDirectory.
func (self *rgSparseLinkDirectory) sameDirectory(other rgWalkDirectory) bool {
	previous, ok := other.(*rgSparseLinkDirectory)
	if !ok {
		return false
	}
	if self.held == nil || previous.held == nil {
		return self.sameUnfetched(previous.rgSparseDirectory)
	}
	return self.heldLinks().sameDirectory(previous.held)
}

// See rgWalkLinkDirectory.
func (self *rgSparseLinkDirectory) verifyEntry(ctx context.Context, entry rgWalkEntry) error {
	if self.isUnfetched(entry) {
		return self.usable(ctx)
	}
	return self.heldLinks().verifyEntry(ctx, entry)
}

// See rgWalkLinkDirectory.
func (self *rgSparseLinkDirectory) readEntry(ctx context.Context, entry rgWalkEntry, limit int64) ([]byte, error) {
	if self.isUnfetched(entry) {
		return self.readUnfetched(ctx, entry.name, limit, fs.ErrNotExist)
	}
	return self.heldLinks().readEntry(ctx, entry, limit)
}

// See rgWalkDirectoryOperandProber.
func (self *rgSparseLinkDirectory) probeDirectoryEntry(ctx context.Context, entry rgWalkEntry, requireDot bool) error {
	if self.isUnfetched(entry) {
		return self.usable(ctx)
	}
	prober, ok := self.held.(rgWalkDirectoryOperandProber)
	if !ok {
		return errRgWalkDirectoryProbeUnsupported
	}
	return prober.probeDirectoryEntry(ctx, entry, requireDot)
}
