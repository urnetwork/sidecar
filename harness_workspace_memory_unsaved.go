//go:build !ios_extension && !sidecar_http

// What a workspace in memory holds that stands nowhere else, for ur.io (DESIGN-UI.md T85): it goes with its tab, so the page
// says so while there is any, and asks before the tab closes. Nothing is kept for it.
//
//	files    each file outside a repository, until the person has a copy of it as it is now (handedOut)
//	changes  a repository's staged, unstaged and untracked files, as its status lists them
//	commits  those of its branches, its stash and a detached HEAD that no remote of it has, as far as the last fetch and push say
//	unread   a repository that can't be read to the end is said to be that, and never to hold nothing
//
// The run's own progress note is no work of anybody's. One count is good until a file changes.

package sidecar

import (
	"bytes"
	"context"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
)

// The most file names a count carries. FileCount has all of them.
const harnessMemoryUnsavedNameMaxCount = 200

// What isn't saved of one workspace in memory.
type HarnessMemoryWork struct {
	// The files a person can open and take a copy of, in order, the first of them alone where there are very many.
	Files []string
	// All files that aren't saved, those that a repository misses among them.
	FileCount   int
	CommitCount int
	// Whether a repository couldn't be read, so that there may be more.
	Unread bool
}

// Whether nothing is known to be lost with the tab.
func (self *HarnessMemoryWork) none() bool {
	return self.FileCount == 0 && self.CommitCount == 0 && !self.Unread
}

// The last count, with the changeCount it is of.
type harnessMemoryUnsaved struct {
	work        *HarnessMemoryWork
	changeCount uint64
}

// The person has a copy of data, which name held as they asked for it.
func (self *harnessMemoryWorkspace) handedOut(name string, data []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.entries[name]
	if entry == nil || entry.directory || !bytes.Equal(entry.data, data) {
		return
	}
	if self.saved == nil {
		self.saved = map[string]*harnessMemoryEntry{}
	}
	self.saved[name] = entry
	self.changeCount++
}

// Counts what isn't saved. The answer is shared: nobody changes it.
func (self *harnessMemoryWorkspace) unsavedWork(ctx context.Context) (*HarnessMemoryWork, error) {
	self.stateLock.Lock()
	if self.removed {
		self.stateLock.Unlock()
		return &HarnessMemoryWork{}, nil
	}
	if self.unsaved.work != nil && self.unsaved.changeCount == self.changeCount {
		defer self.stateLock.Unlock()
		return self.unsaved.work, nil
	}
	changeCount, heldByteCount := self.changeCount, self.heldByteCount
	entries, saved := maps.Clone(self.entries), maps.Clone(self.saved)
	self.stateLock.Unlock()
	roots := []string{}
	for held, entry := range entries {
		if entry.directory && path.Base(held) == ".git" {
			roots = append(roots, path.Dir(held))
		}
	}
	names := map[string]bool{}
	add := func(name string) {
		if entry := entries[name]; entry == nil || saved[name] != entry {
			names[name] = true
		}
	}
	for held, entry := range entries {
		if !entry.directory && !strings.HasPrefix(held, harnessProgressNotePrefix) && harnessMemoryRootOf(roots, held) == "" {
			add(held)
		}
	}
	work := &HarnessMemoryWork{}
	// git writes as it opens a repository, so it reads one that is the count's own; the files themselves are shared
	still := &harnessMemoryWorkspace{id: self.id, clock: self.clock, capByteCount: 2 * self.capByteCount, entries: maps.Clone(entries), heldByteCount: heldByteCount, pathLocks: map[string]*sync.Mutex{}}
	for _, root := range roots {
		changed, commitCount, err := still.unsavedRepository(ctx, root)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			work.Unread = true
			continue
		}
		work.CommitCount += commitCount
		for _, name := range changed {
			held := path.Join(root, name)
			if !strings.HasSuffix(name, "/") {
				add(held)
				continue
			}
			// a directory that git doesn't know, with repositories of their own left out
			for inside, entry := range entries {
				if !entry.directory && strings.HasPrefix(inside, held+"/") && harnessMemoryRootOf(roots, inside) == root {
					add(inside)
				}
			}
		}
	}
	work.FileCount = len(names)
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if len(work.Files) == harnessMemoryUnsavedNameMaxCount {
			break
		}
		if entries[name] != nil {
			work.Files = append(work.Files, name)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unsaved = harnessMemoryUnsaved{work: work, changeCount: changeCount}
	return work, nil
}

// The innermost of roots that holds the file, "" for none.
func harnessMemoryRootOf(roots []string, held string) string {
	found := ""
	for _, root := range roots {
		if (root == "." || strings.HasPrefix(held, root+"/")) && (found == "" || found == "." || len(found) < len(root)) {
			found = root
		}
	}
	return found
}

// What the repository at root holds that its remote doesn't: its changed files, and how many commits.
func (self *harnessMemoryWorkspace) unsavedRepository(ctx context.Context, root string) ([]string, int, error) {
	worktree := &gitMemoryWorkspace{workspace: self, root: root}
	repository, err := OpenGitRepository(ctx, &GitOpenArgs{FileSystem: worktree, Settings: DefaultGitSettings()})
	if err != nil {
		return nil, 0, err
	}
	defer repository.Close()
	if gitHostRemote(repository.Remote()) {
		// what the host sent is in the store beside it
		if err := repository.borrowAt(worktree.hostStorePlace(), worktree.directory(), true, nil); err != nil {
			return nil, 0, err
		}
	}
	status, err := repository.Status(ctx)
	if err != nil {
		return nil, 0, err
	}
	changed := slices.Clone(status.Untracked)
	for _, file := range status.Files {
		changed = append(changed, file.Path)
	}
	own := []EvsGitOid{}
	if status.Head != nil {
		own = append(own, *status.Head)
	}
	if stash, err := repository.refs.Read(gitStashRef); err != nil {
		return nil, 0, err
	} else if stash != nil {
		own = append(own, *stash)
	}
	branches, err := repository.refs.List(GitBranchPrefix)
	if err != nil {
		return nil, 0, err
	}
	remotes, err := repository.refs.List("refs/remotes/")
	if err != nil {
		return nil, 0, err
	}
	own = append(own, threadRefOids(branches)...)
	if len(own) == 0 {
		return changed, 0, nil
	}
	alone, _, err := gitHistoryApart(ctx, newGitPushSource(repository.objects), own, threadRefOids(remotes), false, repository.settings.HistorySlopCount)
	return changed, len(alone), err
}
