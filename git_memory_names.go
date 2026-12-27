//go:build !ios_extension && !sidecar_http

// A memory workspace has no filesystem watcher. Its Git mutations
// update the same immutable names used by the page's find and editor.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"path"
)

// A repository boundary changes which ignore files apply. Never
// publish the private metadata directory itself.
func (self *workspaceNames) memoryGitRoot(root string, present bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rules++
	if !present {
		delete(self.gitRoots, root)
		return
	}
	if self.gitRoots == nil {
		self.gitRoots = map[string]bool{}
	}
	self.gitRoots[root] = true
}

// The caller holds the workspace data lock and has checked every path
// and the complete byte charge. No fallible operation remains. Publish
// the change as one snapshot even for a directory of multiple files.
func (self *gitMemoryWorkspace) moved(moved []string, from, to string, activity *gitFileActivity) {
	workspace := self.workspace
	names := &workspace.names
	metadata := path.Join(self.root, ".git")
	if from == metadata || to == metadata {
		names.memoryGitRoot(self.root, to == metadata)
	}
	if !indexNameAllowed(from) && !indexNameAllowed(to) {
		return
	}
	now := workspace.clock.Now()
	names.stateLock.Lock()
	defer names.stateLock.Unlock()
	for _, source := range moved {
		target := ""
		if to != "" {
			target = to + source[len(from):]
		}
		entry := workspace.entries[source]
		prior := names.paths[source]
		names.changedWithLock(source)
		delete(names.paths, source)
		delete(names.ignores, source)
		if entry.directory {
			continue
		}
		var id Id
		visible := indexNameAllowed(target)
		if prior != nil && prior.file != nil && prior.file.Kind == "file" && prior.file.Size == uint64(len(entry.data)) {
			sum := sha256.Sum256(entry.data)
			if bytes.Equal(prior.digest, sum[:]) {
				id = prior.file.FileId
				if activity != nil && indexNameAllowed(source) && (to == "" || visible) {
					activity.remember(source, target, prior, names.deviceId)
				}
			}
		}
		// A checked-out blob moves from a private temporary file.
		// It becomes visible only at its checked worktree name.
		if visible {
			candidate := workspaceFileCandidate(target, entry.data, now, nil)
			if id != (Id{}) {
				candidate.file.movedFrom(prior.file, DefaultFileFindSettings().FormerNameCount)
			}
			names.installFileWithLock(candidate, entry.data, id)
		}
	}
}
