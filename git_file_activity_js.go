//go:build js && sidecar_page && !ios_extension && !sidecar_http

// The page has no native directory watcher. Only the exact worktree
// bound to this operation can supply a pre-mutation identity.
package sidecar

import "io/fs"

// Keep old and new names within this agent's memory workspace.
func (self *gitFileActivity) Rename(from, to string) error {
	tree, ok := self.GitFileSystem.(*gitMemoryWorkspace)
	if !ok || tree.workspace != self.workspace || tree.root != self.dir {
		return fs.ErrInvalid
	}
	return tree.rename(from, to, self)
}

// Deletion reaches the recorder only for a real, successful removal.
func (self *gitFileActivity) Remove(name string) error {
	tree, ok := self.GitFileSystem.(*gitMemoryWorkspace)
	if !ok || tree.workspace != self.workspace || tree.root != self.dir {
		return fs.ErrInvalid
	}
	return tree.remove(name, self)
}
