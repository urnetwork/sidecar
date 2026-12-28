//go:build !ios_extension

package sidecar

import "strings"

// What a ref's checked versions, noted in their order, say became of its token paths, each by its KeyString: the version
// that replaced what an earlier one wrote. That is the next to write or remove the path, or one that removes a directory
// above it. A push removing a directory lists each versionless file below as a removal of its own (§11.7's removal row);
// one that left a file out removed it all the same, and its content goes at its marker's collection. What the removing
// push itself writes below the directory stays. Not safe for concurrent use.
type evsPathChanges struct {
	// the newest version that writes or removes each path
	newest map[string]uint64
	// the newest version that removes each removed path, which may have been a directory's
	removed map[string]uint64
	// nil: every path is noted. Else only those followed, and the removals of the directories above them
	above map[string]bool
}

// The changes of every path.
func newEvsPathChanges() *evsPathChanges {
	return &evsPathChanges{newest: map[string]uint64{}, removed: map[string]uint64{}}
}

// The changes of the paths followed alone, of any number of others.
func newEvsFollowedPathChanges() *evsPathChanges {
	changes := newEvsPathChanges()
	changes.above = map[string]bool{}
	return changes
}

// The key string of the directory above a path, the root's empty one last. false for the root.
func evsPathAbove(path string) (string, bool) {
	return path[:max(0, strings.LastIndexByte(path, '/'))], path != ""
}

// Follows a path that version writes, whose own changes are noted.
func (self *evsPathChanges) follow(path string, version uint64) {
	self.newest[path] = version
	for above, ok := evsPathAbove(path); ok && !self.above[above]; above, ok = evsPathAbove(above) {
		self.above[above] = true
	}
}

// Notes the next version's changes.
func (self *evsPathChanges) note(version uint64, changes []*EvsCheckedChange) {
	for _, change := range changes {
		path := change.TokenPath.KeyString()
		if _, followed := self.newest[path]; followed || self.above == nil {
			self.newest[path] = max(self.newest[path], version)
		}
		if !change.WritesEntry() && (self.above == nil || self.above[path]) {
			self.removed[path] = max(self.removed[path], version)
		}
	}
}

// Whether a noted version after the one given replaced what that one wrote at path. false where nothing is noted.
func (self *evsPathChanges) replacedSince(version uint64, path string) bool {
	if self == nil {
		return false
	}
	if version < self.newest[path] {
		return true
	}
	for above, ok := evsPathAbove(path); ok; above, ok = evsPathAbove(above) {
		if version < self.removed[above] {
			return true
		}
	}
	return false
}
