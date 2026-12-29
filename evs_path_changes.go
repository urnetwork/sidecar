//go:build !ios_extension

package sidecar

import (
	"errors"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What a ref's checked versions, noted in their order, say became of the token paths followed, each by its KeyString: the
// version that replaced what an earlier one wrote. That is the next to write or remove the path, or one that removes a
// directory above it. A push removing a directory lists each versionless file below as a removal of its own (§11.7's removal
// row); one that left a file out removed it all the same, and its content goes at its marker's collection. What the
// removing push itself writes below the directory stays. A path epoch gives each path another token path, by which later
// versions name it: a path followed is followed on under that one (noteMoves). Not safe for concurrent use.
type evsPathChanges struct {
	// the newest version that writes or removes each path followed, 0 for one that is followed from its epoch on and that
	// no version has changed
	newest map[string]uint64
	// the newest version that removes a directory above one of them
	removed map[string]uint64
	above   map[string]bool
	// where a path epoch took each path
	moved map[string]*evsPathMoved
	// whether each path that a versionless version writes is followed by itself, the only ones whose content is ever replaced
	followsVersionless bool
}

// A path's token path from the version that began a path epoch on.
type evsPathMoved struct {
	version uint64
	path    string
}

// The changes of every path that a versionless version writes.
func newEvsPathChanges() *evsPathChanges {
	changes := newEvsFollowedPathChanges()
	changes.followsVersionless = true
	return changes
}

// The changes of the paths that follow names, of any number of others.
func newEvsFollowedPathChanges() *evsPathChanges {
	return &evsPathChanges{newest: map[string]uint64{}, removed: map[string]uint64{}, above: map[string]bool{}, moved: map[string]*evsPathMoved{}}
}

// The key string of the directory above a path, the root's empty one last. false for the root.
func evsPathAbove(path string) (string, bool) {
	return path[:max(0, strings.LastIndexByte(path, '/'))], path != ""
}

// Whether a change writes a version whose versioning is off.
func evsWritesVersionless(change *EvsCheckedChange) bool {
	entry := &protocol.EvsEntryVersion{}
	return change.WritesEntry() && proto.Unmarshal(change.EntryVersion, entry) == nil &&
		entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
}

// Follows a path that version writes, whose own changes are noted.
func (self *evsPathChanges) follow(path string, version uint64) {
	self.newest[path] = version
	for above, ok := evsPathAbove(path); ok && !self.above[above]; above, ok = evsPathAbove(above) {
		self.above[above] = true
	}
}

// Whether the path is followed.
func (self *evsPathChanges) follows(path string) bool {
	_, followed := self.newest[path]
	return followed
}

// Notes the next version's changes.
func (self *evsPathChanges) note(version uint64, changes []*EvsCheckedChange) {
	for _, change := range changes {
		path := change.TokenPath.KeyString()
		if self.follows(path) {
			self.newest[path] = max(self.newest[path], version)
		} else if self.followsVersionless && evsWritesVersionless(change) {
			self.follow(path, version)
		}
		if !change.WritesEntry() && self.above[path] {
			self.removed[path] = max(self.removed[path], version)
		}
	}
}

// Follows the paths on over a version that begins a path epoch, from what the mirror holds of it. A map that the mirror
// lacks, one with a part that doesn't read, or one out of shape says nothing, and what a path named then stays needed.
func (self *evsPathChanges) noteMoves(store *EvsMirrorStore, refId Id, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) error {
	if self == nil || len(self.newest) == 0 {
		return nil
	}
	err := store.eachPathMove(refId, statement.Statement, checked, func(from EvsTokenPath, to EvsTokenPath) error {
		self.move(statement.Version, from.KeyString(), to.KeyString())
		return nil
	})
	if errors.Is(err, ErrSidecarStoreAbsent) || errors.Is(err, errEvsMapPartUnread) || errors.Is(err, ErrEvsPushInvalid) ||
		errors.Is(err, ErrEvsTokenInvalid) {
		return nil
	}
	return err
}

// Follows from on as to, which version's path epoch gave it. The first epoch after from's own says where it went, and any
// later one that names it still says where that went.
func (self *evsPathChanges) move(version uint64, from string, to string) {
	if !self.follows(from) || self.moved[from] != nil {
		return
	}
	self.moved[from] = &evsPathMoved{version: version, path: to}
	if !self.follows(to) {
		self.follow(to, 0)
	}
}

// Whether a noted version after the one given replaced what that one wrote at path. false where nothing is noted.
func (self *evsPathChanges) replacedSince(version uint64, path string) bool {
	if self == nil {
		return false
	}
	for epochVersion := uint64(0); ; {
		if version < self.newest[path] {
			return true
		}
		for above, ok := evsPathAbove(path); ok; above, ok = evsPathAbove(above) {
			if version < self.removed[above] {
				return true
			}
		}
		moved := self.moved[path]
		if moved == nil || moved.version <= epochVersion {
			// each epoch begins after the one before, whatever its map says
			return false
		}
		path, epochVersion = moved.path, moved.version
	}
}
