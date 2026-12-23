// The file versions a client has read and checked at a ref's head, kept for the next search at that head
// (rg_evs_index.go). A search asks of every file it visits whether the index holds the very version the ref does, and
// each answer comes with the signed statement of the push that wrote it: over a repo of thousands of files that is
// megabytes, which every search of an agent's run would fetch again. Nothing of a head changes: an answer holds for
// that head's version and chain alone, and the first answer kept at another head drops the ref's older ones.

package sidecar

import (
	"crypto/sha256"
	"sync"
)

// A ref's head, as a pin names it.
type evsFileVersionHead struct {
	repoId  Id
	refId   Id
	version uint64
	chain   [sha256.Size]byte
}

// What a checked read showed at a path of a head.
type evsFileVersion struct {
	// A file stands at the path, and the rest says which; false after a removal and for a name never written.
	file            bool
	version         uint64
	byteCount       int
	mode            uint32
	gitOid          EvsGitOid
	signerSidecarId Id
	// Its push's checked provenance, nil where no search asked for it.
	provenance *EvsPushProvenance
}

// Safe for concurrent use, its lock never held across I/O.
type evsFileVersionCache struct {
	stateLock sync.Mutex
	refs      map[[2]Id]*evsFileVersionCacheRef
	// of every ref
	count int
}

// One ref's files at the head they were read under.
type evsFileVersionCacheRef struct {
	head  evsFileVersionHead
	files map[string]evsFileVersion
}

// An empty cache.
func newEvsFileVersionCache() *evsFileVersionCache {
	return &evsFileVersionCache{refs: map[[2]Id]*evsFileVersionCacheRef{}}
}

// The answer kept for path at head; false when none is.
func (self *evsFileVersionCache) get(head evsFileVersionHead, path string) (evsFileVersion, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ref := self.refs[[2]Id{head.repoId, head.refId}]
	if ref == nil || ref.head != head {
		return evsFileVersion{}, false
	}
	version, ok := ref.files[path]
	return version, ok
}

// Keeps path's answer at head. A search's older head never displaces a newer one's answers, and past maxCount the other
// refs' answers go first, then the new one is not kept.
func (self *evsFileVersionCache) put(head evsFileVersionHead, path string, version evsFileVersion, maxCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := [2]Id{head.repoId, head.refId}
	ref := self.refs[key]
	if ref != nil && ref.head != head {
		if head.version < ref.head.version {
			return
		}
		self.count -= len(ref.files)
		delete(self.refs, key)
		ref = nil
	}
	if ref != nil {
		if _, held := ref.files[path]; held {
			ref.files[path] = version
			return
		}
	}
	for other, held := range self.refs {
		if self.count < maxCount {
			break
		}
		if other != key {
			self.count -= len(held.files)
			delete(self.refs, other)
		}
	}
	if maxCount <= self.count {
		return
	}
	if ref == nil {
		ref = &evsFileVersionCacheRef{head: head, files: map[string]evsFileVersion{}}
		self.refs[key] = ref
	}
	ref.files[path] = version
	self.count += 1
}
