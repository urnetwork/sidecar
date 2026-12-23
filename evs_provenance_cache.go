// The provenance of the pushes a client has read and checked, kept by the statement that names each
// (evs_read_provenance.go's fetch row). A push's record lists every path the push changed, so one that brought a whole
// repo in is as long as the repo is wide, and a search that opens a hundred of its files would fetch it a hundred times.
// Nothing of a push changes once its statement is signed: an answer holds for those statement bytes alone, which every
// read verifies for itself before it asks here, so a statement another history holds in its place finds nothing.

package sidecar

import (
	"crypto/sha256"
	"sync"
)

// A push's statement at the ref it was checked for.
type evsProvenanceKey struct {
	repoId          Id
	refId           Id
	statementSha256 [sha256.Size]byte
}

// Safe for concurrent use, its lock never held across I/O.
type evsProvenanceCache struct {
	stateLock sync.Mutex
	answers   map[evsProvenanceKey]EvsPushProvenance
	// oldest first
	order []evsProvenanceKey
}

// An empty cache.
func newEvsProvenanceCache() *evsProvenanceCache {
	return &evsProvenanceCache{answers: map[evsProvenanceKey]EvsPushProvenance{}}
}

// A copy of the answer kept at key, nil when none is.
func (self *evsProvenanceCache) get(key evsProvenanceKey) *EvsPushProvenance {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	answer, ok := self.answers[key]
	if !ok {
		return nil
	}
	return &answer
}

// Keeps a copy of answer, the oldest out past count.
func (self *evsProvenanceCache) put(key evsProvenanceKey, answer *EvsPushProvenance, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, held := self.answers[key]; !held {
		self.order = append(self.order, key)
	}
	self.answers[key] = *answer
	for count < len(self.order) {
		delete(self.answers, self.order[0])
		self.order = self.order[1:]
	}
}
