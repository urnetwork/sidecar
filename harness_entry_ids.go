//go:build !ios_extension && !sidecar_http

// A run makes entry ids before it writes nodes. Keep parent links stable while
// several writers prepare entries or an edit builds a whole branch at once.

package sidecar

import "sync"

// Owned by one agent for its run, including entries outside the active path.
// A reservation lives until the run closes. An unsuccessful write can still
// have been recorded, so its id must not go back into circulation.
type harnessEntryIds struct {
	stateLock sync.Mutex
	used      map[string]bool
	draw      func() string
}

// Mark a recorded or inherited key, or claim a new candidate exactly once.
func (self *harnessEntryIds) reserve(id string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.used[id] || id == "" {
		return false
	}
	if self.used == nil {
		self.used = map[string]bool{}
	}
	self.used[id] = true
	return true
}

// Draw outside the lock. Only id selection repeats, never the operation that
// produced an entry. The normal source gives eight random hex characters.
func (self *harnessEntryIds) next() string {
	draw := func() func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.draw
	}()
	if draw == nil {
		draw = NewHarnessPiEntryId
	}
	for {
		id := draw()
		if self.reserve(id) {
			return id
		}
	}
}

// Restore every branch, including parent references to an earlier run.
func (self *harnessEntryIds) restore(nodes []*HarnessJournalNode) {
	for _, node := range nodes {
		if node != nil && node.Entry != nil {
			self.reserve(node.Entry.Id())
			if parent, ok := node.Entry.ParentId(); ok {
				self.reserve(parent)
			}
		}
	}
}
