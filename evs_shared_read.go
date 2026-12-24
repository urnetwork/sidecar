// The checked reads that a client's searches make under one head, each made once however many searches need it at the
// same time (rg_evs.go, rg_evs_index.go). An agent's turn asks for several searches of one repo at once, and each visits
// every directory and asks for the version of every file: what the first to need an answer reads is kept for a later
// search (evs_list.go, evs_file_version_cache.go), and those that need it meanwhile wait for that read. Only who waits
// for whom is held here, never an answer: a search whose wait ends without one, the other's read having failed or its
// answer not having been kept, reads for itself.

package sidecar

import (
	"sync"
)

// A directory's listing under a ref's head.
type evsSharedListing struct {
	repoId    Id
	refId     Id
	version   uint64
	directory string
}

// The current version of a file under a ref's head, with its push's provenance or without.
type evsSharedVersion struct {
	head       evsFileVersionHead
	path       string
	needsTrust bool
}

// Safe for concurrent use, its lock never held across I/O.
type evsSharedReads struct {
	stateLock sync.Mutex
	// each read under way, whose channel closes at its end
	reads map[any]chan struct{}
}

// No read under way.
func newEvsSharedReads() *evsSharedReads {
	return &evsSharedReads{reads: map[any]chan struct{}{}}
}

// Begins the caller's reads of keys, of which it needs the first now. Where another makes that one already, other closes
// at its end and nothing is begun. Else mine says which the caller is to read, those that others make already left out,
// and end is called once they are read and kept, or have failed.
func (self *evsSharedReads) begin(keys []any) (mine []bool, end func(), other <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if done, underway := self.reads[keys[0]]; underway {
		return nil, nil, done
	}
	done := make(chan struct{})
	mine = make([]bool, len(keys))
	for index, key := range keys {
		if _, underway := self.reads[key]; !underway {
			self.reads[key], mine[index] = done, true
		}
	}
	return mine, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for index, key := range keys {
			if mine[index] {
				delete(self.reads, key)
			}
		}
		close(done)
	}, nil
}
