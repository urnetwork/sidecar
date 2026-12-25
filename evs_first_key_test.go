package sidecar

// A gkm stand-in that holds no key until a test hands it one.

import (
	"context"
	"fmt"
	"sync"
)

// A key client of a device that was given the repo a moment ago: it holds no key until take, and says when it takes one.
type evsTestFirstKeyGkm struct {
	evsTestReadGkm
	stateLock sync.Mutex
	held      bool
	taken     chan struct{}
	// each ask that found no key, for a test that delivers one to a device that waits
	asked chan struct{}
}

// A client that holds no key and tells each ask for one.
func newEvsTestFirstKeyGkm() *evsTestFirstKeyGkm {
	return &evsTestFirstKeyGkm{evsTestReadGkm: evsTestReadGkm{newest: 1}, taken: make(chan struct{}), asked: make(chan struct{}, 64)}
}

// Gives the device the key and wakes who waits for it.
func (self *evsTestFirstKeyGkm) take() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.held = true
	close(self.taken)
	self.taken = make(chan struct{})
}

// Whether the key is held, and the next change of that.
func (self *evsTestFirstKeyGkm) RepoKeyHeld(repoId Id) (bool, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.held, self.taken
}

// The key once held; unavailable, and told, before.
func (self *evsTestFirstKeyGkm) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	if held, _ := self.RepoKeyHeld(repoId); !held {
		select {
		case self.asked <- struct{}{}:
		default:
		}
		return nil, fmt.Errorf("%w: no generation of the repo is held", ErrGkmUnavailable)
	}
	return self.evsTestReadGkm.CurrentRepoKey(ctx, repoId)
}
