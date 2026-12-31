package bash

import (
	"context"
	"sync"
)

// The place of a process substitution that exec redirects to, as in exec > >(tee log): its pipe is there until the shell
// ends, and any other's until its statement does.
const keptPipePosition = 1 << 29

// The pipes of a script's >(…), whose commands may still have to say what they read when the script is over. bash's end with
// it, and what they say comes all the same.
type outwardPipes struct {
	stateLock sync.Mutex
	pipeEnds  map[*substitutionPipe]chan struct{}
}

// Adds a pipe, and answers what tells that its commands have ended.
func (self *outwardPipes) add(pipe *substitutionPipe) (ended func()) {
	if pipe.inward {
		return func() {}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pipeEnds == nil {
		self.pipeEnds = map[*substitutionPipe]chan struct{}{}
	}
	end := make(chan struct{})
	self.pipeEnds[pipe] = end
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.pipeEnds, pipe)
		close(end)
	}
}

// Waits for the commands that have read all there is. One whose pipe a command in the background still has isn't among them.
func (self *outwardPipes) await(ctx context.Context) {
	self.stateLock.Lock()
	ends := []chan struct{}{}
	for pipe, end := range self.pipeEnds {
		if pipe.isClosed.Load() {
			ends = append(ends, end)
		}
	}
	self.stateLock.Unlock()
	for _, end := range ends {
		select {
		case <-end:
		case <-ctx.Done():
			return
		}
	}
}
