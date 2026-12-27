package wire

import (
	"sync"
	"time"
)

// When a read or a write gives up. The channel is closed at that time, and a new time gives a new channel to whoever
// waits next, as net.Pipe does.
type deadline struct {
	stateLock sync.Mutex
	timer     *time.Timer
	passed    chan struct{}
}

func newDeadline() *deadline {
	return &deadline{passed: make(chan struct{})}
}

func (self *deadline) set(deadline time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.timer != nil && !self.timer.Stop() {
		// it closes this channel, or did
		<-self.passed
	}
	self.timer = nil
	isPassed := false
	select {
	case <-self.passed:
		isPassed = true
	default:
	}
	if deadline.IsZero() {
		if isPassed {
			self.passed = make(chan struct{})
		}
		return
	}
	if wait := time.Until(deadline); 0 < wait {
		if isPassed {
			self.passed = make(chan struct{})
		}
		passed := self.passed
		self.timer = time.AfterFunc(wait, func() { close(passed) })
		return
	}
	if !isPassed {
		close(self.passed)
	}
}

func (self *deadline) wait() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.passed
}
