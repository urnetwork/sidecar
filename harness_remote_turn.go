//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"context"
	"slices"
	"sync"
	"time"
)

// One place in the line for a target's link.
type harnessLinkTurn struct {
	// the agent that the call tells something, zero for any other
	agent Id
	// A person's Stop. Whatever is under way there may take minutes, in which the agent works and spends, so it waits for as long as the
	// person does, and goes ahead of all others but what the person told the same agent before: a prompt behind it would start the agent again.
	isStop bool
	// how long it waits at most, 0 for as long as its caller does
	limit time.Duration

	hasWaited bool
	ready     chan struct{}
}

// The line for the link that the views of one target share: it carries one call at a time, and no view cuts off the call of another.
type harnessLinkTurns struct {
	lock    sync.Mutex
	isTaken bool
	waiting []*harnessLinkTurn
}

// Takes the turn or queues for it, a stop going ahead of other agents' calls that aren't stops.
func (self *harnessLinkTurns) enter(turn *harnessLinkTurn) {
	self.lock.Lock()
	defer self.lock.Unlock()
	turn.ready = make(chan struct{})
	if !self.isTaken {
		self.isTaken = true
		close(turn.ready)
		return
	}
	turn.hasWaited = true
	at := len(self.waiting)
	if turn.isStop {
		for 0 < at && !self.waiting[at-1].isStop && self.waiting[at-1].agent != turn.agent {
			at -= 1
		}
	}
	self.waiting = slices.Insert(self.waiting, at, turn)
}

// Ends the turn of now.
func (self *harnessLinkTurns) next() {
	self.lock.Lock()
	defer self.lock.Unlock()
	if len(self.waiting) == 0 {
		self.isTaken = false
		return
	}
	turn := self.waiting[0]
	self.waiting = slices.Delete(self.waiting, 0, 1)
	close(turn.ready)
}

// Leaves the line. A turn that came in the same moment goes to the next.
func (self *harnessLinkTurns) leave(turn *harnessLinkTurn) {
	isWaiting := func() bool {
		self.lock.Lock()
		defer self.lock.Unlock()
		at := slices.Index(self.waiting, turn)
		if 0 <= at {
			self.waiting = slices.Delete(self.waiting, at, at+1)
		}
		return 0 <= at
	}()
	if !isWaiting {
		self.next()
	}
}

// Waits for turn to come: to call the target, or to replace the link. Call end in either case.
func (self *harnessManagementHost) turn(ctx context.Context, turn *harnessLinkTurn) (end func(), ok bool) {
	self.turns.enter(turn)
	var late chan struct{}
	if 0 < turn.limit {
		late = make(chan struct{})
		stop := clockOrReal(self.core.clock).AfterFunc(turn.limit, func() { close(late) })
		defer stop()
	}
	select {
	case <-turn.ready:
		return self.turns.next, true
	case <-ctx.Done():
	case <-late:
	}
	self.turns.leave(turn)
	return func() {}, false
}

// The views that are open, counted apart from the host's lock: a dial can have that for as long as it may take, and nobody who closes a
// page, leaves the app or signs out waits for it.
type harnessOpenViews struct {
	lock  sync.Mutex
	count int
	// ends the life that the views share, and with it their link, or a dial or a subscription that is under way
	end context.CancelFunc
	// no life begins any more
	isShut bool
}

// Counts a view that opens.
func (self *harnessOpenViews) add() {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.count += 1
}

// Counts a view that closed. The last one ends the life.
func (self *harnessOpenViews) remove() (isLast bool) {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.count -= 1
	if self.count == 0 && self.end != nil {
		self.end()
	}
	return self.count == 0
}

// Begins a life. One before it is over.
func (self *harnessOpenViews) begin(end context.CancelFunc) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.end != nil {
		self.end()
	}
	self.end = end
	if self.isShut {
		end()
	}
}

// Ends the life for good.
func (self *harnessOpenViews) shut() {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.isShut = true
	if self.end != nil {
		self.end()
	}
}
