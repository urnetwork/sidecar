//go:build !ios_extension

// context.WithTimeout for a request a person waits for: the timeout is of the request's own work, as the daemon's bound
// on a control call is (daemon_request_bound.go). While the request waits with an end of its own (pauseRequest), as a
// save does whose base is held, the timeout stands still, here and in every such request this one is made within; so it
// does while the daemon that works on the request says that its own bound stands still (DaemonNotifyRequestWaits). A
// caller that bounded the same request with a plain timeout would give the person's save up as one that hung, while it
// goes on and lands.

package sidecar

import (
	"context"
	"sync"
	"time"
)

// A request's context, with the values of the context it is made from.
type requestTimeoutContext struct {
	context.Context
	bound *daemonRequestBound
	done  chan struct{}

	stateLock sync.Mutex
	err       error
}

// ctx, ended with context.DeadlineExceeded once timeout of the request's own work passed on clock, nil for the real
// one, and at once where timeout leaves none. The answered function ends it and lets its timer go, as
// context.WithTimeout's does.
func WithRequestTimeout(ctx context.Context, clock Clock, timeout time.Duration) (context.Context, context.CancelFunc) {
	request := &requestTimeoutContext{done: make(chan struct{})}
	request.Context = withRequestPause(ctx, func() func() {
		resume := request.bound.personWait()
		// the request this one is made within waits as long
		resumeOuter := pauseRequest(ctx)
		return func() {
			resume()
			resumeOuter()
		}
	})
	request.bound = newDaemonRequestBound(clockOrReal(clock), timeout, func() {
		request.end(context.DeadlineExceeded)
	})
	stop := context.AfterFunc(ctx, func() {
		request.bound.end()
		request.end(ctx.Err())
	})
	if err := ctx.Err(); err != nil {
		request.end(err)
	} else if timeout <= 0 {
		request.end(context.DeadlineExceeded)
	}
	return request, func() {
		stop()
		request.bound.end()
		request.end(context.Canceled)
	}
}

// Ends the request with err, unless it ended.
func (self *requestTimeoutContext) end(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err == nil {
		self.err = err
		close(self.done)
	}
}

// When the request ends if it waits no more, for what sets a time of its own by it, a dial or a read: a time asked for
// before a wait is no longer the request's after it. None of its own while it waits, and none on a clock that is not the
// real one, whose times mean nothing to a socket.
func (self *requestTimeoutContext) Deadline() (time.Time, bool) {
	deadline, bounded := self.Context.Deadline()
	if _, real := self.bound.clock.(RealClock); !real {
		return deadline, bounded
	}
	if expireAt, running := self.bound.expireAt(); running && (!bounded || expireAt.Before(deadline)) {
		return expireAt, true
	}
	return deadline, bounded
}

// See context.Context.
func (self *requestTimeoutContext) Done() <-chan struct{} {
	return self.done
}

// See context.Context. The end of the context this one is made from is this one's at once, as with context.WithTimeout,
// though the call that tells it (context.AfterFunc) may still be on its way: whoever closed that context and asks here
// before an answer is handed on would hand it on otherwise.
func (self *requestTimeoutContext) Err() error {
	if err := self.Context.Err(); err != nil {
		self.end(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.err
}
