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

// A request's context. Its values, and its deadline where it has one, are those of the context it is made from: it
// names no deadline of its own, which moves with each wait.
type requestTimeoutContext struct {
	context.Context
	bound *daemonRequestBound
	done  chan struct{}

	stateLock sync.Mutex
	err       error
}

// ctx, ended with context.DeadlineExceeded once timeout of the request's own work passed on clock, nil for the real
// one. The answered function ends it and lets its timer go, as context.WithTimeout's does.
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

// See context.Context.
func (self *requestTimeoutContext) Done() <-chan struct{} {
	return self.done
}

// See context.Context.
func (self *requestTimeoutContext) Err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.err
}
