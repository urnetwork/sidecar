package bash

import (
	"context"
	"io"
	"time"
)

const (
	yieldInterval = 20 * time.Millisecond
	yieldPause    = time.Millisecond
)

// GoAWK only looks at a channel that a timer would close, and in a loop of its own no timer runs, so it could stop a page
// for good.
const hasAwk = false

// A page has one thread, which a loop never gives back by itself: no timer runs then, so not even the script's own end
// comes. The interpreters ask their context whether to go on, and it stops for a moment every so often, in which the
// page's other work and the browser's events run.
type yieldingContext struct {
	context.Context
	// one thread runs all of a script, so nothing guards it
	pausedAt *time.Time
}

func yielding(ctx context.Context) context.Context {
	now := time.Now()
	return yieldingContext{Context: ctx, pausedAt: &now}
}

func (self yieldingContext) pause() {
	if yieldInterval <= time.Since(*self.pausedAt) {
		time.Sleep(yieldPause)
		*self.pausedAt = time.Now()
	}
}

func (self yieldingContext) Err() error {
	self.pause()
	return self.Context.Err()
}

func (self yieldingContext) Done() <-chan struct{} {
	self.pause()
	return self.Context.Done()
}

// The input of a command that only passes bytes on, and so asks nothing.
type yieldingReader struct {
	io.Reader
	ctx context.Context
}

func yieldingInput(ctx context.Context, input io.Reader) io.Reader {
	return &yieldingReader{Reader: input, ctx: ctx}
}

func (self *yieldingReader) Read(data []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.Reader.Read(data)
}
