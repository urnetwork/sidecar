//go:build !sidecar_http && !ios_extension && !js

// How a test in a synctest bubble moves the bubble's clock: by a context's deadline, which nothing in the bubble waits
// out in real time.

package sidecar

import (
	"context"
	"time"
)

// Lets duration pass on a synctest bubble's clock. Called inside the bubble.
func testBubblePass(duration time.Duration) {
	passed, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	<-passed.Done()
}

// Runs act once duration has passed on a synctest bubble's clock, on a goroutine of its own, unless the returned stop
// comes first. Called inside the bubble, which the wait does not hold open.
func testBubbleAfter(duration time.Duration, act func()) (stop func()) {
	passed, cancel := context.WithTimeout(context.Background(), duration)
	leave := context.AfterFunc(passed, act)
	return func() {
		leave()
		cancel()
	}
}
