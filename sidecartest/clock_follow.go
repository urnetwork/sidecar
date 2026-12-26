// A fake clock that keeps up with real time, for a world whose load is real time's own, as FS-86's card commits are
// (fault/fs86_cards_evs.go): pushes that arrive in real time meet engines whose intervals, waits and caches pass as a
// server's do, none of which a clock that stands still ends. A schedule's own clock stands still between its steps and
// moves by Advance alone.

package sidecartest

import (
	"context"
	"time"
)

// Moves the clock forward by the real time that passes from this call on, a step every interval, until ctx ends. Every
// timer fires at the first step at or past its time, so at most interval late, on this goroutine: a function a timer
// calls that waits holds the clock, whose next step then makes up what passed. A move another caller makes meanwhile
// puts the clock ahead, and it stands there until real time is level again. interval is positive.
func (self *FakeClock) FollowRealTime(ctx context.Context, interval time.Duration) {
	start := self.Now()
	began := time.Now()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			self.AdvanceTo(start.Add(time.Since(began)))
		}
	}
}
