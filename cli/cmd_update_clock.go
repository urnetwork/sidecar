// The release clock uses only replies already received by the instance's sidecars (§45.7, QD-2001).
// Neither the release servers nor a host probe supply time.
package main

import (
	"context"
	"time"

	"github.com/urnetwork/sidecar"
)

// An accepted Date and the elapsed time since local receipt. A missing age differs from a fresh zero.
type urUpdateApiClock struct {
	Date time.Time      `json:"date"`
	Age  *time.Duration `json:"age_ns"`
}

// Share just the date and elapsed time, with no network or sidecar identifiers.
func urHostedApiClock(daemon *sidecar.Daemon) *urUpdateApiClock {
	date, age := daemon.LastApiTime()
	if date.IsZero() {
		return nil
	}
	return &urUpdateApiClock{Date: date, Age: &age}
}

// A mismatched local answer cannot supply time, even when the daemon accepted the hello.
func (self *urStatusReply) updateClock(instance string) *urUpdateApiClock {
	if self.Instance != instance || self.Version != sidecar.Version {
		return nil
	}
	return self.ApiClock
}

// Advance the accepted time by elapsed time. Applying an old offset to a changed wall clock repeats its error.
func (self *urUpdateApiClock) current(life time.Duration) (time.Time, bool) {
	if self == nil || self.Date.IsZero() || self.Age == nil || *self.Age < 0 || life <= 0 || life < *self.Age {
		return time.Time{}, false
	}
	return self.Date.Add(*self.Age), true
}

// Compare the wall clock after the bounded read, with the latest verified signing as a lower bound.
func (self *urUpdater) releaseClock(ctx context.Context, signed time.Time) urUpdateClock {
	api, known := self.host.apiTime(ctx)
	return judgeUrUpdateClock(self.settings, self.host.now(), api, known, signed)
}
