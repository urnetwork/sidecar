//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// A scheduled job has one known gap. Approval is open-ended. A miss,
// new setting, canceled wait or uneconomic return ends the series.
func TestInferCacheRenewal(t *testing.T) {
	for _, test := range []struct {
		name     string
		wait     time.Duration
		attempts uint64
		stop     string
	}{
		{name: "job", wait: 25 * time.Minute, attempts: 4},
		{name: "too expensive", wait: 3 * time.Hour},
		{name: "approval", attempts: 11, stop: "prices"},
		{name: "declining odds", attempts: 3, stop: "odds"},
		{name: "off", stop: "off"},
		{name: "new setting", attempts: 1, stop: "change"},
		{name: "miss", attempts: 1, stop: "miss"},
		{name: "approval returned", attempts: 1, stop: "cancel"},
	} {
		t.Run(test.name, func(t *testing.T) {
			clock := newHarnessTestClock()
			var calls atomic.Uint64
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			renew := &inferCacheRenewal{
				clock: clock, start: clock.Now(),
				quote:   inferCacheQuote{short: 5 * time.Minute, write: 125, read: 10, renews: true},
				enabled: func(context.Context) bool { return test.stop != "off" && (test.stop != "change" || calls.Load() == 0) },
				chances: func(now time.Time, sent uint64) inferCacheFrequency {
					if test.stop == "odds" && sent >= test.attempts {
						return inferCacheFrequency{uses: 1, observations: 20}
					}
					return inferCacheFrequency{uses: 9, observations: 10}
				},
				send: func(context.Context) bool { calls.Add(1); return test.stop != "miss" },
			}
			if test.wait > 0 {
				renew.until = clock.Now().Add(test.wait)
			}
			done := make(chan uint64, 1)
			go func() { done <- renew.run(ctx) }()
			advance := func() {
				if err := clock.AwaitTimers(ctx, 1); err != nil {
					t.Fatal(err)
				}
				clock.Advance(5 * time.Minute)
			}
			for n := uint64(0); n < test.attempts; n++ {
				advance()
			}
			switch test.stop {
			case "odds", "prices", "change":
				advance()
			case "cancel":
				if err := clock.AwaitTimers(ctx, 1); err != nil {
					t.Fatal(err)
				}
				cancel()
			}
			select {
			case got := <-done:
				if got != test.attempts || calls.Load() != got || clock.TimerCount() != 0 {
					t.Fatalf("sent %d, calls %d, pending %d", got, calls.Load(), clock.TimerCount())
				}
			case <-time.After(30 * time.Second):
				t.Fatal("renewal outlived wait")
			}
		})
	}
}
