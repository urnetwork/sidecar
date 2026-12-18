//go:build !ios_extension && !sidecar_http

// Renew a measured prefix while the run is waiting. No background job
// outlives its wait. Misses, errors and withdrawn grants stop the series.
package sidecar

import (
	"context"
	"time"
)

// Each paid ping must use the existing checked call path, with its own
// cap, charge, usage and cancellation. It reports true only on a hit.
type inferCacheRenewal struct {
	clock   Clock
	quote   inferCacheQuote
	start   time.Time
	until   time.Time
	enabled func(context.Context) bool
	send    func(context.Context) bool
	chances func(time.Time, uint64) inferCacheFrequency
}

// The scheduler owns no budget and has no request body. It asks the
// checked route for one minimal read, only when the whole estimate pays.
// Re-evaluate unknown waits, cancellation and the member setting at each
// wake. Use request start times, including when a receipt is delayed.
func (self *inferCacheRenewal) run(ctx context.Context) uint64 {
	if self == nil || self.clock == nil || self.enabled == nil || self.send == nil || self.start.IsZero() || self.quote.short <= 0 || !self.quote.renews || !self.enabled(ctx) {
		return 0
	}
	known := !self.until.IsZero()
	limit := self.quote.pings(self.until.Sub(self.start))
	if !known && self.chances == nil {
		return 0
	}
	var sent uint64
	start := self.start
	for ctx.Err() == nil && (!known || sent < limit) {
		next := start.Add(self.quote.short)
		delay := next.Sub(self.clock.Now())
		if delay <= 0 || known && !next.Before(self.until) {
			return sent
		}
		ready := make(chan struct{})
		stop := self.clock.AfterFunc(delay, func() { close(ready) })
		select {
		case <-ctx.Done():
			stop()
			return sent
		case <-ready:
		}
		start = self.clock.Now()
		if ctx.Err() != nil || known && !start.Before(self.until) || !self.enabled(ctx) {
			return sent
		}
		if !known && !self.quote.another(sent, self.chances(start, sent)) {
			return sent
		}
		sent++
		if !self.send(ctx) {
			return sent
		}
	}
	return sent
}
