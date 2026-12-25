// How what a daemon hosts ends (§5.8, §16.7). A signal cancels the daemon's own context at once, and each open run's
// coverage is sealed by its network's Sidecar, whose record is closed once its context is: so the Sidecars run under a
// context of their own, which outlives the signal until the runs are sealed. They are sealed while the daemon still
// holds the instance's lock, since the next daemon continues the same record. The Sidecars themselves, the bridges and
// the local engine end under it too: a ur that finds no daemon starts the next one at once, on the same state.

package main

import "context"

// The context the daemon's instance and Sidecars run under, and what ends with them.
type urDaemonHosted struct {
	ctx context.Context
	// Ends ctx. Safe to call again.
	stop context.CancelFunc
	// Seals the coverage of every run still open. Nil until the daemon has an ingest.
	sealRuns func()
	// Sends what each Sidecar's record still holds, for a short bounded time. Nil until the daemon hosts Sidecars.
	flushRecords func()
	// Closes everything the daemon hosts, each bounded and once. Nil until the daemon hosts anything.
	closeHosted func()
	// the daemon's own context, which a signal cancels
	signalled context.Context
}

// Of a daemon whose own context, which a signal cancels, is ctx.
func newUrDaemonHosted(ctx context.Context) *urDaemonHosted {
	hostedCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	return &urDaemonHosted{ctx: hostedCtx, stop: stop, signalled: ctx}
}

// Seals the open runs, once, and then, after a signal, sends what the records still hold (RECORD.md 5.3) and stops the
// Sidecars, which have no time left to release what they claimed. With no signal they do both as each is closed. Then it
// closes what the daemon hosts, once. On the daemon's own goroutine only.
func (self *urDaemonHosted) end() {
	if sealRuns := self.sealRuns; sealRuns != nil {
		self.sealRuns = nil
		sealRuns()
	}
	if self.signalled.Err() != nil {
		if flushRecords := self.flushRecords; flushRecords != nil {
			self.flushRecords = nil
			flushRecords()
		}
		self.stop()
	}
	if closeHosted := self.closeHosted; closeHosted != nil {
		self.closeHosted = nil
		closeHosted()
	}
}
